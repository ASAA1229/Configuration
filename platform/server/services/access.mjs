// Application access decisions (CFG: app access): may this employee, on this device, use application X?
// Combines hard trust conditions (active employee, approved device) with the merged applicationAccess policy from
// platform/core. Hard conditions are never relaxed by audit mode; only policy rule violations are (audit mode logs
// the violation, enforce mode denies). Every decision is written to the audit log.

import { one, all } from "../db.mjs";
import { ApiError, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { subjectFor } from "./targeting.mjs";
import { object, str } from "../validate.mjs";

export function createAccessService({ db, audit, policies }) {
  // Pick, among the employee's departments/roles, a value the rule lists (so any matching membership grants access).
  const pick = (values, allowed) => (allowed ? values.find((v) => allowed.includes(v)) ?? values[0] : values[0]);

  function decide({ app, employeeId, deviceId }, actor, { record = true } = {}) {
    if (!app) throw new ApiError(400, "VALIDATION_ERROR", "app: required");
    const device = deviceId ? one(db, "SELECT * FROM devices WHERE id = ?", deviceId) : null;
    if (deviceId && !device) throw notFound("Device not found");
    const empId = employeeId ?? device?.employee_id ?? null;
    const employee = empId ? one(db, "SELECT * FROM employees WHERE id = ?", empId) : null;
    if (empId && !employee) throw notFound("Employee not found");
    const reasons = [];
    if (employee && employee.status !== "active") reasons.push(`employee-${employee.status}`);
    if (device && device.status !== "approved") reasons.push(`device-${device.status}`);
    if (device && employee && device.employee_id !== employee.id) reasons.push("device-not-owned-by-employee");
    if (!device) reasons.push("device-unknown");
    const hard = reasons.length > 0;
    let policy = { allowed: true, enforced: false, reasons: [] };
    let compliant = false;
    if (device && !hard) {
      compliant = one(db, "SELECT overall FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", device.id)?.overall === "compliant";
      const { eff, subject } = policies.effectiveFor(device);
      const rule = eff.policy.applicationAccess?.settings?.rules?.find((r) => String(r.app).trim().toLowerCase() === String(app).trim().toLowerCase());
      const deptNames = all(db, "SELECT id, name FROM departments").filter((d) => subject.departments.has(d.id));
      const departments = deptNames.flatMap((d) => [d.name, d.id]);
      policy = core.evaluateAppAccess(eff, {
        app,
        employee: { id: employee?.id, department: pick(departments, rule?.allowDepartments), role: pick([...subject.roles], rule?.allowRoles) },
        device: { id: device.id },
        deviceCompliant: compliant,
      });
      reasons.push(...policy.reasons);
    }
    const allowed = !hard && policy.allowed;
    const decision = { app, allowed, enforced: hard || policy.enforced, mode: hard ? "trust" : policy.enforced || reasons.length ? "policy" : "none", reasons, deviceId: device?.id ?? null, employeeId: employee?.id ?? null, deviceCompliant: compliant };
    if (record) audit.append({ ...actor, action: allowed ? "access.allow" : "access.deny", targetType: "application", targetId: String(app).slice(0, 200), detail: { reasons, deviceId: decision.deviceId, employeeId: decision.employeeId } });
    return decision;
  }

  return {
    // Staff what-if / support lookup.
    evaluate(body, actor) { object(body); return decide({ app: str(body, "app", { max: 200 }), employeeId: str(body, "employeeId", { required: false }), deviceId: str(body, "deviceId", { required: false }) }, actor); },
    // The calling device (agent) asks about its own employee.
    forDevice(device, app, actor) { return decide({ app, deviceId: device.id }, actor); },
    // An employee asks about one of their own devices.
    forEmployee(employee, { app, deviceId }, actor) {
      const device = deviceId ? one(db, "SELECT employee_id FROM devices WHERE id = ?", deviceId) : null;
      if (!device || device.employee_id !== employee.id) throw new ApiError(403, "DEVICE_NOT_TRUSTED", "The device is not enrolled for this employee");
      return decide({ app, employeeId: employee.id, deviceId }, actor);
    },
  };
}
