// Application access decisions (CFG: app access): may this employee, on this device, use application X?
// Combines hard trust conditions (active employee, approved device) with the merged applicationAccess policy from
// platform/core. Hard conditions are never relaxed by audit mode; only policy rule violations are (audit mode logs
// the violation, enforce mode denies). Every decision is written to the audit log.
//
// Device compliance for access is NOT the agent's self-reported verdict alone: the latest report must also satisfy the
// merged policy (every required check present and passing, via platform/core evaluateCompliance) and be fresh. A report
// older than the policy's complianceRules.maxReportAgeHours (default DEFAULT_MAX_REPORT_AGE_HOURS) counts as
// non-compliant, so a device whose agent stopped reporting cannot keep using an old "compliant" result.

import { one, all } from "../db.mjs";
import { ApiError, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { subjectFor } from "./targeting.mjs";
import { object, str } from "../validate.mjs";

export const DEFAULT_MAX_REPORT_AGE_HOURS = 24;

/**
 * Compliance of a device for access decisions: latest report, evaluated against the effective policy, with a freshness limit.
 * @returns {{compliant: boolean, reportedAt: string|null, failures: Array<{id: string, reason: string, detail?: string}>}}
 */
export function deviceCompliance(db, eff, deviceId, now = new Date()) {
  const row = one(db, "SELECT reported_at, overall, checks FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", deviceId);
  if (!row) return { compliant: false, reportedAt: null, failures: [{ id: "report", reason: "no-report" }] };
  const checks = JSON.parse(row.checks ?? "[]");
  const rules = eff.policy.complianceRules;
  // Always apply a freshness limit, even when no policy sets one.
  const withAge = rules?.settings?.maxReportAgeHours ? eff : { ...eff, policy: { ...eff.policy, complianceRules: { mode: rules?.mode ?? "audit", settings: { ...(rules?.settings ?? {}), maxReportAgeHours: DEFAULT_MAX_REPORT_AGE_HOURS } } } };
  const ev = core.evaluateCompliance(withAge, { reportedAt: row.reported_at, checks }, { now });
  const failures = [...ev.failures];
  if (row.overall !== "compliant" && !failures.length) failures.push({ id: "report", reason: `agent-reported-${row.overall}` });
  return { compliant: failures.length === 0, reportedAt: row.reported_at, failures };
}

export function createAccessService({ db, audit, policies, now = () => new Date() }) {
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
    let compliance = null;
    if (device && !hard) {
      const { eff, subject } = policies.effectiveFor(device);
      compliance = deviceCompliance(db, eff, device.id, now());
      compliant = compliance.compliant;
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
    const decision = { app, allowed, enforced: hard || policy.enforced, mode: hard ? "trust" : policy.enforced || reasons.length ? "policy" : "none", reasons, deviceId: device?.id ?? null, employeeId: employee?.id ?? null, deviceCompliant: compliant, complianceFailures: compliance?.failures ?? [] };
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
