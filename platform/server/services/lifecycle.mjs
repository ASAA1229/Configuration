// Composite employee lifecycle workflows built on the existing services: onboard and offboard.

import { all } from "../db.mjs";
import { conflict } from "../errors.mjs";
import { object, str } from "../validate.mjs";

export function createLifecycleService({ db, audit, employees, devices, mfa }) {
  return {
    // created -> active, optional department/role, and a one-time enrollment token so the laptop can be enrolled.
    async onboard(id, body, actor) {
      object(body ?? {});
      const cur = employees.employees.getRow(id);
      if (cur.status !== "created") throw conflict(`Only employees in status created can be onboarded (status: ${cur.status})`, "INVALID_LIFECYCLE_TRANSITION");
      const departmentId = str(body ?? {}, "departmentId", { required: false });
      const role = str(body ?? {}, "role", { required: false, max: 120 });
      if (departmentId) employees.employees.update(id, { departmentId }, actor);
      if (role) employees.assignments.create({ employeeId: id, kind: "role", value: role }, actor);
      const activated = await employees.employees.transition(id, "activate", actor);
      const enrollmentToken = devices.createEnrollmentToken({ employeeId: id, expiresInMinutes: 60 }, actor);
      audit.append({ ...actor, action: "employee.onboard", targetType: "employee", targetId: id, detail: { departmentId: departmentId ?? null, role: role ?? null } });
      return { employee: activated.employee, identityProvider: activated.identityProvider, enrollmentToken, mfaEnrollmentRequired: true };
    },
    // Deactivate, revoke every device, end every session and remove the MFA factor.
    async offboard(id, body, actor) {
      const reason = str(body ?? {}, "reason", { required: false, max: 500 }) ?? "offboarding";
      employees.employees.getRow(id);
      const transition = await employees.employees.transition(id, "deactivate", actor).catch((err) => {
        if (err.code === "INVALID_LIFECYCLE_TRANSITION") return null; // already deactivated: still finish the cleanup
        throw err;
      });
      const revoked = [];
      for (const d of all(db, "SELECT id, status FROM devices WHERE employee_id = ? AND status IN ('pending_approval','approved','suspended')", id)) {
        devices.revoke(d.id, actor, reason);
        revoked.push(d.id);
      }
      const sessions = await employees.sessions.revokeAllForEmployee(id, actor, "offboarding");
      mfa.adminReset(id, actor);
      audit.append({ ...actor, action: "employee.offboard", targetType: "employee", targetId: id, detail: { devicesRevoked: revoked.length, reason } });
      return { employee: employees.employees.get(id), devicesRevoked: revoked, sessions, identityProvider: transition?.identityProvider ?? null };
    },
  };
}
