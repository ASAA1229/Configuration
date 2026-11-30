// Resolves which assignment targets apply to a device/employee: itself, the employee, the employee's departments
// (primary plus secondary memberships) and role labels.

import { all, one } from "../db.mjs";

export function subjectFor(db, { deviceId = null, employeeId = null }) {
  const emp = employeeId ? one(db, "SELECT * FROM employees WHERE id = ?", employeeId) : null;
  const extra = emp ? all(db, "SELECT kind, value FROM assignments WHERE employee_id = ?", emp.id) : [];
  return {
    deviceId,
    employeeId: emp?.id ?? null,
    departments: new Set([emp?.department_id, ...extra.filter((a) => a.kind === "department").map((a) => a.value)].filter(Boolean)),
    roles: new Set(extra.filter((a) => a.kind === "role").map((a) => a.value)),
  };
}

export const matches = (a, s) =>
  a.target_type === "all" ||
  (a.target_type === "device" && a.target_id === s.deviceId) ||
  (a.target_type === "employee" && a.target_id === s.employeeId) ||
  (a.target_type === "department" && s.departments.has(a.target_id)) ||
  (a.target_type === "role" && s.roles.has(a.target_id));
