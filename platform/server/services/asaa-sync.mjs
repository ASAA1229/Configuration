// Pulls departments and employees from the read-only ASAA client into the local tables. ASAA is never written to.
// Existing employee lifecycle status is never changed by a sync; new employees start as "created".

import { randomUUID } from "node:crypto";
import { one, run, tx } from "../db.mjs";
import { EMAIL } from "../validate.mjs";

export function createAsaaSync({ db, audit, asaa, now = () => new Date() }) {
  return async function sync(actor) {
    const [depts, emps] = [await asaa.listDepartments(), await asaa.listEmployees()];
    const ts = now().toISOString();
    const result = { departments: { created: 0, updated: 0 }, employees: { created: 0, updated: 0, skipped: 0 } };
    tx(db, () => {
      const deptByRef = new Map();
      for (const d of depts) {
        const ref = String(d.id ?? d.asaaRef ?? "");
        const name = String(d.name ?? "").trim();
        if (!ref || !name) continue;
        let row = one(db, "SELECT id FROM departments WHERE asaa_ref = ?", ref) ?? one(db, "SELECT id FROM departments WHERE name = ?", name);
        if (row) {
          run(db, "UPDATE departments SET name = ?, asaa_ref = ?, updated_at = ? WHERE id = ?", name, ref, ts, row.id);
          result.departments.updated++;
        } else {
          row = { id: randomUUID() };
          run(db, "INSERT INTO departments(id, name, asaa_ref, created_at, updated_at) VALUES (?,?,?,?,?)", row.id, name, ref, ts, ts);
          result.departments.created++;
        }
        deptByRef.set(ref, row.id);
        deptByRef.set(name, row.id);
      }
      for (const e of emps) {
        const email = String(e.email ?? "").toLowerCase();
        const name = String(e.displayName ?? e.name ?? "").trim();
        if (!EMAIL.test(email) || !name) { result.employees.skipped++; continue; }
        const ref = String(e.id ?? e.asaaRef ?? "") || null;
        const departmentId = deptByRef.get(String(e.departmentId ?? e.department ?? "")) ?? null;
        const row = one(db, "SELECT id FROM employees WHERE email = ?", email);
        if (row) {
          run(db, "UPDATE employees SET display_name = ?, asaa_ref = COALESCE(?, asaa_ref), department_id = COALESCE(?, department_id), updated_at = ? WHERE id = ?", name, ref, departmentId, ts, row.id);
          result.employees.updated++;
        } else {
          run(db, "INSERT INTO employees(id, email, display_name, department_id, asaa_ref, status, created_at, updated_at) VALUES (?,?,?,?,?, 'created', ?, ?)", randomUUID(), email, name, departmentId, ref, ts, ts);
          result.employees.created++;
        }
      }
    });
    audit.append({ ...actor, action: "asaa.sync", detail: result });
    return result;
  };
}
