// Departments, employees (lifecycle), assignments, identity-provider actions and user sessions.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { conflict, forbidden, notFound, ApiError } from "../errors.mjs";
import { EMAIL, array, object, oneOf, str } from "../validate.mjs";

const toDepartment = (r) => r && { id: r.id, name: r.name, asaaRef: r.asaa_ref, createdAt: r.created_at, updatedAt: r.updated_at };
export const toEmployee = (r) => r && { id: r.id, email: r.email, displayName: r.display_name, departmentId: r.department_id, keycloakUserId: r.keycloak_user_id, asaaRef: r.asaa_ref, status: r.status, createdAt: r.created_at, updatedAt: r.updated_at };

const TRANSITIONS = {
  activate: { from: ["created", "suspended"], to: "active" },
  suspend: { from: ["active"], to: "suspended" },
  deactivate: { from: ["created", "active", "suspended"], to: "deactivated" },
};

export function createEmployeeService({ db, audit, keycloak, sessionIdleMinutes = 480, now = () => new Date() }) {
  const ts = () => now().toISOString();

  // ----- departments
  const departments = {
    list: () => all(db, "SELECT *, (SELECT COUNT(*) FROM employees WHERE department_id = departments.id) AS employee_count FROM departments ORDER BY name").map((r) => ({ ...toDepartment(r), employeeCount: r.employee_count })),
    get(id) {
      const r = one(db, "SELECT * FROM departments WHERE id = ?", id);
      if (!r) throw notFound("Department");
      return toDepartment(r);
    },
    create(body, actor) {
      object(body);
      const name = str(body, "name", { max: 120 });
      if (one(db, "SELECT 1 FROM departments WHERE name = ?", name)) throw conflict("A department with this name already exists");
      const id = randomUUID();
      run(db, "INSERT INTO departments(id, name, asaa_ref, created_at, updated_at) VALUES (?,?,?,?,?)", id, name, str(body, "asaaRef", { required: false }), ts(), ts());
      audit.append({ ...actor, action: "department.create", targetType: "department", targetId: id, detail: { name } });
      return departments.get(id);
    },
    update(id, body, actor) {
      const cur = departments.get(id);
      object(body);
      const name = str(body, "name", { required: false, max: 120 }) ?? cur.name;
      const other = one(db, "SELECT id FROM departments WHERE name = ? AND id <> ?", name, id);
      if (other) throw conflict("A department with this name already exists");
      run(db, "UPDATE departments SET name = ?, asaa_ref = ?, updated_at = ? WHERE id = ?", name, str(body, "asaaRef", { required: false }) ?? cur.asaaRef, ts(), id);
      audit.append({ ...actor, action: "department.update", targetType: "department", targetId: id, detail: { name } });
      return departments.get(id);
    },
    remove(id, actor) {
      departments.get(id);
      if (one(db, "SELECT 1 FROM employees WHERE department_id = ? LIMIT 1", id)) throw conflict("Department still has employees");
      run(db, "DELETE FROM departments WHERE id = ?", id);
      audit.append({ ...actor, action: "department.delete", targetType: "department", targetId: id });
    },
  };

  // ----- identity-provider actions (queued unless Keycloak admin credentials are configured)
  async function execIdp(action, userId) {
    if (action === "disable_user") return keycloak.setUserEnabled(userId, false);
    if (action === "enable_user") return keycloak.setUserEnabled(userId, true);
    return keycloak.logoutUser(userId);
  }

  // Runs tasks one after another, in the order they were asked for.
  const queueOf = () => { let tail = Promise.resolve(); return (task) => { const result = tail.then(task); tail = result.catch(() => {}); return result; }; };
  const oneRun = queueOf();
  const oneChange = queueOf(); // an administrator's change and a queue run never talk to the provider at the same time

  const applyIdp = (emp, actions, actor) => oneChange(() => applyIdpNow(emp, actions, actor));
  async function applyIdpNow(emp, actions, actor) {
    if (!actions.length) return { status: "none", actions: [] };
    if (!emp.keycloak_user_id) return { status: "not_linked", actions: [], note: "employee has no Keycloak user id; no identity-provider change was possible" };
    const results = [];
    for (const action of actions) {
      // One sign-out covers every session, so an unsent one is reused and moves behind a newer disable_user.
      // The other actions are never merged: their order decides the final state.
      const open = action === "logout_user" ? one(db, "SELECT id, created_at FROM idp_actions WHERE employee_id = ? AND keycloak_user_id = ? AND action = 'logout_user' AND status <> 'done'", emp.id, emp.keycloak_user_id) : null;
      const id = open?.id ?? randomUUID();
      let status = "queued";
      let detail = "Keycloak admin credentials are not configured; change queued";
      if (keycloak.configured) {
        try {
          await execIdp(action, emp.keycloak_user_id);
          status = "done";
          detail = "applied";
        } catch (err) {
          status = "failed";
          detail = err.message;
        }
      }
      tx(db, () => {
        if (open) run(db, "DELETE FROM idp_actions WHERE id = ?", id); // written again below, at the end of the queue
        // The account is now on or off as last decided: an older unsent change must not undo that.
        if (status === "done" && action !== "logout_user") run(db, "UPDATE idp_actions SET status = 'done', detail = 'replaced by a later change', completed_at = ? WHERE keycloak_user_id = ? AND action <> 'logout_user' AND status <> 'done'", ts(), emp.keycloak_user_id);
        run(db, "INSERT INTO idp_actions(id, employee_id, keycloak_user_id, action, status, detail, created_at, completed_at) VALUES (?,?,?,?,?,?,?,?)", id, emp.id, emp.keycloak_user_id, action, status, detail, open?.created_at ?? ts(), status === "done" ? ts() : null);
      });
      audit.append({ ...actor, action: `identity.${action}.${status}`, targetType: "employee", targetId: emp.id, detail: { idpActionId: id, detail } });
      results.push({ id, action, status, detail });
    }
    const status = results.every((r) => r.status === "done") ? "applied" : results.some((r) => r.status === "failed") ? "failed" : "queued";
    return { status, actions: results };
  }

  // Unsent changes in the order they were made. Those of deleted employees come first: they are older than anything
  // recorded for the same account since. rowid is the order of recording (created_at can repeat within a millisecond).
  const unsentIdpActions = () => [
    ...all(db, "SELECT *, 1 AS employee_deleted FROM idp_actions_deleted_employees ORDER BY rowid"),
    ...all(db, "SELECT *, 0 AS employee_deleted FROM idp_actions WHERE status <> 'done' ORDER BY rowid"),
  ];

  async function sendIdpAction(q, actor) {
    const table = q.employee_deleted ? "idp_actions_deleted_employees" : "idp_actions";
    if (!one(db, `SELECT 1 FROM ${table} WHERE id = ? AND status <> 'done'`, q.id)) return null; // settled while this run was waiting
    if (q.employee_deleted && one(db, "SELECT 1 FROM employees WHERE keycloak_user_id = ? AND status = 'active'", q.keycloak_user_id)) {
      run(db, "DELETE FROM idp_actions_deleted_employees WHERE id = ?", q.id); // the person was added again and activated
      return { id: q.id, action: q.action, status: "superseded" };
    }
    try {
      await execIdp(q.action, q.keycloak_user_id);
    } catch (err) {
      run(db, `UPDATE ${table} SET status = 'failed', detail = ? WHERE id = ?`, err.message, q.id);
      return { id: q.id, action: q.action, status: "failed", detail: err.message };
    }
    tx(db, () => {
      if (q.employee_deleted) run(db, "DELETE FROM idp_actions_deleted_employees WHERE id = ?", q.id);
      else run(db, "UPDATE idp_actions SET status = 'done', detail = 'applied', completed_at = ? WHERE id = ?", ts(), q.id);
    });
    audit.append({ ...actor, action: `identity.${q.action}.done`, targetType: "employee", targetId: q.employee_id, detail: { idpActionId: q.id, detail: "applied" } });
    return { id: q.id, action: q.action, status: "done" };
  }

  // Used by the administrator endpoint and by the automatic runs (services/identity-queue.mjs). Runs follow one another.
  // An automatic run that settles nothing is not audited, so an outage does not fill the audit log.
  function flushIdpQueue(actor, { automatic = false, shouldStop = () => false } = {}) {
    if (!keycloak.configured) throw new ApiError(501, "NOT_YET_AVAILABLE", "Keycloak admin credentials are not configured; queued identity actions cannot be applied");
    return oneRun(async () => {
      const out = [];
      const failedAccounts = new Set();
      for (const q of unsentIdpActions()) {
        if (shouldStop()) break;
        if (failedAccounts.has(q.keycloak_user_id)) continue; // keep the order of changes to one account
        const r = await oneChange(() => (shouldStop() ? null : sendIdpAction(q, actor)));
        if (!r) continue;
        if (r.status === "failed") failedAccounts.add(q.keycloak_user_id);
        out.push(r);
      }
      if (!automatic || out.some((r) => r.status !== "failed")) audit.append({ ...actor, action: "identity.queue.flush", detail: { processed: out.length } });
      return out;
    });
  }

  // ----- employees
  const employees = {
    list({ status, departmentId, q, limit = 100, offset = 0 } = {}) {
      const where = [];
      const params = [];
      if (status) { where.push("status = ?"); params.push(status); }
      if (departmentId) { where.push("department_id = ?"); params.push(departmentId); }
      if (q) { where.push("(email LIKE ? OR display_name LIKE ?)"); params.push(`%${q}%`, `%${q}%`); }
      const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
      const total = one(db, `SELECT COUNT(*) AS n FROM employees ${clause}`, ...params).n;
      return { total, items: all(db, `SELECT *, (SELECT COUNT(*) FROM devices WHERE employee_id = employees.id) AS device_count FROM employees ${clause} ORDER BY created_at DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map((r) => ({ ...toEmployee(r), deviceCount: r.device_count })) };
    },
    getRow(id) {
      const r = one(db, "SELECT * FROM employees WHERE id = ?", id);
      if (!r) throw notFound("Employee");
      return r;
    },
    get(id) {
      const row = employees.getRow(id);
      const e = toEmployee(row);
      e.assignments = all(db, "SELECT id, kind, value, created_at AS createdAt FROM assignments WHERE employee_id = ? ORDER BY kind, value", id);
      e.pendingIdentityActions = one(db, "SELECT COUNT(*) AS n FROM idp_actions WHERE employee_id = ? AND status <> 'done'", id).n;
      return e;
    },
    create(body, actor) {
      object(body);
      const email = str(body, "email", { max: 254, pattern: EMAIL }).toLowerCase();
      const displayName = str(body, "displayName", { max: 120 });
      const departmentId = str(body, "departmentId", { required: false });
      if (departmentId) departments.get(departmentId);
      if (one(db, "SELECT 1 FROM employees WHERE email = ?", email)) throw conflict("An employee with this email already exists");
      const kc = str(body, "keycloakUserId", { required: false, max: 64 });
      if (kc && one(db, "SELECT 1 FROM employees WHERE keycloak_user_id = ?", kc)) throw conflict("keycloakUserId is already linked to another employee");
      const id = randomUUID();
      run(db, "INSERT INTO employees(id, keycloak_user_id, email, display_name, department_id, asaa_ref, status, created_at, updated_at) VALUES (?,?,?,?,?,?, 'created', ?, ?)", id, kc, email, displayName, departmentId, str(body, "asaaRef", { required: false }), ts(), ts());
      audit.append({ ...actor, action: "employee.create", targetType: "employee", targetId: id, detail: { email } });
      return employees.get(id);
    },
    update(id, body, actor) {
      const cur = employees.getRow(id);
      object(body);
      const displayName = str(body, "displayName", { required: false, max: 120 }) ?? cur.display_name;
      const departmentId = body.departmentId === null ? null : (str(body, "departmentId", { required: false }) ?? cur.department_id);
      if (departmentId) departments.get(departmentId);
      const kc = str(body, "keycloakUserId", { required: false, max: 64 }) ?? cur.keycloak_user_id;
      if (kc && kc !== cur.keycloak_user_id && one(db, "SELECT 1 FROM employees WHERE keycloak_user_id = ?", kc)) throw conflict("keycloakUserId is already linked to another employee");
      run(db, "UPDATE employees SET display_name = ?, department_id = ?, keycloak_user_id = ?, updated_at = ? WHERE id = ?", displayName, departmentId, kc, ts(), id);
      audit.append({ ...actor, action: "employee.update", targetType: "employee", targetId: id, detail: { displayName, departmentId } });
      return employees.get(id);
    },
    remove(id, actor) {
      const cur = employees.getRow(id);
      if (!["created", "deactivated"].includes(cur.status)) throw conflict("Only created or deactivated employees can be deleted; deactivate first");
      if (one(db, "SELECT 1 FROM devices WHERE employee_id = ? LIMIT 1", id)) throw conflict("Employee still owns devices; devices keep their audit history and block deletion");
      tx(db, () => {
        run(db, "DELETE FROM enrollment_tokens WHERE employee_id = ?", id);
        // Unsent account changes outlive the employee (their idp_actions rows are removed with the row below).
        run(db, "INSERT INTO idp_actions_deleted_employees(id, employee_id, keycloak_user_id, action, status, detail, created_at) SELECT id, employee_id, keycloak_user_id, action, status, detail, created_at FROM idp_actions WHERE employee_id = ? AND status <> 'done' ORDER BY rowid", id);
        run(db, "DELETE FROM employees WHERE id = ?", id);
      });
      audit.append({ ...actor, action: "employee.delete", targetType: "employee", targetId: id, detail: { email: cur.email } });
    },
    async transition(id, verb, actor) {
      const rule = TRANSITIONS[verb];
      const cur = employees.getRow(id);
      if (!rule.from.includes(cur.status)) throw conflict(`Cannot ${verb} an employee whose status is ${cur.status}`, "INVALID_LIFECYCLE_TRANSITION");
      run(db, "UPDATE employees SET status = ?, updated_at = ? WHERE id = ?", rule.to, ts(), id);
      audit.append({ ...actor, action: `employee.${verb}`, targetType: "employee", targetId: id, detail: { from: cur.status, to: rule.to } });
      const actions = verb === "activate" ? (cur.status === "suspended" ? ["enable_user"] : []) : ["disable_user", "logout_user"];
      const identityProvider = await applyIdp(cur, actions, actor);
      // accessRevoked: the platform refuses this employee and their devices immediately; the identity provider change may still be queued.
      const flagged = verb === "activate" ? 0 : one(db, "SELECT COUNT(*) AS n FROM devices WHERE employee_id = ? AND status IN ('approved','pending_approval','suspended')", id).n;
      return { employee: employees.get(id), accessRevoked: verb !== "activate", devicesFlagged: flagged, identityProvider };
    },
    // Links the signed-in Keycloak user to an employee row (portal/admin first login).
    resolveForUser(principal, actor) {
      let r = one(db, "SELECT * FROM employees WHERE keycloak_user_id = ?", principal.sub);
      if (!r && principal.email && principal.emailVerified) {
        const byEmail = one(db, "SELECT * FROM employees WHERE email = ? AND keycloak_user_id IS NULL", principal.email);
        if (byEmail) {
          run(db, "UPDATE employees SET keycloak_user_id = ?, updated_at = ? WHERE id = ?", principal.sub, ts(), byEmail.id);
          audit.append({ ...actor, action: "employee.identity_linked", targetType: "employee", targetId: byEmail.id, detail: { keycloakUserId: principal.sub } });
          r = { ...byEmail, keycloak_user_id: principal.sub };
        }
      }
      return r;
    },
  };

  // ----- assignments (role labels and secondary departments)
  const assignments = {
    list: (employeeId) => all(db, `SELECT id, employee_id AS employeeId, kind, value, created_at AS createdAt FROM assignments ${employeeId ? "WHERE employee_id = ?" : ""} ORDER BY created_at DESC`, ...(employeeId ? [employeeId] : [])),
    create(body, actor) {
      object(body);
      const employeeId = str(body, "employeeId");
      employees.getRow(employeeId);
      const kind = oneOf(body, "kind", ["role", "department"]);
      const value = str(body, "value", { max: 120 });
      if (kind === "department" && !one(db, "SELECT 1 FROM departments WHERE id = ?", value)) throw notFound("Department");
      if (one(db, "SELECT 1 FROM assignments WHERE employee_id = ? AND kind = ? AND value = ?", employeeId, kind, value)) throw conflict("Assignment already exists");
      const id = randomUUID();
      run(db, "INSERT INTO assignments(id, employee_id, kind, value, created_by, created_at) VALUES (?,?,?,?,?,?)", id, employeeId, kind, value, actor.actorId, ts());
      audit.append({ ...actor, action: "assignment.create", targetType: "employee", targetId: employeeId, detail: { kind, value } });
      return { id, employeeId, kind, value };
    },
    remove(id, actor) {
      const r = one(db, "SELECT * FROM assignments WHERE id = ?", id);
      if (!r) throw notFound("Assignment");
      run(db, "DELETE FROM assignments WHERE id = ?", id);
      audit.append({ ...actor, action: "assignment.delete", targetType: "employee", targetId: r.employee_id, detail: { kind: r.kind, value: r.value } });
    },
  };

  // ----- user sessions
  function touchSession(principal, { ip, userAgent }) {
    if (!principal.sid) return null;
    const row = one(db, "SELECT * FROM sessions WHERE id = ?", principal.sid);
    if (row?.revoked_at) return row;
    if (!row) {
      const t = ts();
      run(db, "INSERT INTO sessions(id, employee_id, subject, client_id, ip, user_agent, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?)", principal.sid, principal.employeeId ?? null, principal.sub, principal.clientId, ip, (userAgent ?? "").slice(0, 200), t, t);
      return { created: true };
    }
    run(db, "UPDATE sessions SET last_seen_at = ?, ip = ? WHERE id = ?", ts(), ip, principal.sid);
    return { created: false };
  }

  const sessions = {
    async list(principal) {
      const local = all(db, "SELECT * FROM sessions WHERE subject = ? AND revoked_at IS NULL ORDER BY last_seen_at DESC", principal.sub);
      if (keycloak.configured) {
        try {
          const remote = await keycloak.listSessions(principal.sub);
          return { source: "keycloak", items: remote.map((s) => ({ id: s.id, ip: s.ipAddress ?? null, startedAt: s.start ? new Date(s.start).toISOString() : null, lastAccessAt: s.lastAccess ? new Date(s.lastAccess).toISOString() : null, clients: Object.values(s.clients ?? {}), current: s.id === principal.sid })) };
        } catch (err) {
          throw new ApiError(502, "IDENTITY_PROVIDER_ERROR", err.message);
        }
      }
      return { source: "platform", note: "Keycloak admin credentials are not configured; only sessions seen by this API are listed", items: local.map((s) => ({ id: s.id, ip: s.ip, startedAt: s.first_seen_at, lastAccessAt: s.last_seen_at, clients: s.client_id ? [s.client_id] : [], current: s.id === principal.sid })) };
    },
    async revoke(principal, sessionId, actor) {
      const mine = await sessions.list(principal);
      if (!mine.items.some((s) => s.id === sessionId)) throw forbidden("Session not found for this user", "SESSION_NOT_OWNED");
      let keycloakStatus = "not_configured";
      if (keycloak.configured) {
        try {
          await keycloak.revokeSession(sessionId);
          keycloakStatus = "revoked";
        } catch (err) {
          throw new ApiError(502, "IDENTITY_PROVIDER_ERROR", err.message);
        }
      }
      // The platform also refuses further API calls carrying this session id.
      const existing = one(db, "SELECT 1 FROM sessions WHERE id = ?", sessionId);
      if (existing) run(db, "UPDATE sessions SET revoked_at = ?, revoked_by = ? WHERE id = ?", ts(), principal.sub, sessionId);
      else run(db, "INSERT INTO sessions(id, employee_id, subject, first_seen_at, last_seen_at, revoked_at, revoked_by) VALUES (?,?,?,?,?,?,?)", sessionId, principal.employeeId ?? null, principal.sub, ts(), ts(), ts(), principal.sub);
      audit.append({ ...actor, action: "session.revoke", targetType: "session", targetId: sessionId, detail: { keycloak: keycloakStatus } });
      return { revoked: true, platform: "revoked", keycloak: keycloakStatus };
    },
    // Idle expiry: a session unused for longer than sessionIdleMinutes is revoked by the platform (token exp still applies on top).
    isExpired(principal) {
      if (!principal.sid) return false;
      const row = one(db, "SELECT last_seen_at, revoked_at FROM sessions WHERE id = ?", principal.sid);
      if (!row || row.revoked_at) return false;
      if (now().getTime() - Date.parse(row.last_seen_at) <= sessionIdleMinutes * 60_000) return false;
      run(db, "UPDATE sessions SET revoked_at = ?, revoked_by = 'system:idle-expiry' WHERE id = ?", ts(), principal.sid);
      audit.append({ actorType: "system", action: "session.expired", targetType: "session", targetId: principal.sid, detail: { idleMinutes: sessionIdleMinutes } });
      return true;
    },
    // Admin/offboarding: revoke every session of an employee on the platform and in Keycloak. A sign-out that cannot be
    // sent now stays in the identity action queue, like those of suspend and deactivate.
    async revokeAllForEmployee(employeeId, actor, reason = "admin") {
      const emp = employees.getRow(employeeId);
      const n = run(db, "UPDATE sessions SET revoked_at = ?, revoked_by = ? WHERE revoked_at IS NULL AND (employee_id = ? OR subject = ?)", ts(), `admin:${reason}`, employeeId, emp.keycloak_user_id ?? "").changes;
      const idp = await applyIdp(emp, ["logout_user"], actor);
      const keycloakStatus = idp.status === "applied" ? "logged_out" : idp.status === "failed" ? `failed: ${idp.actions[0].detail}` : idp.status;
      audit.append({ ...actor, action: "session.revoke_all", targetType: "employee", targetId: employeeId, detail: { revoked: Number(n), reason, keycloak: keycloakStatus } });
      return { revoked: Number(n), keycloak: keycloakStatus };
    },
    isRevoked: (sid) => Boolean(sid && one(db, "SELECT 1 FROM sessions WHERE id = ? AND revoked_at IS NOT NULL", sid)),
    touch: touchSession,
  };

  return { departments, employees, assignments, sessions, flushIdpQueue, pendingIdpActions: () => unsentIdpActions().map((r) => ({ id: r.id, employeeId: r.employee_id, action: r.action, status: r.status, detail: r.detail, createdAt: r.created_at, employeeDeleted: Boolean(r.employee_deleted) })) };
}
