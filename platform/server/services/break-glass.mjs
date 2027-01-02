// Break-glass: lets one administrator past the second factor for a short time when nobody can sign in normally (lost
// authenticator and recovery codes, or a sign-in service that stopped confirming the second factor). A grant can only
// be made by somebody with a shell on the server (cli-db.mjs), names one sign-in account, ends by itself, and is in
// the audit log when it is opened, used and ended. It replaces neither the password nor the administrator role.

import { all, one, run, tx } from "../db.mjs";

export const DEFAULT_MINUTES = 60;
export const MAX_MINUTES = 240;

export function createBreakGlass({ db, audit, now = () => new Date() }) {
  const ts = () => now().toISOString();
  const actor = { actorType: "system", actorId: "server-shell" };
  const subjectOf = (s) => {
    if (typeof s !== "string" || !s.trim() || s.startsWith("--") || s.length > 200) throw new Error("name the sign-in account (its subject; list them with: cli-db.mjs accounts)");
    return s.trim();
  };
  const employeeOf = (subject) => one(db, "SELECT id FROM employees WHERE keycloak_user_id = ?", subject);

  return {
    // Recent sign-in accounts, to find the subject.
    accounts: () => all(db, `SELECT s.subject, e.display_name AS employee, MAX(s.last_seen_at) AS lastSeenAt, MAX(b.expires_at) AS breakGlassUntil
      FROM sessions s LEFT JOIN employees e ON e.keycloak_user_id = s.subject LEFT JOIN break_glass_grants b ON b.subject = s.subject
      GROUP BY s.subject ORDER BY lastSeenAt DESC LIMIT 50`),

    grant(subject, { reason, minutes = DEFAULT_MINUTES } = {}) {
      const id = subjectOf(subject);
      if (typeof reason !== "string" || reason.trim().length < 5 || reason.length > 300) throw new Error("give a reason of 5 to 300 characters with --reason");
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_MINUTES) throw new Error(`--minutes must be a whole number from 1 to ${MAX_MINUTES}`);
      const expiresAt = new Date(now().getTime() + minutes * 60_000).toISOString();
      tx(db, () => {
        run(db, "INSERT INTO break_glass_grants(subject, reason, granted_at, expires_at) VALUES (?,?,?,?) ON CONFLICT(subject) DO UPDATE SET reason = excluded.reason, granted_at = excluded.granted_at, expires_at = excluded.expires_at, last_session = NULL", id, reason.trim(), ts(), expiresAt);
        audit.append({ ...actor, action: "auth.break_glass.granted", targetType: "account", targetId: id, detail: { reason: reason.trim(), expiresAt } });
      });
      return { subject: id, expiresAt };
    },

    end(subject) {
      const id = subjectOf(subject);
      const ended = run(db, "DELETE FROM break_glass_grants WHERE subject = ?", id).changes > 0;
      if (ended) audit.append({ ...actor, action: "auth.break_glass.ended", targetType: "account", targetId: id });
      return { subject: id, ended };
    },

    // Removes the authenticator and recovery codes of an account, so the next sign-in sets up a new one.
    resetSecondFactor(subject) {
      const id = subjectOf(subject);
      const employee = employeeOf(id);
      let had = false;
      tx(db, () => {
        had = run(db, "DELETE FROM mfa_account_factors WHERE subject = ?", id).changes > 0;
        if (employee) {
          run(db, "DELETE FROM mfa_recovery_codes WHERE employee_id = ?", employee.id);
          had = run(db, "DELETE FROM mfa_factors WHERE employee_id = ?", employee.id).changes > 0 || had;
        }
        run(db, "UPDATE sessions SET mfa_verified_at = NULL WHERE subject = ?", id);
        audit.append({ ...actor, action: "mfa.reset", targetType: employee ? "employee" : "account", targetId: employee?.id ?? id, detail: { hadFactor: had, from: "server-shell" } });
      });
      return { subject: id, reset: true, hadFactor: had };
    },

    // Only looks: the same question as use(), without the audit entry.
    isOpen: (subject) => Boolean(one(db, "SELECT 1 FROM break_glass_grants WHERE subject = ? AND expires_at > ?", subject, ts())),
    // True while a grant for this account is open. Each session that relies on it is audited once.
    use(principal, by) {
      const g = one(db, "SELECT * FROM break_glass_grants WHERE subject = ? AND expires_at > ?", principal.sub, ts());
      if (!g) return false;
      const session = principal.sid ?? "no-session-id";
      if (g.last_session !== session) {
        run(db, "UPDATE break_glass_grants SET last_session = ? WHERE subject = ?", session, principal.sub);
        audit.append({ ...by, action: "auth.break_glass.used", targetType: "account", targetId: principal.sub, detail: { reason: g.reason, expiresAt: g.expires_at } });
      }
      return true;
    },
  };
}
