// Platform-side TOTP enrollment/verification (Google Authenticator compatible), recovery codes and admin reset.
// Keycloak remains the primary identity provider; this adds a verifiable second factor the platform itself can gate on.
// Secrets are stored AES-256-GCM encrypted with a key derived from the server signing key and are shown only once.

import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import { one, run, tx } from "../db.mjs";
import { conflict, forbidden, ApiError } from "../errors.mjs";
import { object, str } from "../validate.mjs";
import { base32Encode, generateSecret, otpauthUri, verifyTotp } from "../totp.mjs";

const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60_000;
const RECOVERY_COUNT = 10;

export function createMfaService({ db, audit, signingKey, issuerLabel = "ASAA Configuration", now = () => new Date() }) {
  const ts = () => now().toISOString();
  const key = createHash("sha256").update("mfa-secret-v1").update((signingKey.root ?? signingKey).privateKey.export({ type: "pkcs8", format: "der" })).digest();
  const seal = (buf) => {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", key, iv);
    const ct = Buffer.concat([c.update(buf), c.final()]);
    return [iv, c.getAuthTag(), ct].map((b) => b.toString("base64")).join(".");
  };
  const unseal = (text) => {
    const [iv, tag, ct] = text.split(".").map((p) => Buffer.from(p, "base64"));
    const d = createDecipheriv("aes-256-gcm", key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]);
  };
  const hashCode = (code) => createHash("sha256").update(code.replace(/-/g, "").toUpperCase()).digest("hex");
  const newRecoveryCode = () => { const s = base32Encode(randomBytes(8)).slice(0, 10); return `${s.slice(0, 5)}-${s.slice(5)}`; };

  // Who a factor belongs to: { type: "employee", id, email }, or { type: "account", id: <token subject>, email } for an
  // administrator or helpdesk account without an employee record. Table and column names come only from this constant.
  const STORE = {
    employee: { factors: "mfa_factors", codes: "mfa_recovery_codes", col: "employee_id" },
    account: { factors: "mfa_account_factors", codes: "mfa_account_recovery_codes", col: "subject" },
  };
  const at = (owner) => STORE[owner.type];
  const target = (owner) => ({ targetType: owner.type, targetId: owner.id });
  const employeeOwner = (e) => (e ? { type: "employee", id: e.id, email: e.email } : null);
  const factor = (owner) => (owner ? one(db, `SELECT * FROM ${at(owner).factors} WHERE ${at(owner).col} = ?`, owner.id) : null);
  const dropFactor = (owner) => { for (const t of [at(owner).factors, at(owner).codes]) run(db, `DELETE FROM ${t} WHERE ${at(owner).col} = ?`, owner.id); };
  const markSession = (sid) => { if (sid) run(db, "UPDATE sessions SET mfa_verified_at = ? WHERE id = ?", ts(), sid); };

  function assertNotLocked(f) {
    if (f.locked_until && f.locked_until > ts()) throw new ApiError(429, "MFA_LOCKED", "Too many invalid codes; try again later", { lockedUntil: f.locked_until });
  }
  function recordFailure(owner, f, actor, why) {
    const failed = f.failed_attempts + 1;
    const lock = failed >= MAX_FAILURES ? new Date(now().getTime() + LOCK_MS).toISOString() : null;
    run(db, `UPDATE ${at(owner).factors} SET failed_attempts = ?, locked_until = ? WHERE ${at(owner).col} = ?`, lock ? 0 : failed, lock, owner.id);
    audit.append({ ...actor, action: "mfa.verify.failed", ...target(owner), detail: { why, locked: Boolean(lock) } });
    return new ApiError(401, "MFA_INVALID_CODE", "The code is invalid or expired");
  }

  function checkCode(owner, f, code, actor) {
    assertNotLocked(f);
    const counter = verifyTotp(unseal(f.secret_enc), code ?? "", now().getTime(), { minCounter: f.last_counter });
    if (counter === null) throw recordFailure(owner, f, actor, "invalid_or_expired_or_replayed");
    run(db, `UPDATE ${at(owner).factors} SET last_counter = ?, failed_attempts = 0, locked_until = NULL WHERE ${at(owner).col} = ?`, counter, owner.id);
  }

  return {
    employeeOwner,
    // The signed-in person as the owner of a factor. An administrator who set up an authenticator before getting an
    // employee record keeps it: it moves to the employee record on the next request.
    ownerFor({ employee, sub, email }) {
      const account = { type: "account", id: sub, email: email ?? sub };
      if (!employee) return account;
      const owner = employeeOwner(employee);
      const old = factor(account);
      if (old?.status === "active" && factor(owner)?.status !== "active") {
        tx(db, () => {
          dropFactor(owner);
          run(db, "INSERT INTO mfa_factors(employee_id, secret_enc, status, last_counter, failed_attempts, locked_until, created_at, confirmed_at) SELECT ?, secret_enc, status, last_counter, failed_attempts, locked_until, created_at, confirmed_at FROM mfa_account_factors WHERE subject = ?", owner.id, sub);
          run(db, "INSERT INTO mfa_recovery_codes(id, employee_id, code_hash, used_at) SELECT id, ?, code_hash, used_at FROM mfa_account_recovery_codes WHERE subject = ?", owner.id, sub);
          dropFactor(account);
        });
      }
      return owner;
    },
    status(owner) {
      const f = factor(owner);
      return { enrolled: f?.status === "active", pending: f?.status === "pending", confirmedAt: f?.confirmed_at ?? null, recoveryCodesRemaining: f?.status === "active" ? one(db, `SELECT COUNT(*) AS n FROM ${at(owner).codes} WHERE ${at(owner).col} = ? AND used_at IS NULL`, owner.id).n : 0 };
    },
    enroll(owner, actor) {
      if (!owner) throw forbidden("No employee record is linked to this account", "EMPLOYEE_NOT_LINKED");
      const f = factor(owner);
      if (f?.status === "active") throw conflict("MFA is already enrolled; ask an administrator to reset it", "MFA_ALREADY_ENROLLED");
      const secret = generateSecret();
      run(db, `INSERT INTO ${at(owner).factors}(${at(owner).col}, secret_enc, status, created_at) VALUES (?,?, 'pending', ?) ON CONFLICT(${at(owner).col}) DO UPDATE SET secret_enc = excluded.secret_enc, created_at = excluded.created_at, failed_attempts = 0`, owner.id, seal(secret), ts());
      audit.append({ ...actor, action: "mfa.enroll.started", ...target(owner) });
      const secretBase32 = base32Encode(secret);
      return { secret: secretBase32, otpauthUri: otpauthUri({ issuer: issuerLabel, account: owner.email, secretBase32 }), algorithm: "SHA1", digits: 6, period: 30, note: "Shown once. Scan with Google Authenticator or enter the key manually, then confirm with a code." };
    },
    confirm(owner, body, sid, actor) {
      object(body);
      const f = factor(owner);
      if (!f || f.status !== "pending") throw conflict("No pending MFA enrollment", "MFA_NOT_PENDING");
      checkCode(owner, f, str(body, "code", { max: 12 }), actor);
      const codes = Array.from({ length: RECOVERY_COUNT }, newRecoveryCode);
      tx(db, () => {
        run(db, `UPDATE ${at(owner).factors} SET status = 'active', confirmed_at = ? WHERE ${at(owner).col} = ?`, ts(), owner.id);
        run(db, `DELETE FROM ${at(owner).codes} WHERE ${at(owner).col} = ?`, owner.id);
        for (const c of codes) run(db, `INSERT INTO ${at(owner).codes}(id, ${at(owner).col}, code_hash) VALUES (?,?,?)`, randomUUID(), owner.id, hashCode(c));
        markSession(sid);
      });
      audit.append({ ...actor, action: "mfa.enroll.confirmed", ...target(owner) });
      return { enrolled: true, recoveryCodes: codes, note: "Store these recovery codes offline; each works once and they are not shown again." };
    },
    verify(owner, body, sid, actor) {
      object(body);
      const f = factor(owner);
      if (!f || f.status !== "active") throw conflict("MFA is not enrolled", "MFA_NOT_ENROLLED");
      checkCode(owner, f, str(body, "code", { max: 12 }), actor);
      markSession(sid);
      audit.append({ ...actor, action: "mfa.verify.ok", ...target(owner) });
      return { verified: true };
    },
    // Lost authenticator: a one-time recovery code verifies this session and forces enrollment of a new factor.
    recover(owner, body, sid, actor) {
      object(body);
      const f = factor(owner);
      if (!f || f.status !== "active") throw conflict("MFA is not enrolled", "MFA_NOT_ENROLLED");
      assertNotLocked(f);
      const code = str(body, "recoveryCode", { max: 20 });
      const row = one(db, `SELECT id FROM ${at(owner).codes} WHERE ${at(owner).col} = ? AND code_hash = ? AND used_at IS NULL`, owner.id, hashCode(code));
      if (!row) throw recordFailure(owner, f, actor, "invalid_recovery_code");
      tx(db, () => {
        dropFactor(owner);
        markSession(sid);
      });
      audit.append({ ...actor, action: "mfa.recovery.used", ...target(owner) });
      return { verified: true, reenrollRequired: true, note: "The old authenticator and remaining recovery codes were invalidated; enroll a new authenticator now." };
    },
    adminReset(employeeId, actor) {
      const owner = { type: "employee", id: employeeId };
      const had = Boolean(factor(owner));
      tx(db, () => {
        dropFactor(owner);
        run(db, "UPDATE sessions SET mfa_verified_at = NULL WHERE employee_id = ?", employeeId);
      });
      audit.append({ ...actor, action: "mfa.reset", targetType: "employee", targetId: employeeId, detail: { hadFactor: had } });
      return { reset: true, hadFactor: had };
    },
    isSessionVerified: (sid) => Boolean(sid && one(db, "SELECT 1 FROM sessions WHERE id = ? AND mfa_verified_at IS NOT NULL", sid)),
    isEnrolled: (owner) => factor(owner)?.status === "active",
  };
}
