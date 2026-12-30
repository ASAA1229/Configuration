// Gap closure: TOTP (RFC 6238), MFA enrollment/recovery/reset/gating, idle session expiry, onboard/offboard,
// package revocation. TEMPORARY / TEST DATA: generated keys, fake identity provider, temp directories.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";
import { base32Decode, base32Encode, hotp, totp } from "../../server/totp.mjs";

let kc, ctx, admin;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

const empToken = (sub, email, sid) => kc.mint({ sub, roles: ["employee"], email, ...(sid ? { sid } : {}) });
const code = (secretB32, offsetSec = 0) => totp(base32Decode(secretB32), Date.now() + offsetSec * 1000);

describe("TOTP primitives (RFC 6238 / RFC 4226)", () => {
  const key = Buffer.from("12345678901234567890");
  test("RFC 6238 SHA1 test vectors", () => {
    assert.equal(hotp(key, Math.floor(59 / 30), 8), "94287082");
    assert.equal(totp(key, 1111111109 * 1000, { digits: 8 }), "07081804");
    assert.equal(totp(key, 20000000000 * 1000, { digits: 8 }), "65353130");
  });
  test("base32 round trip (Google Authenticator key format)", () => {
    assert.equal(base32Encode(key), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert.deepEqual(base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), key);
  });
});

describe("MFA enrollment, verification, recovery and reset", () => {
  let emp, token, secret, recovery;
  before(async () => {
    emp = await createActiveEmployee(ctx, kc, { email: "mfa-user@test.invalid", kcId: "kc-mfa-user" });
    token = empToken("kc-mfa-user", "mfa-user@test.invalid");
  });

  test("enroll returns an otpauth URI and secret; the secret is not stored in clear", async () => {
    const r = await ctx.api("POST", "/me/mfa/enroll", { token });
    assert.equal(r.status, 201, r.text);
    assert.match(r.json.otpauthUri, /^otpauth:\/\/totp\/.+secret=[A-Z2-7]+.*algorithm=SHA1&digits=6&period=30/);
    secret = r.json.secret;
    const stored = ctx.app.db.prepare("SELECT secret_enc FROM mfa_factors WHERE employee_id = ?").get(emp.id).secret_enc;
    assert.ok(!stored.includes(secret));
  });
  test("an invalid code is rejected and the factor stays pending", async () => {
    const r = await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: "000000" } });
    assert.equal(r.status, 401);
    assert.equal(r.json.error.code, "mfa_invalid_code");
    assert.equal((await ctx.api("GET", "/me/mfa", { token })).json.enrolled, false);
  });
  test("an expired code (10 minutes old) is rejected", async () => {
    const r = await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(secret, -600) } });
    assert.equal(r.status, 401);
  });
  test("a non-numeric code is rejected", async () => {
    assert.equal((await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: "abcdef" } })).status, 401);
  });
  test("a valid code confirms enrollment and returns 10 one-time recovery codes", async () => {
    const r = await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(secret) } });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.recoveryCodes.length, 10);
    recovery = r.json.recoveryCodes;
    const st = (await ctx.api("GET", "/me/mfa", { token })).json;
    assert.equal(st.enrolled, true);
    assert.equal(st.recoveryCodesRemaining, 10);
    const rows = ctx.app.db.prepare("SELECT code_hash FROM mfa_recovery_codes WHERE employee_id = ?").all(emp.id);
    assert.ok(rows.every((x) => !recovery.some((c) => x.code_hash.includes(c))), "recovery codes are stored hashed");
  });
  test("re-enrolling an active factor is refused", async () => {
    assert.equal((await ctx.api("POST", "/me/mfa/enroll", { token })).json.error.code, "mfa_already_enrolled");
  });
  test("a code already used is refused (replay protection); the next step is accepted", async () => {
    const used = code(secret);
    assert.equal((await ctx.api("POST", "/me/mfa/verify", { token, body: { code: used } })).status, 401);
    assert.equal((await ctx.api("POST", "/me/mfa/verify", { token, body: { code: code(secret, 30) } })).status, 200);
  });
  test("repeated invalid codes lock the factor", async () => {
    let last;
    for (let i = 0; i < 5; i++) last = await ctx.api("POST", "/me/mfa/verify", { token, body: { code: "111111" } });
    assert.equal(last.status, 401);
    const locked = await ctx.api("POST", "/me/mfa/verify", { token, body: { code: code(secret, 60) } });
    assert.equal(locked.status, 429);
    assert.equal(locked.json.error.code, "mfa_locked");
  });
  test("admin MFA reset clears the lock and factor; non-admin cannot reset", async () => {
    assert.equal((await ctx.api("POST", `/admin/employees/${emp.id}/mfa/reset`, { token })).status, 403);
    const r = await ctx.api("POST", `/admin/employees/${emp.id}/mfa/reset`, { token: admin });
    assert.equal(r.status, 200);
    assert.equal(r.json.hadFactor, true);
    assert.equal((await ctx.api("GET", `/admin/employees/${emp.id}/mfa`, { token: admin })).json.enrolled, false);
    const audit = await ctx.api("GET", "/admin/audit?action=mfa.reset", { token: admin });
    assert.ok(audit.json.items.length >= 1);
  });
  test("lost authenticator: a recovery code works once, invalidates the old factor and forces re-enrollment", async () => {
    const e = await ctx.api("POST", "/me/mfa/enroll", { token });
    const s2 = e.json.secret;
    const c = await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(s2) } });
    const codes = c.json.recoveryCodes;
    assert.equal((await ctx.api("POST", "/me/mfa/recover", { token, body: { recoveryCode: "AAAAA-AAAAA" } })).status, 401);
    const ok = await ctx.api("POST", "/me/mfa/recover", { token, body: { recoveryCode: codes[0].toLowerCase() } });
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.json.reenrollRequired, true);
    assert.equal((await ctx.api("GET", "/me/mfa", { token })).json.enrolled, false);
    // the same recovery code cannot be used again, and the old authenticator no longer verifies
    assert.equal((await ctx.api("POST", "/me/mfa/recover", { token, body: { recoveryCode: codes[0] } })).status, 409);
    assert.equal((await ctx.api("POST", "/me/mfa/verify", { token, body: { code: code(s2, 30) } })).status, 409);
  });
});

describe("MFA gating (REQUIRE_PLATFORM_MFA) and session expiry", () => {
  let gated, kc2;
  let offsetMs = 0;
  before(async () => {
    kc2 = await startFakeKeycloak();
    gated = await startApp({ keycloak: kc2, configOverrides: { requireMfa: true, sessionIdleMinutes: 10 }, deps: { now: () => new Date(Date.now() + offsetMs) } });
  });
  after(async () => { await gated.cleanup(); await kc2.close(); });

  test("an admin without a linked employee record needs a second factor too (account-factor.test.mjs has the whole path)", async () => {
    const r = await gated.api("GET", "/admin/employees", { token: adminToken(kc2) });
    assert.equal(r.status, 403);
    assert.equal(r.json.error.code, "mfa_enrollment_required");
  });
  test("employee flow: enrollment required, then verification per session", async () => {
    const mint = (sid) => kc2.mint({ sub: "kc-gate2", roles: ["employee"], email: "gate2@test.invalid", sid, expIn: 100000 });
    const adm = kc2.mint({ sub: "gate-admin", roles: ["config-admin"], azp: "config-admin", email: "gate-admin@test.invalid" });
    // the admin account itself needs a linked, MFA-enrolled employee in a gated deployment; bootstrap it via the DB (TEST DATA)
    const e = await gated.app.svc.employees.employees.create({ email: "gate2@test.invalid", displayName: "Gate Two (TEST DATA)", keycloakUserId: "kc-gate2" }, { actorType: "system" });
    await gated.app.svc.employees.employees.transition(e.id, "activate", { actorType: "system" });
    const t1 = mint("sid-one");
    assert.equal((await gated.api("GET", "/portal/me", { token: t1 })).json.error.code, "mfa_enrollment_required");
    const en = await gated.api("POST", "/me/mfa/enroll", { token: t1 });
    assert.equal(en.status, 201);
    assert.equal((await gated.api("POST", "/me/mfa/confirm", { token: t1, body: { code: code(en.json.secret) } })).status, 200);
    assert.equal((await gated.api("GET", "/portal/me", { token: t1 })).status, 200);
    // a different session of the same user has not verified yet
    const t2 = mint("sid-two");
    assert.equal((await gated.api("GET", "/portal/me", { token: t2 })).json.error.code, "mfa_required");
    assert.equal((await gated.api("POST", "/me/mfa/verify", { token: t2, body: { code: code(en.json.secret, 30) } })).status, 200);
    assert.equal((await gated.api("GET", "/portal/me", { token: t2 })).status, 200);
    void adm;
    // idle expiry: 11 minutes of inactivity revokes the session; a fresh session id works again after verification
    offsetMs = 11 * 60_000;
    const expired = await gated.api("GET", "/portal/me", { token: t2 });
    assert.equal(expired.status, 401);
    assert.match(expired.json.error.message, /idle/);
    assert.equal((await gated.api("GET", "/portal/me", { token: t2 })).status, 401, "stays revoked");
    offsetMs = 0;
  });
});

describe("onboarding and offboarding", () => {
  test("onboard activates, assigns role/department and issues a one-time enrollment token", async () => {
    const dep = (await ctx.api("POST", "/admin/departments", { token: admin, body: { name: "TEST Dept Onboard" } })).json;
    const e = (await ctx.api("POST", "/admin/employees", { token: admin, body: { email: "newhire@test.invalid", displayName: "New Hire (TEST DATA)", keycloakUserId: "kc-newhire" } })).json;
    assert.equal(e.status, "created");
    const r = await ctx.api("POST", `/admin/employees/${e.id}/onboard`, { token: admin, body: { departmentId: dep.id, role: "analyst" } });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.employee.status, "active");
    assert.equal(r.json.employee.departmentId, dep.id);
    assert.ok(r.json.employee.assignments.some((a) => a.kind === "role" && a.value === "analyst"));
    assert.ok(r.json.enrollmentToken.token);
    assert.equal((await ctx.api("POST", `/admin/employees/${e.id}/onboard`, { token: admin, body: {} })).json.error.code, "invalid_lifecycle_transition");
    // a helpdesk user cannot onboard
    const help = kc.mint({ sub: "help", roles: ["config-helpdesk"], azp: "config-admin" });
    assert.equal((await ctx.api("POST", `/admin/employees/${e.id}/onboard`, { token: help })).status, 403);
  });

  test("offboard deactivates, revokes devices and sessions, resets MFA; revoked device is rejected", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "leaver@test.invalid", kcId: "kc-leaver" });
    const device = await approvedDevice(ctx, kc, e.id, { serial: "LEAVER-1" });
    assert.equal((await agentCall(ctx, device, "GET", "/agent/policy")).status, 200);
    const tok = empToken("kc-leaver", "leaver@test.invalid", "sid-leaver");
    const en = await ctx.api("POST", "/me/mfa/enroll", { token: tok });
    await ctx.api("POST", "/me/mfa/confirm", { token: tok, body: { code: code(en.json.secret) } });
    assert.equal((await ctx.api("GET", "/me", { token: tok })).status, 200);

    const r = await ctx.api("POST", `/admin/employees/${e.id}/offboard`, { token: admin, body: { reason: "TEST offboarding" } });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.json.employee.status, "deactivated");
    assert.deepEqual(r.json.devicesRevoked, [device.id]);
    // device: unauthorized now; session: revoked; MFA: gone
    const after = await agentCall(ctx, device, "GET", "/agent/policy");
    assert.equal(after.status, 403);
    assert.equal((await ctx.api("GET", "/me", { token: tok })).status, 401);
    assert.equal((await ctx.api("GET", `/admin/employees/${e.id}/mfa`, { token: admin })).json.enrolled, false);
    // a deactivated employee cannot enrol a new device
    assert.equal((await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: e.id } })).status, 409);
  });

  test("suspend then activate restores; admin can revoke all sessions", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "pause@test.invalid", kcId: "kc-pause" });
    const tok = empToken("kc-pause", "pause@test.invalid", "sid-pause");
    assert.equal((await ctx.api("GET", "/portal/me", { token: tok })).status, 200);
    assert.equal((await ctx.api("POST", `/admin/employees/${e.id}/suspend`, { token: admin })).status, 200);
    assert.equal((await ctx.api("GET", "/portal/me", { token: tok })).json.error.code, "employee_not_active");
    await ctx.api("POST", `/admin/employees/${e.id}/activate`, { token: admin });
    assert.equal((await ctx.api("GET", "/portal/me", { token: tok })).status, 200);
    const rv = await ctx.api("POST", `/admin/employees/${e.id}/sessions/revoke`, { token: admin });
    assert.equal(rv.json.revoked, 1);
    assert.equal((await ctx.api("GET", "/portal/me", { token: tok })).status, 401);
  });
});

describe("package revocation", () => {
  test("a revoked package leaves the catalog and agent list and cannot be downloaded", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "pkgrev@test.invalid", kcId: "kc-pkgrev" });
    const device = await approvedDevice(ctx, kc, e.id, { serial: "REV-1" });
    const bytes = Buffer.from("TEMPORARY / TEST DATA revoke bytes");
    const app = (await ctx.api("POST", "/admin/applications", { token: admin, body: { name: "TEST Revocable" } })).json;
    const pkg = (await ctx.api("POST", "/admin/packages", { token: admin, body: { applicationId: app.id, version: "1.0.0", file: "r.msi", installerType: "msi", sha256: createHash("sha256").update(bytes).digest("hex"), size: bytes.length, detection: { type: "registry", key: "HKLM\\SOFTWARE\\TEST\\R", value: "Version" } } })).json;
    assert.equal((await ctx.api("PUT", `/admin/packages/${pkg.id}/artifact`, { token: admin, raw: bytes, headers: { "content-type": "application/octet-stream" } })).status, 200);
    await ctx.api("POST", `/admin/packages/${pkg.id}/assignments`, { token: admin, body: { targetType: "employee", targetId: e.id, required: true } });
    assert.ok((await agentCall(ctx, device, "GET", "/agent/packages/assigned")).json.items.some((i) => i.packageId === pkg.id));
    assert.equal((await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`)).status, 200);

    assert.equal((await ctx.api("POST", `/admin/packages/${pkg.id}/revoke`, { token: admin, body: {} })).status, 400, "reason required");
    const help = kc.mint({ sub: "help", roles: ["config-helpdesk"], azp: "config-admin" });
    assert.equal((await ctx.api("POST", `/admin/packages/${pkg.id}/revoke`, { token: help, body: { reason: "x" } })).status, 403);
    const rv = await ctx.api("POST", `/admin/packages/${pkg.id}/revoke`, { token: admin, body: { reason: "TEST vulnerable build" } });
    assert.equal(rv.status, 200, rv.text);
    assert.equal(rv.json.status, "revoked");
    assert.equal((await ctx.api("POST", `/admin/packages/${pkg.id}/revoke`, { token: admin, body: { reason: "again" } })).status, 409);
    assert.ok(!(await agentCall(ctx, device, "GET", "/agent/packages/assigned")).json.items.some((i) => i.packageId === pkg.id));
    assert.equal((await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`)).status, 403);
    // and an install request for it is refused
    const tok = empToken("kc-pkgrev", "pkgrev@test.invalid");
    const req = await ctx.api("POST", "/portal/install-requests", { token: tok, body: { packageId: pkg.id, deviceId: device.id } });
    assert.equal(req.status, 403);
  });
});
