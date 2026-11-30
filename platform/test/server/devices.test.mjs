// Enrollment, signed device authentication, device trust. TEMPORARY / TEST DATA.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, enrollDevice, newDeviceKey, signRequest, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin, emp;
before(async () => {
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc });
  admin = adminToken(kc);
  emp = await createActiveEmployee(ctx, kc, { email: "dev-owner@test.invalid", kcId: "kc-dev-owner" });
});
after(async () => { await ctx.cleanup(); await kc.close(); });

const hw = (serial) => ({ serial, hostname: `TEST-${serial}`, osName: "Windows 11", osVersion: "10.0.26100", tpmPresent: true, manufacturer: "TEST", model: "TEST" });
const code = (r) => r.json?.error?.code;

describe("enrollment tokens", () => {
  test("a token is one-time: the second enrollment is refused", async () => {
    const tok = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: emp.id, expiresInMinutes: 10 } });
    assert.equal(tok.status, 201);
    const k1 = newDeviceKey();
    const first = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: tok.json.token, publicKeyPem: k1.publicKeyPem, hardware: hw("ONCE-1"), agentVersion: "1.0.0" } });
    assert.equal(first.status, 201);
    assert.equal(first.json.status, "pending_approval");
    assert.match(first.json.serverSigningPublicKeyPem, /BEGIN PUBLIC KEY/);
    const second = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: tok.json.token, publicKeyPem: newDeviceKey().publicKeyPem, hardware: hw("ONCE-2"), agentVersion: "1.0.0" } });
    assert.equal(second.status, 401);
    assert.equal(code(second), "invalid_enrollment_token");
  });
  test("concurrent use of one token enrolls exactly one device", async () => {
    const tok = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: emp.id } });
    const attempts = await Promise.all([1, 2, 3, 4].map((i) => ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: tok.json.token, publicKeyPem: newDeviceKey().publicKeyPem, hardware: hw(`RACE-${i}`), agentVersion: "1" } })));
    assert.equal(attempts.filter((a) => a.status === 201).length, 1);
  });
  test("expired, unknown and malformed enrollments are refused; the token is stored hashed", async () => {
    const tok = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: emp.id, expiresInMinutes: 1 } });
    ctx.app.db.prepare("UPDATE enrollment_tokens SET expires_at = ?").run(new Date(Date.now() - 1000).toISOString());
    const expired = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: tok.json.token, publicKeyPem: newDeviceKey().publicKeyPem, hardware: hw("EXP-1") } });
    assert.equal(code(expired), "invalid_enrollment_token");
    const unknown = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: "nope", publicKeyPem: newDeviceKey().publicKeyPem, hardware: hw("EXP-2") } });
    assert.equal(code(unknown), "invalid_enrollment_token");
    const t2 = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: emp.id } });
    const badKey = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: t2.json.token, publicKeyPem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", hardware: hw("BAD-KEY") } });
    assert.equal(code(badKey), "validation_error");
    const stored = ctx.app.db.prepare("SELECT token_hash FROM enrollment_tokens WHERE id = ?").get(t2.json.id);
    assert.notEqual(stored.token_hash, t2.json.token);
    assert.match(stored.token_hash, /^[0-9a-f]{64}$/);
  });
  test("tokens are only issued to active employees", async () => {
    const created = await ctx.api("POST", "/admin/employees", { token: admin, body: { email: "inactive@test.invalid", displayName: "Inactive (TEST DATA)" } });
    const r = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId: created.json.id } });
    assert.equal(code(r), "employee_not_active");
  });
});

describe("signed device requests", () => {
  let device;
  before(async () => { device = await approvedDevice(ctx, kc, emp.id, { serial: "SIGNED-1" }); });

  test("a correctly signed request succeeds (IEEE P1363 and DER signature encodings)", async () => {
    assert.equal((await agentCall(ctx, device, "GET", "/agent/status")).status, 200);
    assert.equal((await agentCall(ctx, device, "GET", "/agent/status", undefined, { encoding: "der" })).status, 200);
  });
  test("bad signature (wrong key, tampered body, tampered path) is rejected", async () => {
    const wrong = await agentCall(ctx, device, "GET", "/agent/status", undefined, { signWith: newDeviceKey().privateKey });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.json.error.code, "invalid_signature");
    const body = { events: [] };
    const headers = signRequest(device, { method: "POST", path: "/api/v1/agent/events", body: JSON.stringify(body) });
    const tampered = await agentCall(ctx, device, "POST", "/agent/events", { events: [{ type: "x", severity: "info", occurredAt: new Date().toISOString(), data: {} }] }, { headers });
    assert.equal(tampered.json.error.code, "invalid_signature");
    const h2 = signRequest(device, { method: "GET", path: "/api/v1/agent/status" });
    const wrongPath = await agentCall(ctx, device, "GET", "/agent/policy", undefined, { headers: h2 });
    assert.equal(wrongPath.json.error.code, "invalid_signature");
  });
  test("stale and future timestamps are rejected", async () => {
    const stale = await agentCall(ctx, device, "GET", "/agent/status", undefined, { timestamp: new Date(Date.now() - 6 * 60_000).toISOString() });
    assert.equal(stale.status, 401);
    assert.equal(stale.json.error.code, "timestamp_out_of_window");
    const future = await agentCall(ctx, device, "GET", "/agent/status", undefined, { timestamp: new Date(Date.now() + 6 * 60_000).toISOString() });
    assert.equal(future.json.error.code, "timestamp_out_of_window");
    const ok = await agentCall(ctx, device, "GET", "/agent/status", undefined, { timestamp: new Date(Date.now() - 4 * 60_000).toISOString() });
    assert.equal(ok.status, 200);
  });
  test("a replayed nonce is rejected, even with a valid signature", async () => {
    const headers = signRequest(device, { method: "GET", path: "/api/v1/agent/status", nonce: `replay-${randomUUID()}` });
    assert.equal((await agentCall(ctx, device, "GET", "/agent/status", undefined, { headers })).status, 200);
    const replay = await agentCall(ctx, device, "GET", "/agent/status", undefined, { headers });
    assert.equal(replay.status, 401);
    assert.equal(replay.json.error.code, "nonce_replay");
  });
  test("missing headers and unknown devices are rejected without revealing which", async () => {
    const none = await ctx.api("GET", "/agent/policy");
    assert.equal(none.json.error.code, "device_auth_required");
    const ghost = { id: randomUUID(), key: newDeviceKey() };
    assert.equal((await agentCall(ctx, ghost, "GET", "/agent/policy")).json.error.code, "device_auth_invalid");
  });
  test("the report and event endpoints accept signed data and validate it", async () => {
    const rep = await agentCall(ctx, device, "POST", "/agent/report", { inventory: { installedApps: [{ name: "TEST App", version: "1.0", publisher: "TEST", source: "msi" }] }, compliance: { checks: [{ id: "firewall", status: "pass", detail: "on" }, { id: "disk-encryption", status: "fail", detail: "off" }] }, agentVersion: "1.0.1" });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.compliance, "non_compliant");
    const ev = await agentCall(ctx, device, "POST", "/agent/events", { events: [{ type: "defender.disabled", severity: "critical", occurredAt: new Date().toISOString(), data: { note: "TEST" } }] });
    assert.equal(ev.status, 202);
    const badEv = await agentCall(ctx, device, "POST", "/agent/events", { events: [{ type: "x", severity: "bogus", occurredAt: "yesterday", data: {} }] });
    assert.equal(badEv.status, 400);
    const detail = await ctx.api("GET", `/admin/devices/${device.id}`, { token: admin });
    assert.equal(detail.json.compliance.overall, "non_compliant");
    assert.equal(detail.json.inventory.installedApps[0].name, "TEST App");
    assert.equal(detail.json.recentEvents[0].type, "defender.disabled");
    assert.equal(detail.json.health.connectivity, "online");
    const nc = await ctx.api("GET", "/admin/reports/non-compliant", { token: admin });
    assert.ok(nc.json.items.some((d) => d.id === device.id));
  });
});

describe("device trust lifecycle", () => {
  test("pending devices are not trusted until approved; reject and revoke are final", async () => {
    const d = await enrollDevice(ctx, kc, emp.id, { serial: "LIFE-1" });
    const pending = await agentCall(ctx, d, "GET", "/agent/policy");
    assert.equal(pending.status, 409);
    assert.equal(pending.json.error.code, "device_pending_approval");
    assert.equal((await agentCall(ctx, d, "GET", "/agent/status")).json.status, "pending_approval");
    assert.equal((await ctx.api("POST", `/admin/devices/${d.id}/approve`, { token: admin })).json.status, "approved");
    assert.equal((await agentCall(ctx, d, "GET", "/agent/policy")).status, 200);
    assert.equal((await ctx.api("POST", `/admin/devices/${d.id}/suspend`, { token: admin })).json.status, "suspended");
    const sus = await agentCall(ctx, d, "GET", "/agent/policy");
    assert.equal(sus.status, 403);
    assert.equal(sus.json.error.code, "device_suspended");
    assert.equal((await ctx.api("POST", `/admin/devices/${d.id}/approve`, { token: admin })).json.status, "approved");
    await ctx.api("POST", `/admin/devices/${d.id}/revoke`, { token: admin, body: { reason: "TEST lost laptop" } });
    const rev = await agentCall(ctx, d, "GET", "/agent/policy");
    assert.equal(rev.status, 403);
    assert.equal(rev.json.error.code, "device_revoked");
    assert.equal((await ctx.api("POST", `/admin/devices/${d.id}/approve`, { token: admin })).status, 409);
    const rej = await enrollDevice(ctx, kc, emp.id, { serial: "LIFE-2" });
    await ctx.api("POST", `/admin/devices/${rej.id}/reject`, { token: admin });
    assert.equal((await agentCall(ctx, rej, "GET", "/agent/policy")).json.error.code, "device_rejected");
  });
  test("a duplicate serial cannot enroll while a live device holds it", async () => {
    await enrollDevice(ctx, kc, emp.id, { serial: "DUP-1" });
    await assert.rejects(enrollDevice(ctx, kc, emp.id, { serial: "DUP-1" }), /device_already_enrolled/);
  });
  test("deactivating the employee stops the device even though it is approved", async () => {
    const e2 = await createActiveEmployee(ctx, kc, { email: "leaver@test.invalid", kcId: "kc-leaver" });
    const d = await approvedDevice(ctx, kc, e2.id, { serial: "LEAVER-1" });
    assert.equal((await agentCall(ctx, d, "GET", "/agent/policy")).status, 200);
    await ctx.api("POST", `/admin/employees/${e2.id}/deactivate`, { token: admin });
    const r = await agentCall(ctx, d, "GET", "/agent/policy");
    assert.equal(r.status, 403);
    assert.equal(r.json.error.code, "employee_not_active");
  });
  test("device actions are audited", async () => {
    const log = await ctx.api("GET", "/admin/audit?actionPrefix=device.", { token: admin });
    const actions = new Set(log.json.items.map((i) => i.action));
    for (const a of ["device.enroll", "device.approve", "device.revoke", "device.suspend", "device.reject", "device.auth.bad_signature", "device.auth.nonce_replay"]) assert.ok(actions.has(a), a);
    assert.equal((await ctx.api("GET", "/admin/audit/verify", { token: admin })).json.ok, true);
  });
});

describe("an employee login never makes a device trusted", () => {
  test("a valid employee JWT cannot call agent endpoints or install onto an unapproved device", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "trust@test.invalid", kcId: "kc-trust" });
    const jwt = kc.mint({ sub: "kc-trust", roles: ["employee"], email: "trust@test.invalid" });
    const asBearer = await ctx.api("GET", "/agent/policy", { token: jwt });
    assert.equal(asBearer.status, 401);
    assert.equal(asBearer.json.error.code, "device_auth_required");
    const pendingDevice = await enrollDevice(ctx, kc, e.id, { serial: "TRUST-1" });
    // Device id sent alongside the employee's bearer token still does not authenticate the device.
    const forged = await ctx.api("GET", "/agent/policy", { token: jwt, headers: { "x-device-id": pendingDevice.id } });
    assert.equal(forged.status, 401);
    const cat = await ctx.api("GET", `/portal/catalog?deviceId=${pendingDevice.id}`, { token: jwt });
    assert.equal(cat.status, 200);
    assert.equal(cat.json.deviceTrusted, false);
    const req = await ctx.api("POST", "/portal/install-requests", { token: jwt, body: { packageId: randomUUID(), deviceId: pendingDevice.id } });
    assert.equal(req.status, 403);
    assert.equal(req.json.error.code, "device_not_trusted");
    // Someone else's device is not usable either.
    const other = await approvedDevice(ctx, kc, emp.id, { serial: "TRUST-OTHER" });
    const stolen = await ctx.api("POST", "/portal/install-requests", { token: jwt, body: { packageId: randomUUID(), deviceId: other.id } });
    assert.equal(stolen.json.error.code, "device_not_trusted");
  });
});
