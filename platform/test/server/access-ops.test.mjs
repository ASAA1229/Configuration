// Application access decisions, tamper containment and API backups. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin, tamperCtx;
before(async () => {
  kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc);
  tamperCtx = await startApp({ keycloak: kc, configOverrides: { autoSuspendOnTamper: true } });
});
after(async () => { await ctx.cleanup(); await tamperCtx.cleanup(); await kc.close(); });

const publishAccessPolicy = async (rules, mode = "enforce", name = "access") => {
  const r = await ctx.api("POST", "/admin/policies", { token: admin, body: { name, document: { type: "applicationAccess", name: "TEST access", mode, settings: { defaultAccess: "allow", rules } } } });
  assert.equal(r.status, 201, r.text);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: name, targetType: "all" } });
};
const report = (d, status) => agentCall(ctx, d, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks: [{ id: "firewall", status, detail: "t" }] }, agentVersion: "1" });

test("access decisions: trust, compliance and policy rules (enforce), audited", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "acc1@test.invalid", kcId: "kc-acc1" });
  const dev = await approvedDevice(ctx, kc, e.id, { serial: "ACC-1" });
  await publishAccessPolicy([{ app: "Microsoft Teams", requireCompliantDevice: true }, { app: "Payroll", deny: true }]);
  await report(dev, "pass");
  const ok = await agentCall(ctx, dev, "GET", "/agent/access?app=Microsoft%20Teams");
  assert.equal(ok.status, 200);
  assert.equal(ok.json.allowed, true);
  const denied = await agentCall(ctx, dev, "GET", "/agent/access?app=payroll");
  assert.equal(denied.json.allowed, false);
  assert.deepEqual(denied.json.reasons, ["denied"]);
  assert.equal((await agentCall(ctx, dev, "GET", "/agent/access?app=Unlisted")).json.allowed, true);
  await report(dev, "fail");
  const nc = await agentCall(ctx, dev, "GET", "/agent/access?app=Microsoft%20Teams");
  assert.equal(nc.json.allowed, false);
  assert.deepEqual(nc.json.reasons, ["device-not-compliant"]);
  const audit = await ctx.api("GET", "/admin/audit?pageSize=50", { token: admin });
  assert.ok(JSON.stringify(audit.json).includes("access.deny"));
  assert.equal((await agentCall(ctx, dev, "GET", "/agent/access")).status, 400);
});

test("audit mode logs the violation but allows; hard trust failures are never relaxed", async () => {
  const ctx = await startApp({ keycloak: kc });   // isolated: policies merge, and the strictest mode wins
  try {
  const e = await createActiveEmployee(ctx, kc, { email: "acc2@test.invalid", kcId: "kc-acc2" });
  const dev = await approvedDevice(ctx, kc, e.id, { serial: "ACC-2" });
  const r = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "audit-access", document: { type: "applicationAccess", name: "audit", mode: "audit", settings: { defaultAccess: "allow", rules: [{ app: "Audit App", deny: true }] } } } });
  assert.equal(r.status, 201);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "audit-access", targetType: "device", targetId: dev.id } });
  const d = await ctx.api("POST", "/admin/access/evaluate", { token: admin, body: { app: "Audit App", deviceId: dev.id } });
  assert.equal(d.json.allowed, true);
  assert.deepEqual(d.json.reasons, ["denied"]);
  assert.equal(d.json.enforced, false);
  await ctx.api("POST", `/admin/devices/${dev.id}/suspend`, { token: admin });
  const s = await ctx.api("POST", "/admin/access/evaluate", { token: admin, body: { app: "Audit App", deviceId: dev.id } });
  assert.equal(s.json.allowed, false);
  assert.deepEqual(s.json.reasons, ["device-suspended"]);
  const none = await ctx.api("POST", "/admin/access/evaluate", { token: admin, body: { app: "Audit App" } });
  assert.equal(none.json.allowed, false);
  assert.ok(none.json.reasons.includes("device-unknown"));
  } finally { await ctx.cleanup(); }
});

test("department-restricted app: allowed department passes, other department denied; offboarded employee denied", async () => {
  const fin = (await ctx.api("POST", "/admin/departments", { token: admin, body: { name: "Finance" } })).json;
  const hr = (await ctx.api("POST", "/admin/departments", { token: admin, body: { name: "HR" } })).json;
  const a = await createActiveEmployee(ctx, kc, { email: "fin@test.invalid", kcId: "kc-fin" });
  const b = await createActiveEmployee(ctx, kc, { email: "hr@test.invalid", kcId: "kc-hr" });
  await ctx.api("PATCH", `/admin/employees/${a.id}`, { token: admin, body: { departmentId: fin.id } });
  await ctx.api("PATCH", `/admin/employees/${b.id}`, { token: admin, body: { departmentId: hr.id } });
  const da = await approvedDevice(ctx, kc, a.id, { serial: "DEP-A" });
  const db = await approvedDevice(ctx, kc, b.id, { serial: "DEP-B" });
  await publishAccessPolicy([{ app: "Ledger", allowDepartments: ["Finance"] }], "enforce", "dept-access");
  assert.equal((await agentCall(ctx, da, "GET", "/agent/access?app=Ledger")).json.allowed, true);
  const bad = await agentCall(ctx, db, "GET", "/agent/access?app=Ledger");
  assert.deepEqual([bad.json.allowed, bad.json.reasons], [false, ["department-not-allowed"]]);
  await ctx.api("POST", `/admin/employees/${a.id}/offboard`, { token: admin, body: {} });
  const gone = await ctx.api("POST", "/admin/access/evaluate", { token: admin, body: { app: "Ledger", employeeId: a.id, deviceId: da.id } });
  assert.equal(gone.json.allowed, false);
});

test("portal access check is limited to the employee's own device; evaluate needs a staff role", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "own@test.invalid", kcId: "kc-own" });
  await createActiveEmployee(ctx, kc, { email: "other@test.invalid", kcId: "kc-other" });
  const dev = await approvedDevice(ctx, kc, e.id, { serial: "OWN-1" });
  const tok = kc.mint({ sub: "kc-own", roles: ["employee"], azp: "config-portal", email: "own@test.invalid" });
  const otherTok = kc.mint({ sub: "kc-other", roles: ["employee"], azp: "config-portal", email: "other@test.invalid" });
  const mine = await ctx.api("GET", `/portal/access?app=Anything&deviceId=${dev.id}`, { token: tok });
  assert.equal(mine.status, 200);
  assert.equal(mine.json.deviceId, dev.id);
  const stolen = await ctx.api("GET", `/portal/access?app=Anything&deviceId=${dev.id}`, { token: otherTok });
  assert.equal(stolen.status, 403);
  assert.equal((await ctx.api("POST", "/admin/access/evaluate", { token: tok, body: { app: "x", deviceId: dev.id } })).status, 403);
});

test("tamper containment is opt-in: a critical tamper.* event suspends the device only when enabled", async () => {
  const ev = { events: [{ type: "tamper.integrity", severity: "critical", occurredAt: new Date().toISOString(), data: { file: "x" } }] };
  const e1 = await createActiveEmployee(ctx, kc, { email: "t1@test.invalid", kcId: "kc-t1" });
  const off = await approvedDevice(ctx, kc, e1.id, { serial: "TAMP-OFF" });
  const r1 = await agentCall(ctx, off, "POST", "/agent/events", ev);
  assert.equal(r1.status, 202);
  assert.equal(r1.json.deviceSuspended, undefined);
  assert.equal((await ctx.api("GET", `/admin/devices/${off.id}`, { token: admin })).json.status, "approved");

  const e2 = await createActiveEmployee(tamperCtx, kc, { email: "t2@test.invalid", kcId: "kc-t2" });
  const on = await approvedDevice(tamperCtx, kc, e2.id, { serial: "TAMP-ON" });
  const r2 = await agentCall(tamperCtx, on, "POST", "/agent/events", ev);
  assert.equal(r2.json.deviceSuspended, true);
  assert.equal((await tamperCtx.api("GET", `/admin/devices/${on.id}`, { token: admin })).json.status, "suspended");
  assert.equal((await agentCall(tamperCtx, on, "GET", "/agent/policy")).status, 403);
  const e3 = await createActiveEmployee(tamperCtx, kc, { email: "t3@test.invalid", kcId: "kc-t3" });
  const calm = await approvedDevice(tamperCtx, kc, e3.id, { serial: "TAMP-CALM" });
  await agentCall(tamperCtx, calm, "POST", "/agent/events", { events: [{ type: "tamper.acl", severity: "warning", occurredAt: new Date().toISOString(), data: {} }, { type: "service.crash", severity: "critical", occurredAt: new Date().toISOString(), data: {} }] });
  assert.equal((await tamperCtx.api("GET", `/admin/devices/${calm.id}`, { token: admin })).json.status, "approved");
});

test("API backup: admin creates a verified snapshot, it lists; helpdesk cannot", async () => {
  const made = await ctx.api("POST", "/admin/backups", { token: admin });
  assert.equal(made.status, 201);
  assert.match(made.json.name, /^configuration-\d{8}T\d{6}Z-[0-9a-f]{8}\.db$/);
  assert.match(made.json.sha256, /^[0-9a-f]{64}$/);
  const list = await ctx.api("GET", "/admin/backups", { token: admin });
  assert.ok(list.json.items.some((i) => i.name === made.json.name));
  const { DatabaseSync } = await import("node:sqlite");
  const snap = new DatabaseSync(`${ctx.dir}/backups/${made.json.name}`, { readOnly: true });
  assert.equal(snap.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  assert.ok(snap.prepare("SELECT COUNT(*) AS n FROM schema_migrations").get().n >= 3);
  snap.close();
  const helpdesk = kc.mint({ sub: "hd", roles: ["config-helpdesk"], azp: "config-admin", email: "hd@test.invalid" });
  assert.equal((await ctx.api("POST", "/admin/backups", { token: helpdesk })).status, 403);
  assert.equal((await ctx.api("GET", "/admin/backups", { token: helpdesk })).status, 403);
});
