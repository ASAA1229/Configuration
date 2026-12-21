// The non-compliant devices report uses the same freshness and policy rule as access decisions (access.mjs
// deviceCompliance): a device whose last "compliant" report is older than the limit, a device that never reported, and a
// device missing a check the policy requires are all listed. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { agentCall, approvedDevice, createActiveEmployee, enrollDevice, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx;
let clock = Date.now();
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc, deps: { now: () => new Date(clock) } }); });
after(async () => { await ctx.cleanup(); await kc.close(); });
// A new token per call: the test clock jumps by hours.
const admin = () => kc.mint({ sub: "admin-sub", roles: ["config-admin"], azp: "config-admin", email: "admin@test.invalid", expIn: 30 * 86400 });
const at = () => ({ timestamp: new Date(clock).toISOString() });
const report = (d, checks) => agentCall(ctx, d, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks }, agentVersion: "1" }, at());
const nonCompliant = async () => {
  const res = await ctx.api("GET", "/admin/reports/non-compliant", { token: admin() });
  assert.equal(res.status, 200, res.text);
  return new Map(res.json.items.map((i) => [i.id, i]));
};

test("a device whose compliant report goes stale appears in the non-compliant report", async () => {
  clock = Date.now();
  const e = await createActiveEmployee(ctx, kc, { email: "nc1@test.invalid", kcId: "kc-nc1" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "NC-1", hostname: "TEST-NC-1" });

  const never = (await nonCompliant()).get(d.id);
  assert.ok(never, "a device that never reported is listed");
  assert.equal(never.reportedAt, null);
  assert.deepEqual(never.failures, [{ id: "report", reason: "no-report" }]);

  await report(d, [{ id: "firewall", status: "pass" }]);
  assert.equal((await nonCompliant()).has(d.id), false, "fresh compliant report");

  clock += 25 * 3600_000;
  const stale = (await nonCompliant()).get(d.id);
  assert.ok(stale, "a 25-hour-old compliant report is listed");
  assert.equal(stale.hostname, "TEST-NC-1");
  assert.equal(stale.employeeId, e.id);
  assert.deepEqual(stale.failures, [{ id: "report-age", reason: "stale-report" }]);
  assert.deepEqual(stale.failedChecks, []);

  await report(d, [{ id: "firewall", status: "pass" }]);
  assert.equal((await nonCompliant()).has(d.id), false, "a fresh report clears it");
});

test("agent-reported failures and checks the policy requires but the report omits are both listed", async () => {
  clock = Date.now();
  const e = await createActiveEmployee(ctx, kc, { email: "nc2@test.invalid", kcId: "kc-nc2" });
  const failing = await approvedDevice(ctx, kc, e.id, { serial: "NC-2", hostname: "TEST-NC-2" });
  const missing = await approvedDevice(ctx, kc, e.id, { serial: "NC-3", hostname: "TEST-NC-3" });
  const created = await ctx.api("POST", "/admin/policies", { token: admin(), body: { name: "nc-baseline", document: { type: "securityBaseline", name: "TEST", mode: "audit", settings: { diskEncryption: true } } } });
  assert.equal(created.status, 201, created.text);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin(), body: { policyName: "nc-baseline", targetType: "all" } });

  await report(failing, [{ id: "disk-encryption", status: "fail", detail: "off" }]);
  await report(missing, [{ id: "firewall", status: "pass" }]);
  const items = await nonCompliant();
  assert.deepEqual(items.get(failing.id).failedChecks.map((c) => c.id), ["disk-encryption"]);
  assert.ok(items.get(failing.id).failures.length > 0);
  assert.deepEqual(items.get(missing.id).failures, [{ id: "disk-encryption", reason: "missing" }]);
});

test("devices that are not approved (pending, suspended) are not in the report", async () => {
  clock = Date.now();
  const e = await createActiveEmployee(ctx, kc, { email: "nc4@test.invalid", kcId: "kc-nc4" });
  const pending = await enrollDevice(ctx, kc, e.id, { serial: "NC-4", hostname: "TEST-NC-4" });
  const suspended = await approvedDevice(ctx, kc, e.id, { serial: "NC-5", hostname: "TEST-NC-5" });
  assert.equal((await nonCompliant()).has(suspended.id), true, "approved and never reported");
  const s = await ctx.api("POST", `/admin/devices/${suspended.id}/suspend`, { token: admin(), body: { reason: "TEST" } });
  assert.equal(s.status, 200, s.text);
  const items = await nonCompliant();
  assert.equal(items.has(pending.id), false);
  assert.equal(items.has(suspended.id), false);
});
