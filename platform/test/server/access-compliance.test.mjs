// Access decisions use policy-evaluated, fresh compliance: a stale "compliant" report or a report that omits a check
// the policy requires no longer grants access to apps that require a compliant device. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx;
let clock = Date.now();
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc, deps: { now: () => new Date(clock) } }); });
// A new session per call: the test clock jumps by hours, which would expire an idle admin session.
const admin = () => kc.mint({ sub: "admin-sub", roles: ["config-admin"], azp: "config-admin", email: "admin@test.invalid", expIn: 30 * 86400 });
after(async () => { await ctx.cleanup(); await kc.close(); });

const policy = async (name, document) => {
  const created = await ctx.api("POST", "/admin/policies", { token: admin(), body: { name, document } });
  assert.equal(created.status, 201, created.text);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin(), body: { policyName: name, targetType: "all" } });
};
// Device requests are signed with the test clock so the server's timestamp window accepts them after the clock moves.
const at = () => ({ timestamp: new Date(clock).toISOString() });
const report = (d, checks) => agentCall(ctx, d, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks }, agentVersion: "1" }, at());
const teams = (d) => agentCall(ctx, d, "GET", "/agent/access?app=Teams", undefined, at());

test("a compliant report that goes stale stops granting access (default 24 h, or the policy's maxReportAgeHours)", async () => {
  clock = Date.now();
  const e = await createActiveEmployee(ctx, kc, { email: "fresh1@test.invalid", kcId: "kc-fresh1" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "FRESH-1" });
  await policy("acc-teams", { type: "applicationAccess", name: "TEST", mode: "enforce", settings: { defaultAccess: "allow", rules: [{ app: "Teams", requireCompliantDevice: true }] } });
  assert.equal((await teams(d)).json.allowed, false, "no report yet");
  assert.deepEqual((await teams(d)).json.complianceFailures, [{ id: "report", reason: "no-report" }]);
  await report(d, [{ id: "firewall", status: "pass" }]);
  assert.equal((await teams(d)).json.allowed, true);

  clock += 23 * 3600_000;
  assert.equal((await teams(d)).json.allowed, true, "still fresh at 23 h");
  clock += 2 * 3600_000;
  const stale = (await teams(d)).json;
  assert.equal(stale.allowed, false, "stale after 24 h");
  assert.deepEqual(stale.reasons, ["device-not-compliant"]);
  assert.deepEqual(stale.complianceFailures, [{ id: "report-age", reason: "stale-report" }]);

  await report(d, [{ id: "firewall", status: "pass" }]);
  assert.equal((await teams(d)).json.allowed, true, "a fresh report restores access");

  // a stricter policy window applies
  await policy("rules-2h", { type: "complianceRules", name: "TEST", mode: "audit", settings: { maxReportAgeHours: 2 } });
  clock += 3 * 3600_000;
  assert.equal((await teams(d)).json.allowed, false, "stale after the policy's 2 h");
});

test("a report that omits a check the security baseline requires is not compliant, whatever the agent concluded", async () => {
  clock = Date.now();
  const e = await createActiveEmployee(ctx, kc, { email: "fresh2@test.invalid", kcId: "kc-fresh2" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "FRESH-2" });
  await policy("baseline-bl", { type: "securityBaseline", name: "TEST", mode: "audit", settings: { diskEncryption: true } });
  const r = await report(d, [{ id: "firewall", status: "pass" }]);
  assert.equal(r.json.compliance, "compliant", "the agent's own verdict is unchanged in the report");
  const res = (await teams(d)).json;
  assert.equal(res.allowed, false);
  assert.deepEqual(res.complianceFailures, [{ id: "disk-encryption", reason: "missing" }]);
  await report(d, [{ id: "firewall", status: "pass" }, { id: "disk-encryption", status: "pass" }]);
  assert.equal((await teams(d)).json.allowed, true);
  await report(d, [{ id: "firewall", status: "pass" }, { id: "disk-encryption", status: "unknown" }]);
  assert.equal((await teams(d)).json.allowed, false, "unknown is not a pass");
});
