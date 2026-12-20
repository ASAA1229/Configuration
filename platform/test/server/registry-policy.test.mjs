// Registry policy end to end on the server: validation (lock-out protection), signed agent bundle, merge and
// the registry-baseline compliance check. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { verifyJson } from "../../core/index.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

const ROOT = "SOFTWARE\\Policies\\Microsoft\\Windows\\System";
const reg = (values, mode = "audit") => ({ type: "registrySettings", name: "TEST registry", mode, settings: { values } });
const val = (name, data, type = "dword") => ({ hive: "HKLM", path: ROOT, name, type, data });

test("unsafe registry policies are refused with 422 (lock-out protection) and nothing is stored", async () => {
  for (const bad of [
    { hive: "HKLM", path: "SYSTEM\\CurrentControlSet\\Services\\CfgAgent", name: "Start", type: "dword", data: 4 },
    { hive: "HKLM", path: ROOT, name: "ExcludedCredentialProviders", type: "string", data: "{x}" },
    { hive: "HKLM", path: "SOFTWARE\\Policies\\Microsoft\\PassportForWork", name: "Enabled", type: "dword", data: 0 },
  ]) {
    const r = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "reg-bad", document: reg([bad]) } });
    assert.equal(r.status, 422, bad.name);
    assert.match(JSON.stringify(r.json), /invalid_policy/i);
  }
  const list = await ctx.api("GET", "/admin/policies", { token: admin });
  assert.ok(!JSON.stringify(list.json).includes("reg-bad"));
});

test("an assigned registry policy reaches the agent inside the signed bundle, merged per value", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "reg1@test.invalid", kcId: "kc-reg1" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "REG-1" });
  assert.equal((await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "reg-org", document: reg([val("EnableSmartScreen", 1), val("Shared", 1)]) } })).status, 201);
  assert.equal((await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "reg-dev", document: reg([val("Shared", 0)], "enforce") } })).status, 201);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "reg-org", targetType: "all" } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "reg-dev", targetType: "device", targetId: d.id } });
  const b = (await agentCall(ctx, d, "GET", "/agent/policy")).json;
  assert.equal(b.policies.registry.mode, "enforce");
  assert.deepEqual(b.policies.registry.values.map((x) => `${x.name}=${x.data}`), ["EnableSmartScreen=1", "Shared=0"]);
  assert.ok(b.policies.meta.conflicts.some((c) => c.type === "registrySettings" && c.resolution === "per-value-precedence"));
  assert.equal(verifyJson({ version: b.version, issuedAt: b.issuedAt, policies: b.policies }, b.signature, d.enrollment.serverSigningPublicKeyPem), true);

  // Rollback of the device policy to audit is a new signed revision (history kept).
  await ctx.api("POST", "/admin/policies/reg-dev/versions", { token: admin, body: { document: reg([val("Shared", 0)], "audit") } });
  const b2 = (await agentCall(ctx, d, "GET", "/agent/policy")).json;
  assert.equal(b2.policies.registry.mode, "audit");
  assert.ok(b2.version > b.version);
});

test("a device reporting registry drift is non-compliant", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "reg2@test.invalid", kcId: "kc-reg2" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "REG-2" });
  const r = await agentCall(ctx, d, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks: [{ id: "firewall", status: "pass" }, { id: "registry-baseline", status: "fail", detail: "1 drifted: hklm\\...\\enablesmartscreen expected 1 found 0 (audit: not remediated)" }] } });
  assert.equal(r.status, 200);
  assert.equal(r.json.compliance, "non_compliant");
});
