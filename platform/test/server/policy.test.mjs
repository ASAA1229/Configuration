// Policy versioning, targeting, signed bundles, rollback. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { verifyJson, canonicalize } from "../../core/index.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

const doc = (over = {}) => ({ type: "securityBaseline", name: "TEST baseline", mode: "enforce", settings: { diskEncryption: true, firewall: true, ...over } });
// The agent verifies Ed25519 over canonical {version, issuedAt, policies}; other envelope fields are informational.
const verifyBundle = (b, pem) => verifyJson({ version: b.version, issuedAt: b.issuedAt, policies: b.policies }, b.signature, pem);

test("policy bundle is signed with the server Ed25519 key and verifies with the enrollment-time public key", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "pol1@test.invalid", kcId: "kc-pol1" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "POL-1" });
  const created = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "baseline", document: doc() } });
  assert.equal(created.status, 201);
  assert.equal(created.json.version, 1);
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "baseline", targetType: "all" } });
  const res = await agentCall(ctx, d, "GET", "/agent/policy");
  assert.equal(res.status, 200);
  const b = res.json;
  assert.equal(typeof b.version, "number");
  assert.ok(b.issuedAt);
  assert.equal(b.policies.compliance.requireDiskEncryption, true);
  assert.equal(b.policies.compliance.requireFirewall, true);
  assert.equal(b.policies.apps.mode, "audit");
  assert.deepEqual(b.policies.packages, { uninstallUnassigned: false });
  assert.equal(b.policies.meta.sources[0].name, "baseline");
  assert.equal(verifyBundle(b, d.enrollment.serverSigningPublicKeyPem), true);
  // Any modification breaks the signature.
  const tampered = structuredClone(b);
  tampered.policies.compliance.requireFirewall = false;
  assert.equal(verifyBundle(tampered, d.enrollment.serverSigningPublicKeyPem), false);
  const wrongVersion = { ...b, version: b.version + 1 };
  assert.equal(verifyBundle(wrongVersion, d.enrollment.serverSigningPublicKeyPem), false);
  // The signature is over canonical JSON (what the agent recomputes).
  assert.equal(typeof canonicalize({ version: b.version, issuedAt: b.issuedAt, policies: b.policies }), "string");
  assert.ok(b.signature.length > 40);
});

test("assignment targeting: department, role, employee and device", async () => {
  const dep = (await ctx.api("POST", "/admin/departments", { token: admin, body: { name: "TEST DEPT Finance" } })).json;
  const a = await createActiveEmployee(ctx, kc, { email: "pol-a@test.invalid", kcId: "kc-pol-a" });
  const b = await createActiveEmployee(ctx, kc, { email: "pol-b@test.invalid", kcId: "kc-pol-b" });
  await ctx.api("PATCH", `/admin/employees/${a.id}`, { token: admin, body: { departmentId: dep.id } });
  await ctx.api("POST", "/admin/assignments", { token: admin, body: { employeeId: b.id, kind: "role", value: "auditor" } });
  const da = await approvedDevice(ctx, kc, a.id, { serial: "POL-A" });
  const db = await approvedDevice(ctx, kc, b.id, { serial: "POL-B" });
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "finance-only", document: doc({ screenLock: true }) } });
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "auditor-only", document: doc({ screenLock: true }) } });
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "device-only", document: doc({ screenLock: true }) } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "finance-only", targetType: "department", targetId: dep.id } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "auditor-only", targetType: "role", targetId: "auditor" } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "device-only", targetType: "device", targetId: db.id } });
  const names = async (dev) => (await agentCall(ctx, dev, "GET", "/agent/policy")).json.policies.meta.sources.map((p) => p.name).filter((n) => n.endsWith("-only")).sort();
  assert.deepEqual(await names(da), ["finance-only"]);
  assert.deepEqual(await names(db), ["auditor-only", "device-only"]);
  const dup = await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "finance-only", targetType: "department", targetId: dep.id } });
  assert.equal(dup.status, 409);
  const missing = await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "finance-only", targetType: "employee", targetId: "nope" } });
  assert.equal(missing.status, 404);
});

test("versioning, diff and rollback keep history and re-sign the rollback", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "pol-r@test.invalid", kcId: "kc-pol-r" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "POL-R" });
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "rollme", document: doc({ screenLockMinutes: 5 }) } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "rollme", targetType: "device", targetId: d.id } });
  const v2 = await ctx.api("POST", "/admin/policies/rollme/versions", { token: admin, body: { document: doc({ screenLockMinutes: 60 }), note: "TEST loosen" } });
  assert.equal(v2.json.version, 2);
  const get = async () => (await agentCall(ctx, d, "GET", "/agent/policy")).json;
  let bundle = await get();
  assert.equal(bundle.policies.meta.sources.find((p) => p.name === "rollme").version, 2);
  assert.equal(bundle.policies.compliance.maxScreenLockSeconds, 3600);
  const rev2 = bundle.version;
  const diff = await ctx.api("GET", "/admin/policies/rollme/diff?from=1&to=2", { token: admin });
  assert.equal(diff.status, 200);
  assert.ok(JSON.stringify(diff.json.changes).includes("screenLockMinutes"));
  // Rollback requires a reason, then publishes version 1's content as version 3.
  assert.equal((await ctx.api("POST", "/admin/policies/rollme/rollback", { token: admin, body: { toVersion: 1 } })).status, 400);
  assert.equal((await ctx.api("POST", "/admin/policies/rollme/rollback", { token: admin, body: { toVersion: 99, reason: "x" } })).status, 404);
  const rb = await ctx.api("POST", "/admin/policies/rollme/rollback", { token: admin, body: { toVersion: 1, reason: "TEST regression" } });
  assert.equal(rb.status, 201);
  assert.equal(rb.json.version, 3);
  assert.equal(rb.json.rolledBackFrom, 1);
  bundle = await get();
  assert.equal(bundle.policies.meta.sources.find((x) => x.name === "rollme").version, 3);
  assert.equal(bundle.policies.compliance.maxScreenLockSeconds, 300);
  assert.ok(bundle.version > rev2, "bundle revision advances so devices see the change");
  assert.equal(verifyBundle(bundle, d.enrollment.serverSigningPublicKeyPem), true);
  const all = await ctx.api("GET", "/admin/policies/rollme", { token: admin });
  assert.equal(all.json.versions.length, 3, "history is preserved");
  assert.equal(all.json.activeVersion, 3);
  const log = await ctx.api("GET", "/admin/audit?targetType=policy&targetId=rollme", { token: admin });
  assert.deepEqual([...new Set(log.json.items.map((i) => i.action))].sort(), ["policy.assign", "policy.create", "policy.publish", "policy.rollback"]);
});

test("invalid policy documents are refused with the core validation errors", async () => {
  const r = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "bad-policy", document: { type: "securityBaseline", name: "x", settings: { unknownKnob: 1 } } } });
  assert.equal(r.status, 422);
  assert.equal(r.json.error.code, "invalid_policy");
  assert.ok(r.json.error.details.length >= 1);
  assert.equal((await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "Bad Name!", document: doc() } })).status, 400);
});

test("sync status tracks whether a device has the current policy revision", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "pol-s@test.invalid", kcId: "kc-pol-s" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "POL-S" });
  const health = async () => (await ctx.api("GET", `/admin/devices/${d.id}`, { token: admin })).json.health.syncStatus;
  assert.equal(await health(), "never_synced");
  await agentCall(ctx, d, "GET", "/agent/policy");
  assert.equal(await health(), "in_sync");
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "bump-revision", document: doc() } });
  assert.equal(await health(), "out_of_date");
});
