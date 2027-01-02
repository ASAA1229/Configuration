// Staged rollout of policy versions (CFG-POL-07, migration 007): rings and percentage, pause, resume, advance, finish,
// roll back, automatic stop, four-eyes approval, permissions, and no change without a rollout. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { deviceBucket } from "../../core/index.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, gated, admin, admin2, helpdesk;
before(async () => {
  kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); gated = await startApp({ keycloak: kc, configOverrides: { policyApprovalRequired: true } });
  admin = adminToken(kc); admin2 = kc.mint({ sub: "admin-sub-2", roles: ["config-admin"], azp: "config-admin" }); helpdesk = kc.mint({ sub: "hd", roles: ["config-helpdesk"], azp: "config-admin" });
});
after(async () => { await ctx.cleanup(); await gated.cleanup(); await kc.close(); });

const doc = (minutes) => ({ type: "securityBaseline", name: "TEST baseline", mode: "audit", settings: { firewall: true, screenLockMinutes: minutes } });
const A = (m, p, body, token = admin) => ctx.api(m, p, { token, body });
const control = (name, body, token) => A("POST", `/admin/policies/${name}/rollout/control`, body, token);
const code = (r) => r.json.error.code;
let n = 0;

// A policy at version 1, assigned to its own devices only: one per ring.
async function setup(rings = ["pilot", "broad", "all"]) {
  const name = `staged-${++n}`;
  assert.equal((await A("POST", "/admin/policies", { name, document: doc(10) })).status, 201);
  const devices = {};
  for (const ring of rings) {
    const e = await createActiveEmployee(ctx, kc, { email: `${name}-${ring}@test.invalid`, kcId: `kc-${name}-${ring}` });
    const d = await approvedDevice(ctx, kc, e.id, { serial: `${name}-${ring}`, hostname: `${name}-${ring}` });
    assert.equal((await A("PATCH", `/admin/devices/${d.id}`, { ring })).status, 200);
    assert.equal((await A("POST", "/admin/policy-assignments", { policyName: name, targetType: "device", targetId: d.id })).status, 201);
    devices[ring] = d;
  }
  let last = 0;
  // The version a device receives; the bundle revision must never go down, or the agent would refuse it.
  const got = async (d) => {
    const b = (await agentCall(ctx, d, "GET", "/agent/policy")).json;
    assert.ok(b.version >= last, "the revision never goes down"); last = b.version;
    return b.policies.meta.sources.find((s) => s.name === name).version;
  };
  return { name, devices, got, all: async () => { const out = []; for (const d of Object.values(devices)) out.push(await got(d)); return out; } };
}
const staged = (name, minutes, rollout = {}) => A("POST", `/admin/policies/${name}/versions`, { document: doc(minutes), rollout });
const report = (d, ok) => agentCall(ctx, d, "POST", "/agent/report", { agentVersion: "1.0.0", compliance: { checks: [{ id: "firewall", status: ok ? "pass" : "fail" }] } });

test("without a rollout a published version reaches every device at once, as before", async () => {
  const { name, all } = await setup();
  assert.equal((await A("POST", `/admin/policies/${name}/versions`, { document: doc(5) })).json.version, 2);
  assert.deepEqual(await all(), [2, 2, 2]);
  const p = (await A("GET", `/admin/policies/${name}`)).json;
  assert.equal(p.activeVersion, 2); assert.equal(p.rollout, null);
  assert.equal((await A("GET", `/admin/policies/${name}/rollout`)).status, 404);
  assert.equal((await control(name, { action: "advance" })).status, 404);
});

test("rings: each step reaches the next group; finishing makes the version active", async () => {
  const { name, all } = await setup();
  assert.deepEqual(await all(), [1, 1, 1]);
  const v = await staged(name, 5);
  assert.equal(v.status, 201); assert.equal(v.json.version, 2);
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.activeVersion, 1, "the previous version stays active");
  assert.deepEqual(await all(), [2, 1, 1]);
  let r = (await A("GET", `/admin/policies/${name}/rollout`)).json;
  assert.deepEqual(r.devices, { targeted: 3, offered: 1, delivered: 1, withProblems: 0, rings: { pilot: 1, broad: 1, all: 1 } });
  assert.equal((await control(name, { action: "advance" })).json.strategy.stage, "broad");
  assert.deepEqual(await all(), [2, 2, 1]);
  await control(name, { action: "advance" });
  assert.deepEqual(await all(), [2, 2, 2]);
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.activeVersion, 1, "not finished yet");
  r = (await control(name, { action: "advance" })).json;
  assert.equal(r.state, "completed"); assert.equal(r.open, false);
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.activeVersion, 2);
  assert.deepEqual(await all(), [2, 2, 2]);
  const ended = await control(name, { action: "rollback", reason: "TEST" });
  assert.equal(ended.status, 409); assert.equal(code(ended), "policy_rollout_ended");
  const actions = (await A("GET", `/admin/audit?targetId=${name}&actionPrefix=policy_rollout`)).json.items.map((i) => i.action);
  assert.deepEqual(actions, ["policy_rollout.complete", "policy_rollout.advance", "policy_rollout.advance", "policy_rollout.start"]);
});

test("pause: devices that have the new version keep it, nobody new gets it, advancing is refused; resume continues", async () => {
  const { name, devices, got } = await setup(["pilot", "broad"]);
  await staged(name, 5);
  assert.equal(await got(devices.pilot), 2);
  await control(name, { action: "advance" });
  assert.equal((await control(name, { action: "pause", reason: "TEST look first" })).json.state, "paused");
  assert.equal(await got(devices.pilot), 2, "keeps it");
  assert.equal(await got(devices.broad), 1, "does not get it");
  const adv = await control(name, { action: "advance" });
  assert.equal(adv.status, 409); assert.equal(code(adv), "invalid_rollout_action");
  assert.equal((await control(name, { action: "pause" })).status, 409, "already paused");
  await control(name, { action: "resume" });
  assert.equal(await got(devices.broad), 2);
});

test("roll back: every device returns to the previous version, with a higher revision, and the next version can be published", async () => {
  const { name, all } = await setup();
  await staged(name, 5);
  assert.deepEqual(await all(), [2, 1, 1]);
  assert.equal((await control(name, { action: "rollback" })).status, 400, "a reason is needed");
  const r = await control(name, { action: "rollback", reason: "TEST breaks printing" });
  assert.equal(r.json.state, "rolled-back");
  assert.deepEqual(await all(), [1, 1, 1]);
  const p = (await A("GET", `/admin/policies/${name}`)).json;
  assert.equal(p.activeVersion, 1); assert.equal(p.versions.length, 2, "history is kept");
  assert.equal((await A("POST", `/admin/policies/${name}/versions`, { document: doc(4) })).json.version, 3);
  assert.deepEqual(await all(), [3, 3, 3]);
});

test("one rollout at a time: publishing, rolling back the policy and requesting a change are refused until it ends", async () => {
  const { name } = await setup(["pilot"]);
  await staged(name, 5);
  for (const r of [await staged(name, 4), await A("POST", `/admin/policies/${name}/versions`, { document: doc(4) }), await A("POST", `/admin/policies/${name}/rollback`, { toVersion: 1, reason: "TEST" }), await A("POST", "/admin/policy-changes", { kind: "publish", policyName: name, document: doc(4) })]) {
    assert.equal(r.status, 409); assert.equal(code(r), "policy_rollout_in_progress");
  }
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.versions.length, 2, "nothing was stored");
});

test("percentage: devices below the percentage get it, it only grows, and after 100 it finishes", async () => {
  const { name, devices, got } = await setup(["pilot", "broad", "all"]);
  await staged(name, 5, { strategy: { type: "percentage", percent: 1 } });
  const id = (await A("GET", `/admin/policies/${name}/rollout`)).json.id;
  for (const percent of [40, 70]) {
    assert.equal((await control(name, { action: "advance", percent })).status, 200);
    for (const d of Object.values(devices)) assert.equal(await got(d), deviceBucket(id, d.id) < percent ? 2 : 1);
  }
  assert.equal((await control(name, { action: "advance", percent: 50 })).status, 409, "cannot shrink");
  assert.equal((await control(name, { action: "advance" })).status, 400, "a percentage is needed");
  await control(name, { action: "advance", percent: 100 });
  assert.equal((await control(name, { action: "advance", percent: 100 })).json.state, "completed");
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.activeVersion, 2);
});

test("failures stop it: a device that is no longer compliant, or an agent that cannot use the policy", async () => {
  const { name, devices, got, all } = await setup();
  await report(devices.pilot, true); await report(devices.broad, false);
  await staged(name, 5, { strategy: { type: "rings", stage: "broad" }, failureThreshold: { maxFailures: 2 } });
  await all();
  await report(devices.broad, false);
  const state = async () => (await A("GET", `/admin/policies/${name}/rollout`)).json;
  assert.equal((await state()).devices.withProblems, 0, "it was not compliant before either");
  await report(devices.pilot, false);
  assert.equal((await state()).devices.withProblems, 1);
  await report(devices.pilot, true);
  assert.equal((await state()).devices.withProblems, 0, "corrected");
  await report(devices.pilot, false);
  await agentCall(ctx, devices.broad, "POST", "/agent/events", { events: [{ type: "policy.rejected", severity: "error", occurredAt: new Date().toISOString(), data: {} }] });
  const r = await state();
  assert.equal(r.state, "halted"); assert.equal(r.devices.withProblems, 2);
  assert.equal(await got(devices.all), 1, "nobody new gets it");
  assert.equal(await got(devices.pilot), 2, "devices that have it keep it until the roll back");
  assert.equal((await control(name, { action: "resume" })).status, 409, "a stopped rollout can only be rolled back");
  assert.equal((await A("GET", "/admin/audit?action=policy_rollout.auto_halted")).json.total, 1);
  await control(name, { action: "rollback", reason: "TEST" });
  assert.deepEqual(await all(), [1, 1, 1]);
});

test("access decisions use the version the device has", async () => {
  const { name, devices, got } = await setup(["pilot", "all"]);
  await staged(name, 5);
  await got(devices.pilot);
  const svc = ctx.app.svc.policies, row = (d) => ctx.app.db.prepare("SELECT * FROM devices WHERE id = ?").get(d.id);
  assert.equal(svc.effectiveFor(row(devices.pilot)).eff.policy.securityBaseline.settings.screenLockMinutes, 5);
  assert.equal(svc.effectiveFor(row(devices.all)).eff.policy.securityBaseline.settings.screenLockMinutes, 10);
});

test("refused: wrong plans, a new policy in stages, and everyone but administrators", async () => {
  const { name } = await setup(["pilot"]);
  for (const [rollout, status] of [[{ strategy: { type: "moon" } }, 400], [{ strategy: { type: "rings", stage: "moon" } }, 422], [{ strategy: { type: "percentage", percent: 0 } }, 400], [{ strategy: { type: "percentage", percent: 101 } }, 400], [{ failureThreshold: { maxFailureRate: 2 } }, 422], [{ failureThreshold: { maxFailures: 0 } }, 400], ["rings", 400]]) {
    assert.equal((await staged(name, 5, rollout)).status, status, JSON.stringify(rollout));
  }
  assert.equal((await A("GET", `/admin/policies/${name}`)).json.versions.length, 1, "a refused plan stores no version");
  assert.equal((await A("POST", "/admin/policies", { name: `${name}-new`, document: doc(5), rollout: {} })).status, 422);
  await staged(name, 5);
  assert.equal((await control(name, { action: "launch" })).status, 400);
  assert.equal((await control(name, { action: "advance" }, helpdesk)).status, 403);
  assert.equal((await A("GET", `/admin/policies/${name}/rollout`, undefined, helpdesk)).status, 200, "helpdesk may look");
  assert.ok((await A("GET", "/admin/policy-rollouts", undefined, helpdesk)).json.total >= 1);
  const employee = kc.mint({ sub: "emp", roles: ["employee"] });
  assert.equal((await control(name, { action: "advance" }, employee)).status, 403);
  assert.equal((await A("GET", "/admin/policy-rollouts", undefined, employee)).status, 403);
  assert.equal((await ctx.api("POST", `/admin/policies/${name}/rollout/control`, { body: { action: "advance" } })).status, 401);
});

test("four-eyes: the second administrator approves the version together with its plan", async () => {
  const G = (m, p, body, token = admin) => gated.api(m, p, { token, body });
  const c = await G("POST", "/admin/policies", { name: "gated-staged", document: doc(10) });
  await G("POST", `/admin/policy-changes/${c.json.id}/approve`, {}, admin2);
  assert.equal((await G("POST", "/admin/policies/gated-staged/versions", { document: doc(5), rollout: { strategy: { type: "moon" } } })).status, 400, "a wrong plan is refused when it is filed");
  const plan = { strategy: { type: "rings", stage: "pilot" } };
  const req = await G("POST", "/admin/policies/gated-staged/versions", { document: doc(5), rollout: plan });
  assert.equal(req.status, 202); assert.deepEqual(req.json.rollout, plan);
  assert.equal((await G("GET", "/admin/policies/gated-staged")).json.rollout, null, "nothing starts before the approval");
  assert.equal((await G("POST", `/admin/policy-changes/${req.json.id}/approve`, {})).status, 403);
  assert.equal((await G("POST", `/admin/policy-changes/${req.json.id}/approve`, {}, admin2)).json.resultVersion, 2);
  const p = (await G("GET", "/admin/policies/gated-staged")).json;
  assert.equal(p.activeVersion, 1); assert.deepEqual(p.rollout, { version: 2, state: "active", strategy: { type: "rings", stage: "pilot" } });
  assert.equal((await G("POST", "/admin/policy-changes", { kind: "create", policyName: "gated-x", document: doc(5), rollout: {} })).status, 422);
});
