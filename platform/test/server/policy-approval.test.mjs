// Four-eyes policy change control: requests, approval by a different admin, self-approval refusal, stale detection,
// reject/withdraw, and POLICY_APPROVAL_REQUIRED routing of create/publish/rollback. TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { adminToken, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, open, gated, admin1, admin2, helpdesk;
before(async () => {
  kc = await startFakeKeycloak();
  open = await startApp({ keycloak: kc });
  gated = await startApp({ keycloak: kc, configOverrides: { policyApprovalRequired: true } });
  admin1 = adminToken(kc);
  admin2 = kc.mint({ sub: "admin-sub-2", roles: ["config-admin"], azp: "config-admin", email: "admin2@test.invalid" });
  helpdesk = kc.mint({ sub: "helpdesk-sub", roles: ["config-helpdesk"], azp: "config-admin", email: "hd@test.invalid" });
});
after(async () => { await open.cleanup(); await gated.cleanup(); await kc.close(); });

const doc = (minutes) => ({ type: "securityBaseline", name: "TEST baseline", mode: "audit", settings: { firewall: true, screenLockMinutes: minutes } });

test("without the gate, direct changes still work and an explicit change request needs a second admin", async () => {
  const ctx = open;
  assert.equal((await ctx.api("POST", "/admin/policies", { token: admin1, body: { name: "fe-open", document: doc(10) } })).status, 201);
  const req = await ctx.api("POST", "/admin/policy-changes", { token: admin1, body: { kind: "publish", policyName: "fe-open", document: doc(5), note: "tighten lock" } });
  assert.equal(req.status, 201);
  assert.equal(req.json.status, "pending");
  assert.equal(req.json.baseVersion, 1);
  assert.deepEqual(req.json.changes, [{ path: "$.settings.screenLockMinutes", op: "change", before: 10, after: 5 }]);
  assert.equal((await ctx.api("GET", "/admin/policies/fe-open", { token: admin1 })).json.activeVersion, 1, "nothing applied while pending");

  const self = await ctx.api("POST", `/admin/policy-changes/${req.json.id}/approve`, { token: admin1, body: {} });
  assert.equal(self.status, 403);
  assert.match(self.text, /SELF_APPROVAL_FORBIDDEN/i);
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${req.json.id}/approve`, { token: helpdesk, body: {} })).status, 403, "helpdesk cannot approve");

  const ok = await ctx.api("POST", `/admin/policy-changes/${req.json.id}/approve`, { token: admin2, body: { note: "reviewed" } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.status, "approved");
  assert.equal(ok.json.decidedBy, "admin-sub-2");
  assert.equal(ok.json.resultVersion, 2);
  const pol = (await ctx.api("GET", "/admin/policies/fe-open", { token: admin1 })).json;
  assert.equal(pol.activeVersion, 2);
  assert.match(pol.versions[0].note, /tighten lock; approved change .* \(requested by admin-sub\)/);
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${req.json.id}/approve`, { token: admin2, body: {} })).status, 409, "a decided request cannot be decided again");

  const audit = (await ctx.api("GET", "/admin/audit?limit=200", { token: admin1 })).json;
  const actions = JSON.stringify(audit);
  for (const a of ["policy.change.request", "policy.change.approve"]) assert.ok(actions.includes(a), a);
  assert.equal((await ctx.api("GET", "/admin/audit/verify", { token: admin1 })).json.ok, true);
});

test("with POLICY_APPROVAL_REQUIRED, create/publish/rollback become pending requests (202) until a second admin approves", async () => {
  const ctx = gated;
  const c = await ctx.api("POST", "/admin/policies", { token: admin1, body: { name: "fe-gated", document: doc(10) } });
  assert.equal(c.status, 202);
  assert.equal(c.json.kind, "create");
  assert.equal((await ctx.api("GET", "/admin/policies/fe-gated", { token: admin1 })).status, 404, "not created before approval");
  assert.equal((await ctx.api("POST", "/admin/policies", { token: admin1, body: { name: "fe-gated", document: doc(10) } })).status, 409, "one pending create per name");
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${c.json.id}/approve`, { token: admin2, body: {} })).status, 200);
  assert.equal((await ctx.api("GET", "/admin/policies/fe-gated", { token: admin1 })).json.activeVersion, 1);

  // invalid documents are refused when filed, not when approved
  assert.equal((await ctx.api("POST", "/admin/policies/fe-gated/versions", { token: admin1, body: { document: { type: "securityBaseline", name: "x", settings: { nope: 1 } } } })).status, 422);

  // two competing requests against version 1: approving one makes the other stale
  const p1 = await ctx.api("POST", "/admin/policies/fe-gated/versions", { token: admin1, body: { document: doc(5) } });
  const p2 = await ctx.api("POST", "/admin/policies/fe-gated/versions", { token: admin2, body: { document: doc(3) } });
  assert.equal(p1.status, 202); assert.equal(p2.status, 202);
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${p1.json.id}/approve`, { token: admin2, body: {} })).json.resultVersion, 2);
  const stale = await ctx.api("GET", `/admin/policy-changes/${p2.json.id}`, { token: admin1 });
  assert.equal(stale.json.stale, true);
  const st = await ctx.api("POST", `/admin/policy-changes/${p2.json.id}/approve`, { token: admin1, body: {} });
  assert.equal(st.status, 409);
  assert.match(st.text, /STALE_CHANGE_REQUEST/i);

  // only the requester may withdraw; a reviewer rejects with a reason
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${p2.json.id}/withdraw`, { token: admin1, body: {} })).status, 403);
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${p2.json.id}/withdraw`, { token: admin2, body: {} })).json.status, "withdrawn");

  const rb = await ctx.api("POST", "/admin/policies/fe-gated/rollback", { token: admin1, body: { toVersion: 1, reason: "lock too aggressive" } });
  assert.equal(rb.status, 202);
  assert.equal(rb.json.kind, "rollback");
  assert.deepEqual(rb.json.changes, [{ path: "$.settings.screenLockMinutes", op: "change", before: 5, after: 10 }]);
  assert.equal((await ctx.api("POST", `/admin/policy-changes/${rb.json.id}/reject`, { token: admin2, body: {} })).status, 400, "a rejection needs a reason");
  const rj = await ctx.api("POST", `/admin/policy-changes/${rb.json.id}/reject`, { token: admin2, body: { reason: "keep the stricter lock" } });
  assert.equal(rj.json.status, "rejected");
  assert.equal((await ctx.api("GET", "/admin/policies/fe-gated", { token: admin1 })).json.activeVersion, 2, "rejected rollback changed nothing");

  // an approved rollback publishes the old content as a new version (history kept)
  const rb2 = await ctx.api("POST", "/admin/policies/fe-gated/rollback", { token: admin1, body: { toVersion: 1, reason: "approved this time" } });
  const done = await ctx.api("POST", `/admin/policy-changes/${rb2.json.id}/approve`, { token: admin2, body: {} });
  assert.equal(done.json.resultVersion, 3);
  const v3 = (await ctx.api("GET", "/admin/policies/fe-gated/versions/3", { token: admin1 })).json;
  assert.equal(v3.rolledBackFrom, 1);
  assert.equal(v3.document.settings.screenLockMinutes, 10);

  const list = await ctx.api("GET", "/admin/policy-changes?status=pending", { token: helpdesk });
  assert.equal(list.status, 200);
  assert.equal(list.json.approvalRequired, true);
  assert.equal(list.json.items.length, 0);
  assert.equal((await ctx.api("GET", "/admin/policy-changes?status=bogus", { token: admin1 })).status, 400);
});
