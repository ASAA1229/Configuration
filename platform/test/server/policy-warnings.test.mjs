// Settings that are stored but not enforced on endpoints are flagged as warnings, never silently accepted as if in force.
// TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { adminToken, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

test("update policies and undelivered settings carry enforcement warnings on validate, create and publish", async () => {
  const upd = { type: "update", name: "TEST update", mode: "enforce", settings: { ring: "pilot", deferDays: 7 } };
  const v = await ctx.api("POST", "/admin/policies/validate", { token: admin, body: { document: upd } });
  assert.equal(v.json.valid, true);
  assert.match(v.json.warnings[0].message, /NOT enforced/);
  const c = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "upd", document: upd } });
  assert.equal(c.status, 201);
  assert.match(c.json.warnings[0].message, /NOT enforced/);

  const apps = { type: "applicationRestrictions", name: "TEST apps", settings: { blocklist: ["x"], approvedChannels: ["managed"] } };
  const a = await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "apps-ch", document: apps } });
  assert.deepEqual(a.json.warnings.map((w) => w.path), ["$.settings.approvedChannels"]);
  const p = await ctx.api("POST", "/admin/policies/apps-ch/versions", { token: admin, body: { document: { ...apps, settings: { blocklist: ["x"] } } } });
  assert.deepEqual(p.json.warnings, [], "no warning once only delivered settings are used");

  const base = { type: "securityBaseline", name: "TEST", settings: { screenLock: true, firewall: true } };
  assert.deepEqual((await ctx.api("POST", "/admin/policies/validate", { token: admin, body: { document: base } })).json.warnings.map((w) => w.path), ["$.settings.screenLock"]);
  assert.deepEqual((await ctx.api("POST", "/admin/policies/validate", { token: admin, body: { document: { type: "nope" } } })).json.warnings, [], "invalid documents report errors, not warnings");
});
