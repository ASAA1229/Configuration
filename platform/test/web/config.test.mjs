import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isLocalHost, selectConfig, probeApi, displayName } from "../../web/shared/config.mjs";
import { extractRoles } from "../../web/shared/roles.mjs";

test("local host detection: loopback, private, link-local and .local stay local; public names do not", () => {
  for (const h of ["localhost", "127.0.0.1", "127.9.9.9", "[::1]", "::1", "10.0.0.5", "192.168.1.20", "172.16.0.1", "172.31.255.255", "169.254.1.1", "laptop.local", "app.localhost"]) assert.equal(isLocalHost(h), true, h);
  for (const h of ["configuration-web-sigma.vercel.app", "172.32.0.1", "8.8.8.8", "example.com", "192.169.0.1"]) assert.equal(isLocalHost(h), false, h);
});

test("selectConfig: top level on local hosts, hosted overlay on public hosts", () => {
  const raw = { issuer: "http://127.0.0.1:8280/realms/asaa", clientId: "config-admin", hosted: { issuer: "https://t.example.test/", clientId: "abc" } };
  const local = selectConfig(raw, "192.168.1.20");
  assert.deepEqual([local.issuer, local.clientId, local.apiBase, local.profile, "hosted" in local], [raw.issuer, "config-admin", "/api/v1", "local", false]);
  const pub = selectConfig(raw, "configuration-web-sigma.vercel.app");
  assert.deepEqual([pub.issuer, pub.clientId, pub.profile], ["https://t.example.test/", "abc", "hosted"]);
  // No hosted block: public hosts keep the top level (unchanged behaviour).
  assert.equal(selectConfig({ issuer: "x", clientId: "y" }, "example.com").issuer, "x");
  assert.throws(() => selectConfig({ issuer: "x" }, "localhost"), /issuer and clientId/);
});

test("committed config.json: Keycloak at top level (LAN proxy rewrites it), Auth0 under hosted", () => {
  for (const [app, kc, a0] of [["admin", "config-admin", "Gfzphn65Vmfrw1PGEEwYJyyZ4HiWrkTH"], ["portal", "config-portal", "7NnO2pvEmFWfckE6GS63qa2ClQx5tlxH"]]) {
    const raw = JSON.parse(readFileSync(new URL(`../../web/${app}/config.json`, import.meta.url), "utf8"));
    assert.equal(selectConfig(raw, "127.0.0.1").clientId, kc);
    const pub = selectConfig(raw, "configuration-web-sigma.vercel.app");
    assert.equal(pub.issuer, "https://dev-w6xjx46hg3jssm5m.us.auth0.com/");
    assert.equal(pub.clientId, a0);
    assert.match(pub.issuer, /^https:\/\//);
    // Auth0 returns a JWT access token for the Configuration API only for this audience; the server checks the same
    // audience (OIDC_AUDIENCE) and reads roles from the same claim (OIDC_ROLES_CLAIM).
    assert.equal(pub.audience, "https://asaa-api.asaa1229");
    assert.equal(pub.rolesClaim, "https://asaa1229/roles");
    assert.equal(selectConfig(raw, "127.0.0.1").audience, undefined, "Keycloak (local) requests no audience");
  }
});

test("probeApi: only JSON {status:'ok'} counts as online", async () => {
  const urls = [];
  const f = (res) => async (u) => { urls.push(u); if (res instanceof Error) throw res; return res; };
  assert.equal(await probeApi("/api/v1", { fetchImpl: f({ ok: true, json: async () => ({ status: "ok" }) }) }), true);
  assert.equal(urls[0], "/api/v1/health");
  assert.equal(await probeApi("/api/v1/", { fetchImpl: f({ ok: false, status: 404, json: async () => { throw new Error("html"); } }) }), false);
  assert.equal(urls[1], "/api/v1/health");
  assert.equal(await probeApi("/api/v1", { fetchImpl: f({ ok: true, json: async () => { throw new SyntaxError("not json"); } }) }), false);
  assert.equal(await probeApi("/api/v1", { fetchImpl: f(new TypeError("Failed to fetch")) }), false);
});

test("displayName and optional roles claim", () => {
  assert.equal(displayName({ name: "A B", email: "a@x.test" }), "A B");
  assert.equal(displayName({ email: "a@x.test" }), "a@x.test");
  assert.equal(displayName({}), "your account");
  assert.deepEqual(extractRoles({ "https://asaa/roles": ["config-admin"] }, "c", "https://asaa/roles"), ["config-admin"]);
  assert.deepEqual(extractRoles({ "https://asaa/roles": ["config-admin"] }, "c"), []);
});
