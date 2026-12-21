import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isLocalHost, selectConfig, checkApi, probeApi, displayName } from "../../web/shared/config.mjs";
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

test("checkApi: only the server's JSON readiness counts; a static host's 404 is offline", async () => {
  const urls = [];
  const f = (res) => async (u) => { urls.push(u); if (res instanceof Error) throw res; return res; };
  assert.equal(await checkApi("/api/v1", { fetchImpl: f({ ok: true, status: 200, json: async () => ({ status: "ready" }) }) }), "ready");
  assert.equal(urls[0], "/api/v1/ready");
  // Regression: the Vercel static host answered /api/v1/* with its own 404 page (X-Vercel-Error: NOT_FOUND).
  assert.equal(await checkApi("/api/v1/", { fetchImpl: f({ ok: false, status: 404, json: async () => { throw new Error("html"); } }) }), "offline");
  assert.equal(urls[1], "/api/v1/ready");
  assert.equal(await checkApi("/api/v1", { fetchImpl: f({ ok: false, status: 503, json: async () => ({ status: "not_ready", checks: { database: "ok", signingKey: "fail" } }) }) }), "not_ready");
  assert.equal(await checkApi("/api/v1", { fetchImpl: f({ ok: true, status: 200, json: async () => ({ status: "ok" }) }) }), "offline", "liveness alone is not readiness");
  assert.equal(await checkApi("/api/v1", { fetchImpl: f({ ok: true, status: 200, json: async () => { throw new SyntaxError("not json"); } }) }), "offline");
  assert.equal(await checkApi("/api/v1", { fetchImpl: f(new TypeError("Failed to fetch")) }), "offline");
});

test("probeApi: bounded retries with exponential backoff, stops on ready", async () => {
  const sleeps = [];
  let calls = 0;
  const sleep = async (ms) => { sleeps.push(ms); };
  const offline = async () => { calls++; throw new TypeError("Failed to fetch"); };
  assert.equal(await probeApi("/api/v1", { fetchImpl: offline, sleep }), "offline");
  assert.equal(calls, 3, "three attempts, then give up");
  assert.deepEqual(sleeps, [1000, 2000]);
  calls = 0; sleeps.length = 0;
  const flaky = async () => (++calls === 2 ? { ok: true, status: 200, json: async () => ({ status: "ready" }) } : { ok: false, status: 502, json: async () => ({}) });
  assert.equal(await probeApi("/api/v1", { fetchImpl: flaky, sleep }), "ready");
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [1000]);
});

test("vercel.json proxies /api/* to the Configuration server (the static host has no API of its own)", () => {
  const vercel = JSON.parse(readFileSync(new URL("../../web/vercel.json", import.meta.url), "utf8"));
  const rw = (vercel.rewrites ?? []).find((r) => r.source === "/api/:path*");
  assert.ok(rw, "rewrite for /api/:path*");
  assert.match(rw.destination, /^https:\/\/config\.144-24-159-137\.sslip\.io\/api\/:path\*$/);
});

test("displayName and optional roles claim", () => {
  assert.equal(displayName({ name: "A B", email: "a@x.test" }), "A B");
  assert.equal(displayName({ email: "a@x.test" }), "a@x.test");
  assert.equal(displayName({}), "your account");
  assert.deepEqual(extractRoles({ "https://asaa/roles": ["config-admin"] }, "c", "https://asaa/roles"), ["config-admin"]);
  assert.deepEqual(extractRoles({ "https://asaa/roles": ["config-admin"] }, "c"), []);
});
