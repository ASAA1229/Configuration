// Integration: dev server (static + mock API + mock identity provider) driven by the real OidcClient and API client.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { startDevServer } from "../../web/dev-server.mjs";
import { OidcClient, MARKER_KEY } from "../../web/shared/oidc.mjs";
import { createApi } from "../../web/shared/api.mjs";
import { extractRoles } from "../../web/shared/roles.mjs";

let srv;
before(async () => { srv = await startDevServer({ port: 0, mock: true }); });
after(async () => { await srv.close(); });

const get = (p, init) => fetch(srv.origin + p, { redirect: "manual", ...init });

test("serves the apps and shared modules with a strict CSP and no sniffing", async () => {
  for (const p of ["/admin/", "/portal/", "/shared/oidc.mjs", "/shared/base.css", "/admin/views/index.mjs"]) {
    const r = await get(p);
    assert.equal(r.status, 200, p);
    assert.match(r.headers.get("content-security-policy"), /default-src 'self'/);
    assert.match(r.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  }
  assert.match((await get("/shared/ui.mjs")).headers.get("content-type"), /javascript/);
  assert.equal((await get("/admin")).status, 302);
});

test("no inline scripts or styles in the HTML pages (CSP friendly)", async () => {
  for (const p of ["/admin/", "/portal/"]) {
    const html = await (await get(p)).text();
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `${p} inline script`);
    assert.ok(!/\sstyle=/i.test(html) && !/<style/i.test(html), `${p} inline style`);
    assert.ok(!/https?:\/\/(?!localhost)/.test(html.replace(/<!doctype[^>]*>/i, "")), `${p} references a remote origin`);
  }
});

test("path traversal and unknown paths are refused", async () => {
  assert.notEqual((await get("/admin/..%2f..%2fdev-server.mjs")).status, 200);
  assert.notEqual((await get("/shared/%2e%2e/dev-server.mjs")).status, 200);
  assert.equal((await get("/admin/nope.js")).status, 404);
});

test("mock config.json points at the mock realm with the right client", async () => {
  const a = await (await get("/admin/config.json")).json();
  const p = await (await get("/portal/config.json")).json();
  assert.equal(a.clientId, "config-admin"); assert.equal(p.clientId, "config-portal");
  assert.equal(a.issuer, `${srv.origin}/mock-oidc/realms/asaa`);
  assert.equal(a.mock, true);
});

test("API requires a valid bearer token", async () => {
  const r = await get("/api/v1/admin/employees");
  assert.equal(r.status, 401);
  assert.equal((await r.json()).error.code, "unauthenticated");
  assert.equal((await get("/api/v1/admin/employees", { headers: { Authorization: "Bearer a.b.c" } })).status, 401);
});

// Drives the mock identity provider like a browser would: authorize page -> POST login -> redirect with code.
async function signIn(clientId, user, { mfa = "000000" } = {}) {
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  const loc = { search: "", hash: "", pathname: `/${clientId === "config-admin" ? "admin" : "portal"}/`, assigned: [], assign(u) { this.assigned.push(u); } };
  const client = new OidcClient({ issuer: `${srv.origin}/mock-oidc/realms/asaa`, clientId, redirectUri: `${srv.origin}${loc.pathname}`, storage, location: loc, history: { replaceState() {} } });
  assert.equal(await client.start(), "signed-out");
  await client.login("");
  const authUrl = new URL(loc.assigned[0]);
  const page = await fetch(authUrl);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /MOCK IDENTITY PROVIDER/);
  const form = new URLSearchParams({ user, mfa });
  for (const k of ["client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method"]) form.set(k, authUrl.searchParams.get(k));
  const posted = await fetch(`${authUrl.origin}${authUrl.pathname}`, { method: "POST", body: form, redirect: "manual", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
  return { client, loc, store, posted, cookie: posted.headers.get("set-cookie") };
}

test("real OidcClient completes code+PKCE against the mock realm; admin role reaches the admin API", async () => {
  const { client, loc, posted, store } = await signIn("config-admin", "admin");
  assert.equal(posted.status, 302);
  loc.search = new URL(posted.headers.get("location")).search;
  assert.equal(await client.start(), "signed-in");
  assert.deepEqual(extractRoles(client.claims, "config-admin"), ["config-admin"]);
  assert.equal(store.get(MARKER_KEY), "1");
  assert.ok(![...store.values()].some((v) => v.includes(client.accessToken)));
  const api = createApi({ baseUrl: `${srv.origin}/api/v1`, getToken: () => client.getAccessToken() });
  const emps = await api.list("/admin/employees", { q: "mei" });
  assert.equal(emps.total, 1);
  await assert.rejects(api.get("/portal/me"), (e) => e.status === 403 && e.code === "forbidden" && Boolean(e.requestId));
});

test("employee role reaches the portal API but not admin", async () => {
  const { client, loc, posted } = await signIn("config-portal", "employee");
  loc.search = new URL(posted.headers.get("location")).search;
  assert.equal(await client.start(), "signed-in");
  const api = createApi({ baseUrl: `${srv.origin}/api/v1`, getToken: () => client.getAccessToken() });
  assert.equal((await api.get("/portal/me")).employee.name, "Ravi Menon");
  await assert.rejects(api.get("/admin/devices"), (e) => e.status === 403);
});

test("mock realm enforces MFA, PKCE and single-use codes; prompt=none works only with an SSO session", async () => {
  const bad = await signIn("config-admin", "admin", { mfa: "123456" });
  assert.equal(bad.posted.status, 200, "wrong one-time code re-renders the page");
  // PKCE: a wrong verifier is rejected.
  const ok = await signIn("config-admin", "admin");
  const code = new URL(ok.posted.headers.get("location")).searchParams.get("code");
  const tok = (verifier) => fetch(`${srv.origin}/mock-oidc/realms/asaa/protocol/openid-connect/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: "config-admin", redirect_uri: `${srv.origin}/admin/`, code_verifier: verifier }) });
  assert.equal((await tok("wrong-verifier")).status, 400);
  assert.equal((await tok(ok.store.get("asaa.cfg.pending") ? JSON.parse(ok.store.get("asaa.cfg.pending")).verifier : "x")).status, 400, "code is single use");
  // prompt=none without a cookie -> login_required; with the cookie -> a code.
  const u = new URL(ok.loc.assigned[0]); u.searchParams.set("prompt", "none");
  const noSso = await fetch(u, { redirect: "manual" });
  assert.equal(new URL(noSso.headers.get("location")).searchParams.get("error"), "login_required");
  const withSso = await fetch(u, { redirect: "manual", headers: { cookie: ok.cookie.split(";")[0] } });
  assert.ok(new URL(withSso.headers.get("location")).searchParams.get("code"));
});

test("without --mock the dev server does not pretend to be an API", async () => {
  const plain = await startDevServer({ port: 0, mock: false });
  try {
    const r = await fetch(`${plain.origin}/api/v1/admin/employees`);
    assert.equal(r.status, 502);
    assert.equal((await r.json()).error.code, "no_backend");
    assert.equal((await fetch(`${plain.origin}/mock-oidc/realms/asaa/.well-known/openid-configuration`)).status, 404);
  } finally { await plain.close(); }
});
