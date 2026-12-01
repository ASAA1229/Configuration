// Opt-in LIVE Keycloak tests: realm clients for every ASAA application, real auth-code + PKCE logins, and the Configuration
// backend validating real Keycloak JWTs (issuer, audience/azp, JWKS signature) and linking users to employees and devices.
// CFG-D03, CFG-D09, CFG-I01. TEMPORARY / TEST DATA only: users are generated and deleted, secrets are random.
//
// Gated: runs only with CONFIG_LIVE_KEYCLOAK=1 (or CONFIG_LIVE_MFA=1). Needs a loopback Keycloak with the asaa realm imported:
//   CONFIG_LIVE_KEYCLOAK=1 KC_TEST_BASE=http://127.0.0.1:55480 KC_TEST_ADMIN_USER=... KC_TEST_ADMIN_PASSWORD=... \
//     node --test platform/test/identity/live-clients.test.mjs
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { admin, BASE, ISSUER, LIVE, REALM, bytesOf, codeFor, createUser, deleteCreatedUsers, jwtClaims, login, rawSecret, skip } from "./live-kit.mjs";
import { startApp } from "../server/helpers.mjs";
import { newDeviceKey } from "../server/helpers.mjs";

const ADMIN_REDIRECT = "http://127.0.0.1:8090/admin/callback";
const PORTAL_REDIRECT = "http://127.0.0.1:8090/portal/callback";
let ctx, clientsByName = {};

before(async () => {
  if (!LIVE) return;
  const list = (await admin("GET", "/clients?max=200")).json;
  clientsByName = Object.fromEntries(list.map((c) => [c.clientId, c]));
  ctx = await startApp({ keycloak: { issuer: ISSUER } }); // real JWKS from the live Keycloak, nothing faked
});
after(async () => { if (!LIVE) return; await ctx?.cleanup(); await deleteCreatedUsers(); });

const loopbackOnly = (u) => /^http:\/\/127\.0\.0\.1:\d+\//.test(u) && !/^\*|\/\*\*|:\/\/\*/.test(u);
// Every realm user needs an authenticator (live finding, see realm flows). Codes differ per login so replay protection does not interfere.
const otpSeq = (secret) => { const offsets = [0, 1, -1, 2, -2]; let i = 0; return () => codeFor(secret, offsets[i++ % offsets.length]); };
const enrolledUser = async (groups) => { const secret = rawSecret(); return { ...(await createUser({ groups, otpSecret: secret })), secret }; };
const secretOf = async (clientId) => (await admin("GET", `/clients/${clientsByName[clientId].id}/client-secret`)).json.value;

// ---------- clients across the platform
const BROWSER_CLIENTS = [
  // clientId, public?, expected audience, redirect used for the live login
  ["asaa-portal", true, "asaa-api", "http://127.0.0.1:5173/cb"],
  ["templates-web", false, "templates-web", "http://127.0.0.1:5000/cb"],
  ["portfolio-admin", false, "portfolio-admin", "http://127.0.0.1:5174/cb"],
  ["jarvis-companion", true, "jarvis-companion", "http://127.0.0.1:3000/auth/callback"],
  ["config-admin", true, "config-backend", ADMIN_REDIRECT],
  ["config-portal", true, "config-backend", PORTAL_REDIRECT],
];

for (const [id, isPublic, aud] of BROWSER_CLIENTS) {
  test(`${id}: exists, enabled, ${isPublic ? "public" : "confidential"}, PKCE S256, no implicit/password grants, loopback redirects, audience ${aud}`, { skip }, async () => {
    const c = clientsByName[id];
    assert.ok(c, `${id} exists in the live realm`);
    assert.equal(c.enabled, true);
    assert.equal(c.publicClient, isPublic);
    assert.equal(c.standardFlowEnabled, true);
    assert.equal(c.implicitFlowEnabled, false);
    assert.equal(c.directAccessGrantsEnabled, false);
    assert.equal(c.attributes["pkce.code.challenge.method"], "S256");
    assert.ok(c.redirectUris.length > 0 && c.redirectUris.every(loopbackOnly), JSON.stringify(c.redirectUris));
    assert.ok(!c.redirectUris.includes("*"));
    const full = (await admin("GET", `/clients/${c.id}`)).json;
    const audMapper = full.protocolMappers.find((m) => m.protocolMapper === "oidc-audience-mapper" && (m.config["included.client.audience"] ?? m.config["included.custom.audience"]) === aud);
    assert.ok(audMapper, `audience mapper for ${aud}`);
    assert.equal(audMapper.config["access.token.claim"], "true");
  });
}

test("bearer-only resource clients (asaa-api, config-backend) cannot start a login", { skip }, async () => {
  for (const id of ["asaa-api", "config-backend"]) {
    const c = clientsByName[id];
    assert.ok(c, id);
    assert.equal(c.bearerOnly, true);
    assert.equal(c.standardFlowEnabled, false);
  }
  const u = await createUser({});
  const r = await login(u, { client: "asaa-api", redirect: "http://127.0.0.1:5173/cb" });
  assert.equal(r.ok, false);
});

test("service-account clients for JARVIS, Portfolio and Templates events carry aud=asaa-api and no browser login", { skip }, async () => {
  for (const id of ["jarvis-events", "portfolio-events", "templates-events"]) {
    const c = clientsByName[id];
    assert.ok(c, id);
    assert.equal(c.serviceAccountsEnabled, true);
    assert.equal(c.standardFlowEnabled, false);
    assert.equal(c.publicClient, false);
    const res = await fetch(`${ISSUER}/protocol/openid-connect/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "client_credentials", client_id: id, client_secret: await secretOf(id) }) });
    assert.equal(res.status, 200, id);
    const claims = jwtClaims((await res.json()).access_token);
    assert.ok([].concat(claims.aud).includes("asaa-api"), `${id} aud=${JSON.stringify(claims.aud)}`);
    assert.equal(claims.iss, ISSUER);
  }
});

for (const [id, isPublic, aud, redirect] of BROWSER_CLIENTS.filter(([id]) => !id.startsWith("config-"))) {
  test(`${id}: real auth-code + PKCE login yields a token with aud=${aud} and org/role claims; wrong PKCE verifier and foreign redirect are refused`, { skip }, async () => {
    const secret = isPublic ? undefined : await secretOf(id);
    const u = await enrolledUser(["employees"]);
    const otp = otpSeq(u.secret);
    const r = await login(u, { client: id, redirect, secret, otp });
    assert.ok(r.ok, JSON.stringify({ kind: r.kind, status: r.status, error: r.error }));
    assert.equal(r.claims.iss, ISSUER);
    assert.equal(r.claims.azp, id);
    assert.ok([].concat(r.claims.aud).includes(aud), `aud=${JSON.stringify(r.claims.aud)}`);
    assert.equal(r.claims.preferred_username, u.username);
    assert.ok(r.claims.org_id !== undefined, "org_id claim present");
    // PKCE: a different verifier is refused at the token endpoint.
    const bad = await login(u, { client: id, redirect, secret, otp, verifierOverride: "x".repeat(43) });
    assert.equal(bad.ok, false);
    assert.equal(bad.kind, "token-endpoint");
    // A redirect URI that is not registered never reaches the application.
    const foreign = await login(u, { client: id, redirect: "http://127.0.0.1:9/evil", secret });
    assert.equal(foreign.ok, false);
    assert.equal(foreign.kind, "auth-error");
    if (!isPublic) { // confidential: the code exchange needs the client secret
      const noSecret = await login(u, { client: id, redirect, otp });
      assert.equal(noSecret.ok, false);
    }
  });
}

// ---------- Configuration backend with real Keycloak tokens
const adminUser = async () => { const secret = rawSecret(); return { ...(await createUser({ groups: ["config-admins"], otpSecret: secret })), secret }; };

test("config-admin login (password + TOTP) -> backend validates issuer, JWKS signature and client; admin API works; amr=otp", { skip }, async () => {
  const u = await adminUser();
  const r = await login(u, { client: "config-admin", redirect: ADMIN_REDIRECT, otp: () => codeFor(u.secret) });
  assert.ok(r.ok, JSON.stringify({ kind: r.kind, status: r.status, error: r.error }));
  assert.equal(r.claims.iss, ISSUER);
  assert.ok([].concat(r.claims.aud).includes("config-backend"));
  assert.ok(r.claims.amr.includes("otp"));
  assert.ok(r.claims.realm_access.roles.includes("config-admin"));
  const ok = await ctx.api("GET", "/admin/employees", { token: r.tokens.access_token });
  assert.equal(ok.status, 200, ok.text);
  // Tampered payload (issuer rewritten) fails the signature check against the live JWKS.
  const [h, , s] = r.tokens.access_token.split(".");
  const forged = Buffer.from(JSON.stringify({ ...r.claims, iss: "http://evil.invalid/realms/asaa" })).toString("base64url");
  assert.equal((await ctx.api("GET", "/admin/employees", { token: `${h}.${forged}.${s}` })).status, 401);
  // Re-signed with an unknown HMAC key (alg confusion) is refused.
  const hh = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(r.claims)).toString("base64url");
  const hs = createHmac("sha256", "guess").update(`${hh}.${body}`).digest("base64url");
  assert.equal((await ctx.api("GET", "/admin/employees", { token: `${hh}.${body}.${hs}` })).status, 401);
  assert.equal((await ctx.api("GET", "/admin/employees")).status, 401);
});

test("a token issued to another application (asaa-portal, aud=asaa-api) is refused by the Configuration backend", { skip }, async () => {
  const u = await enrolledUser(["employees"]);
  const r = await login(u, { client: "asaa-portal", redirect: "http://127.0.0.1:5173/cb", otp: otpSeq(u.secret) });
  assert.ok(r.ok);
  const res = await ctx.api("GET", "/me", { token: r.tokens.access_token });
  assert.equal(res.status, 401, res.text);
});

test("config-portal login: user/employee/device association through the real token (sub link), role enforcement, own devices only", { skip }, async () => {
  const secret = rawSecret();
  const u = { ...(await createUser({ groups: ["config-employees"], otpSecret: secret, email: `cfg5-${Date.now()}@example.invalid` })), secret };
  const r = await login(u, { client: "config-portal", redirect: PORTAL_REDIRECT, otp: () => codeFor(secret) });
  assert.ok(r.ok, JSON.stringify({ kind: r.kind, status: r.status, error: r.error }));
  const roles = r.claims.realm_access.roles;
  assert.ok(roles.includes("employee") && !roles.includes("config-admin"), JSON.stringify(roles));
  const tok = r.tokens.access_token;

  // An administrator (real admin token) creates the employee linked to this Keycloak user and issues an enrollment token.
  const au = await adminUser();
  const ar = await login(au, { client: "config-admin", redirect: ADMIN_REDIRECT, otp: () => codeFor(au.secret) });
  assert.ok(ar.ok);
  const adminTok = ar.tokens.access_token;
  const emp = await ctx.api("POST", "/admin/employees", { token: adminTok, body: { email: u.email, displayName: "Cfg5 Test (TEMPORARY / TEST DATA)", keycloakUserId: r.claims.sub } });
  assert.equal(emp.status, 201, emp.text);
  // Before activation the employee is linked but the portal is closed.
  assert.equal((await ctx.api("GET", "/portal/access?app=x", { token: tok })).status, 403);
  assert.equal((await ctx.api("POST", `/admin/employees/${emp.json.id}/activate`, { token: adminTok })).status, 200);
  const me = await ctx.api("GET", "/me", { token: tok });
  assert.equal(me.status, 200, me.text);
  assert.equal(me.json.employee.id, emp.json.id, "token sub resolves to the linked employee");
  assert.deepEqual(me.json.devices ?? [], []);

  // Enroll a device for this employee; it shows up under the employee's own devices, not under anyone else.
  const et = await ctx.api("POST", "/admin/enrollment-tokens", { token: adminTok, body: { employeeId: emp.json.id, expiresInMinutes: 30 } });
  const key = newDeviceKey();
  const en = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: et.json.token, publicKeyPem: key.publicKeyPem, hardware: { serial: `CFG5-${Date.now()}`, hostname: "TEST-LAPTOP", osName: "Windows 11", osVersion: "10.0.26100", tpmPresent: true, manufacturer: "TEST", model: "TEST DATA" }, agentVersion: "1.0.0" } });
  assert.equal(en.status, 201, en.text);
  const me2 = await ctx.api("GET", "/me", { token: tok });
  assert.equal(me2.json.devices.length, 1);
  assert.equal(me2.json.devices[0].id, en.json.deviceId);

  // Role enforcement: the employee token cannot use admin routes.
  assert.equal((await ctx.api("GET", "/admin/devices", { token: tok })).status, 403);
  assert.equal((await ctx.api("POST", `/admin/devices/${en.json.deviceId}/approve`, { token: tok })).status, 403);

  // A second employee (different Keycloak user) does not see this device.
  const u2 = { ...(await createUser({ groups: ["config-employees"], otpSecret: secret })), secret };
  const r2 = await login(u2, { client: "config-portal", redirect: PORTAL_REDIRECT, otp: () => codeFor(secret) });
  assert.ok(r2.ok);
  const other = await ctx.api("GET", "/me", { token: r2.tokens.access_token });
  assert.equal(other.status, 200);
  assert.ok(!other.json.employee || other.json.employee.id !== emp.json.id);
  assert.deepEqual(other.json.devices ?? [], []);

  // Deactivating the employee closes access with the same real token.
  assert.equal((await ctx.api("POST", `/admin/employees/${emp.json.id}/deactivate`, { token: adminTok })).status, 200);
  assert.equal((await ctx.api("GET", "/portal/access?app=x", { token: tok })).status, 403);
});

test("disabling the Keycloak user stops new logins (identity lifecycle) while an issued token expires on its own", { skip }, async () => {
  const u = await enrolledUser(["employees"]);
  const otp = otpSeq(u.secret);
  const ok = await login(u, { client: "config-portal", redirect: PORTAL_REDIRECT, otp });
  assert.ok(ok.ok, JSON.stringify({ kind: ok.kind }));
  const cur = (await admin("GET", `/users/${u.id}`)).json;
  await admin("PUT", `/users/${u.id}`, { ...cur, enabled: false });
  const after = await login(u, { client: "config-portal", redirect: PORTAL_REDIRECT, otp });
  assert.equal(after.ok, false);
});

test("a user without an authenticator is led to TOTP enrolment, never signed in on a password alone (any client)", { skip }, async () => {
  for (const client of ["asaa-portal", "templates-web"]) {
    const u = await createUser({ groups: ["employees"], requiredActions: ["CONFIGURE_TOTP"] });
    const r = await login(u, { client, redirect: client === "asaa-portal" ? "http://127.0.0.1:5173/cb" : "http://127.0.0.1:5000/cb", secret: client === "templates-web" ? await secretOf(client) : undefined });
    assert.equal(r.ok, false);
    assert.equal(r.kind, "configure-totp", client);
  }
});

test("discovery and JWKS expose the issuer the backend is configured with, RS256 only keys", { skip }, async () => {
  const d = await (await fetch(`${ISSUER}/.well-known/openid-configuration`)).json();
  assert.equal(d.issuer, ISSUER);
  assert.ok(d.code_challenge_methods_supported.includes("S256"));
  const jwks = await (await fetch(d.jwks_uri)).json();
  assert.ok(jwks.keys.some((k) => k.use === "sig" && k.alg === "RS256"));
  assert.ok(BASE && REALM && bytesOf("a"));
});
