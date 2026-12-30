// Static tests of the Keycloak realm definition (CFG-02, CFG-03, CFG-23). No Keycloak needed.
// Run: node --test platform/test/identity/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { base32Encode, hotp, totp } from "./totp.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const realm = JSON.parse(readFileSync(join(root, "identity", "realm", "asaa-realm.json"), "utf8"));
const client = (id) => realm.clients.find((c) => c.clientId === id);
const flow = (alias) => realm.authenticationFlows.find((f) => f.alias === alias);
const uiClients = ["config-admin", "config-portal"];
const CLIENTS = ["asaa-api", "asaa-api-docs", "asaa-identity-sync", "asaa-portal", "config-admin", "config-backend", "config-breakglass-check", "config-portal", "jarvis-companion", "jarvis-events"];

test("realm identity and version marker", () => {
  assert.equal(realm.realm, "asaa");
  assert.ok(Number(realm.attributes["asaa.realmVersion"]) >= 4, "realmVersion bumped for the config clients");
  assert.equal(realm.registrationAllowed, false);
  assert.equal(realm.sslRequired, "external");
});

test("the realm holds exactly the clients of the active projects", () => {
  assert.deepEqual(realm.clients.map((c) => c.clientId).sort(), CLIENTS);
});

test("no group, scope mapping or service account points at a missing role or client", () => {
  const roles = new Set(realm.roles.realm.map((r) => r.name));
  for (const g of realm.groups) for (const r of g.realmRoles) assert.ok(roles.has(r), `${g.name}: ${r}`);
  for (const s of realm.scopeMappings) {
    assert.ok(client(s.client), s.client);
    for (const r of s.roles) assert.ok(roles.has(r), `${s.client}: ${r}`);
  }
  for (const u of realm.users) assert.ok(client(u.serviceAccountClientId), u.username);
});

test("employees keep exactly their ASAA self-service roles", () => {
  assert.deepEqual([...realm.groups.find((g) => g.name === "employees").realmRoles].sort(), [
    "expense:claim:read", "expense:claim:submit", "hr:leave:read", "hr:leave:request", "procurement:request:read",
    "procurement:request:submit", "tms:timesheet:read", "tms:timesheet:submit", "tms:timesheet:write",
  ]);
});

for (const id of uiClients) {
  test(`${id}: public client, PKCE S256, no implicit or password grant`, () => {
    const c = client(id);
    assert.ok(c, "client exists");
    assert.equal(c.publicClient, true);
    assert.equal(c.standardFlowEnabled, true);
    assert.equal(c.implicitFlowEnabled, false);
    assert.equal(c.directAccessGrantsEnabled, false);
    assert.equal(c.serviceAccountsEnabled, false);
    assert.equal(c.attributes["pkce.code.challenge.method"], "S256");
  });

  test(`${id}: redirect URIs are exact loopback paths, no catch-all`, () => {
    const c = client(id);
    const path = id.replace("config-", "");
    assert.deepEqual(c.redirectUris, [`http://127.0.0.1:8090/${path}/*`, `http://127.0.0.1:8088/${path}/*`]);
    assert.deepEqual(c.webOrigins, ["http://127.0.0.1:8090", "http://127.0.0.1:8088"]);
    for (const u of [...c.redirectUris, ...c.webOrigins]) assert.ok(!/^\*|\/\*\*|:\/\/\*/.test(u) && u !== "*", u);
    assert.deepEqual(c.attributes["post.logout.redirect.uris"].split("##"), c.redirectUris);
  });

  test(`${id}: tokens include aud=config-backend and realm roles`, () => {
    const c = client(id);
    const aud = c.protocolMappers.find((m) => m.protocolMapper === "oidc-audience-mapper");
    assert.ok(aud, "audience mapper");
    assert.equal(aud.config["included.client.audience"], "config-backend");
    assert.equal(aud.config["access.token.claim"], "true");
    const roles = c.protocolMappers.find((m) => m.protocolMapper === "oidc-usermodel-realm-role-mapper");
    assert.equal(roles.config["claim.name"], "realm_access.roles");
    assert.ok(c.protocolMappers.some((m) => m.protocolMapper === "oidc-amr-mapper"), "amr claim shows the second factor");
  });

  test(`${id}: no offline sessions for the public client, full scope off`, () => {
    const c = client(id);
    assert.ok(!c.defaultClientScopes.includes("offline_access"));
    assert.ok(!(c.optionalClientScopes ?? []).includes("offline_access"));
    assert.equal(c.fullScopeAllowed, false);
    const sm = realm.scopeMappings.find((s) => s.client === id);
    assert.deepEqual([...sm.roles].sort(), ["config-admin", "config-helpdesk", "employee"]);
  });
}

test("config-backend is bearer-only and not a login client", () => {
  const c = client("config-backend");
  assert.equal(c.bearerOnly, true);
  assert.equal(c.standardFlowEnabled, false);
  assert.equal(c.directAccessGrantsEnabled, false);
});

test("no public client in the realm is offered offline_access", () => {
  for (const c of realm.clients.filter((x) => x.publicClient)) {
    assert.ok(![...(c.defaultClientScopes ?? []), ...(c.optionalClientScopes ?? [])].includes("offline_access"), c.clientId);
  }
});

test("realm roles and group mapping", () => {
  const names = realm.roles.realm.map((r) => r.name);
  for (const r of ["config-admin", "config-helpdesk", "employee"]) assert.ok(names.includes(r), r);
  const g = (n) => realm.groups.find((x) => x.name === n);
  assert.ok(g("config-admins").realmRoles.includes("config-admin"));
  assert.ok(!g("config-helpdesk").realmRoles.includes("config-admin"));
  assert.ok(!g("config-employees").realmRoles.includes("config-admin"));
  assert.ok(!g("config-employees").realmRoles.includes("config-helpdesk"));
  assert.ok(g("config-employees").realmRoles.includes("employee"));
  assert.ok(g("config-helpdesk").realmRoles.includes("config-helpdesk"));
});

test("TOTP policy is Google Authenticator compatible", () => {
  assert.equal(realm.otpPolicyType, "totp");
  assert.equal(realm.otpPolicyAlgorithm, "HmacSHA1");
  assert.equal(realm.otpPolicyDigits, 6);
  assert.equal(realm.otpPolicyPeriod, 30);
  assert.equal(realm.otpPolicyLookAheadWindow, 1);
  assert.equal(realm.otpPolicyCodeReusable, false, "a used code must not be accepted again");
  assert.ok(realm.otpSupportedApplications.includes("totpAppGoogleName"));
});

test("required actions: configure OTP and recovery codes are enabled defaults", () => {
  const ra = (a) => realm.requiredActions.find((x) => x.alias === a);
  assert.equal(ra("CONFIGURE_TOTP").enabled, true);
  assert.equal(ra("CONFIGURE_TOTP").defaultAction, true);
  assert.equal(ra("CONFIGURE_RECOVERY_AUTHN_CODES").providerId, "CONFIGURE_RECOVERY_AUTHN_CODES");
  assert.equal(ra("CONFIGURE_RECOVERY_AUTHN_CODES").enabled, true);
  assert.ok(ra("CONFIGURE_RECOVERY_AUTHN_CODES").priority > ra("CONFIGURE_TOTP").priority, "recovery codes after the authenticator");
});

test("browser flow: bound, admins always get a second factor, recovery code is an alternative", () => {
  assert.equal(realm.browserFlow, "asaa-browser");
  const top = flow("asaa-browser");
  assert.equal(top.topLevel, true);
  const forms = flow("asaa forms");
  assert.equal(forms.authenticationExecutions[0].authenticator, "auth-username-password-form");
  assert.equal(forms.authenticationExecutions[0].requirement, "REQUIRED");
  // Every flow referenced by an execution exists.
  for (const f of realm.authenticationFlows) for (const e of f.authenticationExecutions) if (e.flowAlias) assert.ok(flow(e.flowAlias), e.flowAlias);
  const admins = flow("asaa mfa admins");
  const cond = admins.authenticationExecutions.find((e) => e.authenticator === "conditional-user-role");
  assert.equal(cond.requirement, "REQUIRED");
  const cfg = realm.authenticatorConfig.find((c) => c.alias === cond.authenticatorConfig);
  assert.equal(cfg.config.condUserRole, "config-admin");
  assert.equal(cfg.config.negate, "false");
  const adminsFactors = flow("asaa factors admins").authenticationExecutions;
  assert.deepEqual(adminsFactors.map((e) => [e.authenticator ?? e.flowAlias, e.requirement]), [["auth-otp-form", "ALTERNATIVE"], ["auth-recovery-authn-code-form", "ALTERNATIVE"], ["asaa admin enrol", "ALTERNATIVE"]]);
  // Live finding: an admin with no authenticator matches neither alternative (login error). The nested REQUIRED OTP enrols them;
  // it needs its own amr reference or the token loses amr=otp (Keycloak records the last executed OTP form).
  const enrol = flow("asaa admin enrol").authenticationExecutions;
  assert.deepEqual(enrol.map((e) => [e.authenticator, e.requirement]), [["auth-otp-form", "REQUIRED"]]);
  assert.equal(realm.authenticatorConfig.find((c) => c.alias === enrol[0].authenticatorConfig).config["default.reference.value"], "otp");
  const users = flow("asaa mfa users").authenticationExecutions;
  const neg = realm.authenticatorConfig.find((c) => c.alias === users[0].authenticatorConfig);
  assert.equal(neg.config.negate, "true", "the user flow skips admins so they are not asked twice");
  assert.ok(!users.some((e) => e.authenticator === "conditional-user-configured"), "live finding: with it an unenrolled user gets a login error instead of the enrolment page");
  assert.deepEqual(flow("asaa factors users").authenticationExecutions.map((e) => [e.authenticator ?? e.flowAlias, e.requirement]), [["auth-otp-form", "ALTERNATIVE"], ["auth-recovery-authn-code-form", "ALTERNATIVE"], ["asaa user enrol", "ALTERNATIVE"]]);
  const usersFactors = flow("asaa factors users").authenticationExecutions;
  assert.ok(usersFactors.some((e) => e.authenticator === "auth-recovery-authn-code-form" && e.requirement === "ALTERNATIVE"));
});

test("flow design: no REQUIRED sibling next to ALTERNATIVE (Keycloak would ignore the alternatives)", () => {
  for (const f of realm.authenticationFlows) {
    const reqs = f.authenticationExecutions.map((e) => e.requirement);
    if (reqs.includes("ALTERNATIVE")) assert.ok(!reqs.some((r) => r === "REQUIRED" || r === "CONDITIONAL"), `${f.alias} mixes requirements`);
  }
});

test("every authenticator config referenced by a flow exists, aliases are unique", () => {
  const aliases = realm.authenticatorConfig.map((c) => c.alias);
  assert.equal(new Set(aliases).size, aliases.length);
  const used = realm.authenticationFlows.flatMap((f) => f.authenticationExecutions.map((e) => e.authenticatorConfig).filter(Boolean));
  for (const u of used) assert.ok(aliases.includes(u), u);
  assert.equal(new Set(used).size, used.length, "one config per execution");
});

test("brute force detection and sessions", () => {
  assert.equal(realm.bruteForceProtected, true);
  assert.ok(realm.failureFactor >= 3 && realm.failureFactor <= 10);
  assert.ok(realm.maxFailureWaitSeconds >= 60);
  assert.ok(realm.ssoSessionIdleTimeout > 0 && realm.ssoSessionIdleTimeout <= 3600, "idle lifespan is bounded");
  assert.ok(realm.ssoSessionMaxLifespan >= realm.ssoSessionIdleTimeout && realm.ssoSessionMaxLifespan <= 43200, "max lifespan is bounded");
  assert.ok(realm.accessTokenLifespan <= 900);
  assert.equal(realm.revokeRefreshToken, true);
  assert.equal(realm.offlineSessionMaxLifespanEnabled, true);
});

test("password policy is preserved", () => {
  for (const part of ["length(12)", "upperCase(1)", "lowerCase(1)", "digits(1)", "specialChars(1)", "passwordHistory(5)"]) assert.ok(realm.passwordPolicy.includes(part), part);
});

test("audit events cover logins, credentials and recovery codes; admin events on", () => {
  assert.equal(realm.eventsEnabled, true);
  assert.equal(realm.adminEventsEnabled, true);
  for (const e of ["LOGIN", "LOGIN_ERROR", "UPDATE_TOTP", "REMOVE_TOTP", "RECOVERY_CODES_GENERATED", "RECOVERY_CODES_USED"]) assert.ok(realm.enabledEventTypes.includes(e), e);
});

test("emergency-access expiry client is a confidential service account with minimal roles", () => {
  const c = client("config-breakglass-check");
  assert.equal(c.publicClient, false);
  assert.equal(c.serviceAccountsEnabled, true);
  assert.equal(c.standardFlowEnabled, false);
  assert.ok(!c.secret, "no secret in the repo");
  const u = realm.users.find((x) => x.serviceAccountClientId === "config-breakglass-check");
  assert.deepEqual([...u.clientRoles["realm-management"]].sort(), ["manage-users", "query-users", "view-users"]);
});

test("no secrets or credentials are committed in the realm file", () => {
  const text = JSON.stringify(realm);
  assert.ok(!/"secret"\s*:\s*"(?!\*+")[^"]+"/.test(text));
  assert.ok(!/"credentials"\s*:\s*\[\s*\{/.test(text));
  assert.ok(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text));
});

test("TOTP helper matches RFC 6238 and RFC 4226 vectors", () => {
  const key = Buffer.from("12345678901234567890");
  assert.equal(hotp(key, 0), "755224");
  assert.equal(hotp(key, 1), "287082");
  assert.equal(hotp(key, 9), "520489");
  assert.equal(totp(key, { nowMs: 59000, digits: 8 }), "94287082");
  assert.equal(totp(key, { nowMs: 1111111109000, digits: 8 }), "07081804");
  assert.equal(totp(key, { nowMs: 20000000000000, digits: 8 }), "65353130");
  assert.equal(base32Encode(Buffer.from("12345678901234567890")), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
});

test("web apps' config.json issuer matches the local Keycloak and the realm clients", () => {
  for (const [app, clientId] of [["admin", "config-admin"], ["portal", "config-portal"]]) {
    const cfg = JSON.parse(readFileSync(new URL(`../../web/${app}/config.json`, import.meta.url), "utf8"));
    assert.equal(cfg.issuer, "http://127.0.0.1:8280/realms/asaa");
    assert.equal(cfg.clientId, clientId);
    const client = realm.clients.find((c) => c.clientId === clientId);
    for (const origin of ["http://127.0.0.1:8090", "http://127.0.0.1:8088"]) {
      assert.ok(client.redirectUris.includes(`${origin}/${app}/*`), `${clientId} redirect ${origin}`);
    }
  }
});
