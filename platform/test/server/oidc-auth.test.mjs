// Provider-neutral user tokens (OIDC_* settings, e.g. Auth0) next to the default Keycloak mode, and the trusted-proxy
// client address. TEMPORARY / TEST DATA only: a fake Auth0-style issuer on loopback with a generated key.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createSign, generateKeyPairSync, randomUUID } from "node:crypto";
import { loadConfig, resolveUserAuth, configSummary } from "../../server/config.mjs";
import { createJwtVerifier, trimIssuer } from "../../server/jwt.mjs";
import { createProxyTrust } from "../../server/proxy.mjs";
import { startApp, startFakeKeycloak } from "./helpers.mjs";

const AUDIENCE = "https://asaa-api.asaa1229";
const NS = "https://asaa1229/";
const ROLES_CLAIM = `${NS}roles`;

// Fake Auth0 tenant: issuer ends in "/", discovery document, JWKS at /.well-known/jwks.json.
async function startFakeAuth0({ discoveryIssuer, jwksOrigin } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "auth0-test-key";
  const state = { discoveryHits: 0, jwksHits: 0 };
  let origin;
  const server = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.url === "/.well-known/openid-configuration") {
      state.discoveryHits++;
      return res.end(JSON.stringify({ issuer: discoveryIssuer ?? `${origin}/`, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/oauth/token`, jwks_uri: `${jwksOrigin ?? origin}/.well-known/jwks.json` }));
    }
    if (req.url === "/.well-known/jwks.json") {
      state.jwksHits++;
      return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" }] }));
    }
    res.statusCode = 404;
    res.end("{}");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${server.address().port}`;
  const issuer = `${origin}/`;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  function mint({ sub = "auth0|user-1", aud = [AUDIENCE, `${origin}/userinfo`], azp = "admin-client", iss = issuer, roles, expIn = 600, extra = {} } = {}) {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = b64({ alg: "RS256", typ: "JWT", kid });
    const payload = b64({ iss, sub, aud, azp, iat: nowSec, exp: nowSec + expIn, scope: "openid profile email", ...(roles ? { [ROLES_CLAIM]: roles } : {}), ...extra });
    const sig = createSign("RSA-SHA256").update(`${header}.${payload}`).sign(privateKey).toString("base64url");
    return `${header}.${payload}.${sig}`;
  }
  return { issuer, origin, mint, state, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

describe("configuration: OIDC_* settings", () => {
  test("Keycloak stays the default when OIDC_ISSUER is unset", () => {
    const cfg = loadConfig({ KEYCLOAK_ISSUER: "http://127.0.0.1:8280/realms/asaa", OIDC_AUDIENCE: AUDIENCE, OIDC_ROLES_CLAIM: ROLES_CLAIM });
    const auth = resolveUserAuth(cfg);
    assert.equal(auth.provider, "keycloak");
    assert.equal(auth.jwksUrl, "http://127.0.0.1:8280/realms/asaa/protocol/openid-connect/certs");
    assert.deepEqual(auth.allowedClients, ["config-admin", "config-portal"]);
    assert.equal(auth.rolesClaim, "");
    assert.deepEqual(auth.audiences, []);
  });

  test("OIDC_ISSUER selects the provider-neutral mode with discovery when OIDC_JWKS_URL is unset", () => {
    const cfg = loadConfig({ KEYCLOAK_ISSUER: "http://127.0.0.1:8280/realms/asaa", OIDC_ISSUER: "https://tenant.example/", OIDC_AUDIENCE: `${AUDIENCE}, other`, OIDC_ROLES_CLAIM: ROLES_CLAIM, OIDC_CLAIM_NAMESPACE: NS, OIDC_ALLOWED_CLIENTS: "a,b" });
    const auth = resolveUserAuth(cfg);
    assert.equal(auth.provider, "oidc");
    assert.equal(auth.issuer, "https://tenant.example/");
    assert.equal(auth.discovery, true);
    assert.equal(auth.jwksUrl, "");
    assert.deepEqual(auth.audiences, [AUDIENCE, "other"]);
    assert.deepEqual(auth.allowedClients, ["a", "b"]);
    assert.equal(auth.rolesClaim, ROLES_CLAIM);
    assert.equal(auth.claimNamespace, NS);
    assert.equal(configSummary(cfg).keycloakJwtVerification, true);
  });

  test("OIDC_JWKS_URL turns discovery off; TRUSTED_PROXIES is a list", () => {
    const cfg = loadConfig({ OIDC_ISSUER: "https://tenant.example/", OIDC_JWKS_URL: "https://tenant.example/keys", TRUSTED_PROXIES: "10.0.0.0/8, 127.0.0.1" });
    const auth = resolveUserAuth(cfg);
    assert.equal(auth.discovery, false);
    assert.equal(auth.jwksUrl, "https://tenant.example/keys");
    assert.deepEqual(cfg.trustedProxies, ["10.0.0.0/8", "127.0.0.1"]);
  });

  test("trimIssuer drops trailing slashes only", () => {
    assert.equal(trimIssuer("https://t.example/"), "https://t.example");
    assert.equal(trimIssuer("https://t.example/realms/asaa"), "https://t.example/realms/asaa");
  });
});

describe("JWT verifier: OIDC mode (Auth0-style tokens)", () => {
  let idp;
  before(async () => { idp = await startFakeAuth0(); });
  after(async () => { await idp.close(); });
  const verifier = (over = {}) => createJwtVerifier({ provider: "oidc", issuer: idp.issuer, discovery: true, audiences: [AUDIENCE], rolesClaim: ROLES_CLAIM, claimNamespace: NS, ...over });

  test("accepts a token with the API audience; roles, email, name and sid come from the namespaced claims", async () => {
    const sid = randomUUID();
    const p = await verifier().verify(idp.mint({ roles: ["config-admin", 7], extra: { [`${NS}email`]: "Admin@Example.test", [`${NS}email_verified`]: true, [`${NS}name`]: "Ada", [`${NS}sid`]: sid } }));
    assert.equal(p.sub, "auth0|user-1");
    assert.deepEqual(p.roles, ["config-admin"]);
    assert.equal(p.email, "admin@example.test");
    assert.equal(p.emailVerified, true);
    assert.equal(p.name, "Ada");
    assert.equal(p.sid, sid);
    assert.equal(p.clientId, "admin-client");
    assert.ok(idp.state.discoveryHits >= 1);
  });

  test("issuer comparison tolerates a trailing slash on either side", async () => {
    const noSlash = trimIssuer(idp.issuer);
    await verifier({ issuer: noSlash }).verify(idp.mint());
    await verifier().verify(idp.mint({ iss: noSlash }));
  });

  test("rejects a wrong audience, a foreign issuer and a missing audience setting", async () => {
    await assert.rejects(verifier().verify(idp.mint({ aud: "https://other-api" })), /audience is not accepted/);
    await assert.rejects(verifier().verify(idp.mint({ aud: null })), /audience is not accepted/);
    await assert.rejects(verifier().verify(idp.mint({ iss: "https://evil.example/" })), /issuer is not accepted/);
    await assert.rejects(verifier({ audiences: [] }).verify(idp.mint()), /OIDC_AUDIENCE/);
    await assert.rejects(verifier().verify(idp.mint({ expIn: -120 })), /expired/);
  });

  test("OIDC_ALLOWED_CLIENTS, when set, limits the azp", async () => {
    await verifier({ allowedClients: ["admin-client"] }).verify(idp.mint());
    await assert.rejects(verifier({ allowedClients: ["portal-client"] }).verify(idp.mint()), /accepted client/);
  });

  test("namespaced claims are ignored without OIDC_CLAIM_NAMESPACE; roles claim ignored without OIDC_ROLES_CLAIM", async () => {
    const p = await verifier({ claimNamespace: "", rolesClaim: "" }).verify(idp.mint({ roles: ["config-admin"], extra: { [`${NS}email`]: "a@b.test" } }));
    assert.deepEqual(p.roles, []);
    assert.equal(p.email, null);
  });

  test("discovery must name the same issuer and a JWKS on the issuer origin", async () => {
    const bad = await startFakeAuth0({ discoveryIssuer: "https://other.example/" });
    try {
      await assert.rejects(createJwtVerifier({ provider: "oidc", issuer: bad.issuer, discovery: true, audiences: [AUDIENCE] }).verify(bad.mint()), /signing keys are unavailable/);
    } finally { await bad.close(); }
    const offsite = await startFakeAuth0({ jwksOrigin: "http://127.0.0.2:1" });
    try {
      await assert.rejects(createJwtVerifier({ provider: "oidc", issuer: offsite.issuer, discovery: true, audiences: [AUDIENCE] }).verify(offsite.mint()), /signing keys are unavailable/);
    } finally { await offsite.close(); }
  });

  test("an explicit OIDC_JWKS_URL skips discovery", async () => {
    const before = idp.state.discoveryHits;
    await verifier({ discovery: false, jwksUrl: `${idp.origin}/.well-known/jwks.json` }).verify(idp.mint());
    assert.equal(idp.state.discoveryHits, before);
  });
});

describe("JWT verifier: Keycloak mode is unchanged", () => {
  let kc;
  before(async () => { kc = await startFakeKeycloak(); });
  after(async () => { await kc.close(); });
  const verifier = () => createJwtVerifier({ issuer: kc.issuer, jwksUrl: `${kc.issuer}/protocol/openid-connect/certs`, allowedClients: ["config-admin", "config-portal"] });

  test("roles only from realm_access.roles, client check by azp, no audience requirement", async () => {
    const p = await verifier().verify(kc.mint({ roles: ["employee"], extra: { [ROLES_CLAIM]: ["config-admin"], [`${NS}email`]: "x@y.test" } }));
    assert.deepEqual(p.roles, ["employee"]);
    assert.equal(p.email, null);
    assert.equal(p.clientId, "config-portal");
    await assert.rejects(verifier().verify(kc.mint({ azp: "someone-else" })), /accepted client/);
  });
});

describe("server with OIDC_* settings", () => {
  let idp, ctx;
  before(async () => {
    idp = await startFakeAuth0();
    ctx = await startApp({ configOverrides: { oidc: { issuer: idp.issuer, audiences: [AUDIENCE], jwksUrl: "", allowedClients: [], rolesClaim: ROLES_CLAIM, claimNamespace: NS } } });
  });
  after(async () => { await ctx.cleanup(); await idp.close(); });

  test("an Auth0-style admin token reaches an admin endpoint; no role is refused", async () => {
    const ok = await ctx.api("GET", "/admin/employees", { token: idp.mint({ roles: ["config-admin"] }) });
    assert.equal(ok.status, 200);
    const denied = await ctx.api("GET", "/admin/employees", { token: idp.mint({ roles: [] }) });
    assert.equal(denied.status, 403);
    const wrongAud = await ctx.api("GET", "/admin/employees", { token: idp.mint({ roles: ["config-admin"], aud: "https://other-api" }) });
    assert.equal(wrongAud.status, 401);
  });

  test("served web apps may call the identity provider origin (CSP connect-src)", async () => {
    const res = await fetch(`${ctx.base}/admin/`);
    if (res.status === 200) assert.match(res.headers.get("content-security-policy"), new RegExp(`connect-src 'self' ${idp.origin.replace(/[.]/g, "\\.")}`));
    else assert.equal(res.status, 404); // web root absent in this checkout
    await res.arrayBuffer();
  });
});

describe("trusted proxy client address", () => {
  const req = (remoteAddress, xff) => ({ socket: { remoteAddress }, headers: xff === undefined ? {} : { "x-forwarded-for": xff } });

  test("no trusted proxies: X-Forwarded-For is ignored", () => {
    const t = createProxyTrust([]);
    assert.equal(t.clientIp(req("172.18.0.5", "203.0.113.9")), "172.18.0.5");
    assert.equal(t.clientIp(req("::ffff:10.0.0.1")), "10.0.0.1");
  });

  test("a trusted peer's header is read from the right, skipping trusted hops", () => {
    const t = createProxyTrust(["172.18.0.0/16", "::1"]);
    assert.equal(t.clientIp(req("::ffff:172.18.0.2", "203.0.113.9")), "203.0.113.9");
    assert.equal(t.clientIp(req("172.18.0.2", "6.6.6.6, 203.0.113.9")), "203.0.113.9", "a client-supplied left entry is not believed");
    assert.equal(t.clientIp(req("172.18.0.2", "203.0.113.9, 172.18.0.3")), "203.0.113.9");
    assert.equal(t.clientIp(req("::1", "2001:db8::7")), "2001:db8::7");
    assert.equal(t.clientIp(req("172.18.0.2")), "172.18.0.2");
    assert.equal(t.clientIp(req("172.18.0.2", "not-an-ip")), "172.18.0.2");
  });

  test("an untrusted peer cannot pick its address", () => {
    const t = createProxyTrust(["172.18.0.0/16"]);
    assert.equal(t.clientIp(req("198.51.100.4", "1.2.3.4")), "198.51.100.4");
  });

  test("invalid entries are refused at start", () => {
    assert.throws(() => createProxyTrust(["caddy"]), /not an IP/);
    assert.throws(() => createProxyTrust(["10.0.0.0/33"]), /invalid prefix/);
  });

  test("the server logs the forwarded address only behind a trusted proxy", async () => {
    const seen = [];
    const logger = { info: (msg, f) => { if (msg === "request") seen.push(f.ip); }, error() {}, warn() {}, debug() {} };
    for (const trustedProxies of [["127.0.0.1", "::1"], []]) {
      const ctx = await startApp({ configOverrides: { trustedProxies }, deps: { logger } });
      try {
        await ctx.api("GET", "/health", { headers: { "x-forwarded-for": "203.0.113.50" } });
      } finally { await ctx.cleanup(); }
    }
    assert.equal(seen[0], "203.0.113.50");
    assert.notEqual(seen[1], "203.0.113.50");
  });
});
