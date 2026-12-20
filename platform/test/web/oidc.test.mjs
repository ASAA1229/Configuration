import { test } from "node:test";
import assert from "node:assert/strict";
import {
  b64uEncode, b64uDecode, pkceChallenge, createPkce, randomString, buildAuthUrl, parseCallbackParams, decodeJwt,
  validateIdToken, safeEqual, OidcClient, MARKER_KEY, PENDING_KEY,
} from "../../web/shared/oidc.mjs";

const ISS = "https://id.test/realms/asaa";
const AUD = "config-admin";
const enc = new TextEncoder();

// ---- a test JWKS (never a real key) ----
async function makeKey(kid = "k1") {
  const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, use: "sig", alg: "RS256" };
  return { privateKey: pair.privateKey, jwks: { keys: [jwk] }, kid };
}
async function signJwt(key, payload, header = {}) {
  const h = b64uEncode(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid: key.kid, ...header })));
  const p = b64uEncode(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.privateKey, enc.encode(`${h}.${p}`)));
  return `${h}.${p}.${b64uEncode(sig)}`;
}
const NOW = Date.UTC(2026, 0, 1, 12, 0, 0);
const claims = (over = {}) => ({ iss: ISS, aud: AUD, sub: "u1", iat: NOW / 1000, exp: NOW / 1000 + 300, nonce: "n1", ...over });

test("PKCE: RFC 7636 appendix B vector, S256 only, verifier length and charset", async () => {
  assert.equal(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  const p = await createPkce();
  assert.equal(p.method, "S256");
  assert.match(p.verifier, /^[A-Za-z0-9_-]{43,128}$/);
  assert.equal(p.challenge, await pkceChallenge(p.verifier));
  assert.notEqual(randomString(), randomString());
});

test("base64url round trip", () => {
  const bytes = new Uint8Array([251, 255, 254, 0, 1]);
  assert.deepEqual(b64uDecode(b64uEncode(bytes)), bytes);
  assert.ok(!/[+/=]/.test(b64uEncode(bytes)));
});

test("auth URL carries PKCE S256, state, nonce and code flow", () => {
  const u = new URL(buildAuthUrl({ authorizationEndpoint: `${ISS}/protocol/openid-connect/auth`, clientId: AUD, redirectUri: "https://app.test/admin/", scope: "openid", state: "s", nonce: "n", challenge: "c", prompt: "none" }));
  const g = (k) => u.searchParams.get(k);
  assert.deepEqual([g("response_type"), g("code_challenge_method"), g("code_challenge"), g("state"), g("nonce"), g("prompt"), g("client_id")], ["code", "S256", "c", "s", "n", "none", AUD]);
});

test("callback parsing and constant-time state comparison", () => {
  assert.deepEqual(parseCallbackParams("?code=a&state=b"), { code: "a", state: "b", error: null, errorDescription: null });
  assert.equal(parseCallbackParams("?error=login_required&state=b").error, "login_required");
  assert.equal(safeEqual("abc", "abc"), true);
  assert.equal(safeEqual("abc", "abd"), false);
  assert.equal(safeEqual("abc", "abcd"), false);
  assert.equal(safeEqual(undefined, "a"), false);
});

test("a valid ID token passes and returns claims", async () => {
  const key = await makeKey();
  const out = await validateIdToken(await signJwt(key, claims()), { jwks: key.jwks, issuer: ISS, audience: AUD, nonce: "n1", now: NOW });
  assert.equal(out.sub, "u1");
});

test("token validation rejects: bad signature, wrong key, issuer, audience, expiry, nonce, alg", async () => {
  const key = await makeKey(); const other = await makeKey("k1"); // same kid, different key
  const opts = { jwks: key.jwks, issuer: ISS, audience: AUD, nonce: "n1", now: NOW };
  const bad = (token, o, code) => assert.rejects(validateIdToken(token, { ...opts, ...o }), (e) => e.code === code, code);
  const good = await signJwt(key, claims());
  const [h, p] = good.split(".");
  await bad(`${h}.${p}.${b64uEncode(new Uint8Array(256))}`, {}, "bad_signature");
  await bad(await signJwt(other, claims()), {}, "bad_signature");
  await bad(await signJwt(key, claims({ iss: "https://evil.test" })), {}, "bad_issuer");
  await bad(await signJwt(key, claims({ aud: "other-client" })), {}, "bad_audience");
  await bad(await signJwt(key, claims({ aud: [AUD, "x"], azp: "x" })), {}, "bad_audience");
  await bad(await signJwt(key, claims({ exp: NOW / 1000 - 3600 })), {}, "expired");
  await bad(await signJwt(key, claims({ nonce: "different" })), {}, "bad_nonce");
  await bad(await signJwt(key, claims({ nonce: undefined })), {}, "bad_nonce");
  await bad(await signJwt(key, claims({ iat: NOW / 1000 + 3600 })), {}, "bad_iat");
  await bad(await signJwt(key, claims({ sub: "" })), {}, "bad_subject");
  await bad(await signJwt(key, claims(), { alg: "none" }), {}, "bad_alg");
  await bad(await signJwt(key, claims(), { alg: "HS256" }), {}, "bad_alg");
  await bad(await signJwt(key, claims(), { kid: "unknown" }), {}, "unknown_key");
  await bad("not.a.jwt!", {}, "bad_token");
  await bad("only-one-part", {}, "bad_token");
  // accepted: audience array with matching azp
  await validateIdToken(await signJwt(key, claims({ aud: [AUD, "x"], azp: AUD })), opts);
});

test("decodeJwt rejects malformed tokens", () => {
  assert.throws(() => decodeJwt("a.b"), /Malformed/);
  assert.throws(() => decodeJwt(".."), /Malformed/);
});

// ---- full client flow against a fake identity provider ----
function harness(key, { signedInMarker = false } = {}) {
  const store = new Map(signedInMarker ? [[MARKER_KEY, "1"]] : []);
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
  const loc = { search: "", hash: "#/devices", pathname: "/admin/", assigned: [], assign(u) { this.assigned.push(u); } };
  const hist = { replaced: [], replaceState(_s, _t, url) { this.replaced.push(url); } };
  const issued = {};
  const fetchImpl = async (url, init) => {
    const ok = (body) => ({ ok: true, status: 200, json: async () => body });
    if (url.endsWith("/.well-known/openid-configuration")) return ok({ issuer: ISS, authorization_endpoint: `${ISS}/auth`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/certs`, end_session_endpoint: `${ISS}/logout` });
    if (url === `${ISS}/certs`) return ok(key.jwks);
    if (url === `${ISS}/token`) {
      const form = new URLSearchParams(init.body);
      issued.form = Object.fromEntries(form);
      return ok({ access_token: "ACCESS.TOKEN.VALUE", id_token: await signJwt(key, claims({ iat: NOW / 1000, nonce: issued.nonce })), expires_in: 300 });
    }
    throw new Error(`unexpected ${url}`);
  };
  const client = new OidcClient({ issuer: ISS, clientId: AUD, redirectUri: "https://app.test/admin/", storage, fetchImpl, location: loc, history: hist, now: () => NOW });
  return { client, store, loc, hist, issued };
}
const authParams = (loc) => new URL(loc.assigned.at(-1)).searchParams;
const everything = (store) => [...store.entries()].flat().join("|");

test("full flow: login redirect, callback, token exchange; no token ever reaches storage", async () => {
  const key = await makeKey();
  const { client, store, loc, hist, issued } = harness(key);
  assert.equal(await client.start(), "signed-out");
  await client.login("#/devices");
  const p = authParams(loc);
  assert.equal(p.get("code_challenge_method"), "S256");
  issued.nonce = p.get("nonce");
  // Callback with the matching state.
  loc.search = `?code=abc&state=${p.get("state")}`;
  assert.equal(await client.start(), "signed-in");
  assert.equal(issued.form.grant_type, "authorization_code");
  assert.equal(issued.form.code, "abc");
  assert.equal(await pkceChallenge(issued.form.code_verifier), p.get("code_challenge"));
  assert.equal(client.accessToken, "ACCESS.TOKEN.VALUE");
  assert.equal(client.claims.sub, "u1");
  assert.equal(await client.getAccessToken(), "ACCESS.TOKEN.VALUE");
  // Storage holds only the signed-in marker; the pending login transaction is consumed.
  assert.equal(store.get(MARKER_KEY), "1");
  assert.equal(store.has(PENDING_KEY), false);
  const all = everything(store);
  for (const secret of ["ACCESS.TOKEN.VALUE", client.idToken, issued.form.code_verifier]) assert.ok(!all.includes(secret));
  assert.deepEqual(hist.replaced.at(-1), "/admin/#/devices");
});

test("state mismatch and replayed callbacks are rejected", async () => {
  const key = await makeKey();
  const { client, loc, issued } = harness(key);
  await client.login("");
  const p = authParams(loc); issued.nonce = p.get("nonce");
  loc.search = "?code=abc&state=WRONG";
  await assert.rejects(client.start(), (e) => e.code === "bad_state");
  assert.equal(client.accessToken, null);
  // pending transaction was consumed, so even the right state now fails
  loc.search = `?code=abc&state=${p.get("state")}`;
  await assert.rejects(client.start(), (e) => e.code === "bad_state");
});

test("nonce mismatch in the ID token is rejected", async () => {
  const key = await makeKey();
  const { client, loc, issued } = harness(key);
  await client.login("");
  const p = authParams(loc); issued.nonce = "attacker-nonce";
  loc.search = `?code=abc&state=${p.get("state")}`;
  await assert.rejects(client.start(), (e) => e.code === "bad_nonce");
  assert.equal(client.accessToken, null);
});

test("silent resume: marker triggers prompt=none; login_required falls back to the sign-in screen", async () => {
  const key = await makeKey();
  const { client, store, loc } = harness(key, { signedInMarker: true });
  assert.equal(await client.start(), "redirecting");
  const p = authParams(loc);
  assert.equal(p.get("prompt"), "none");
  loc.search = `?error=login_required&state=${p.get("state")}`;
  assert.equal(await client.start(), "signed-out");
  assert.equal(store.has(MARKER_KEY), false);
});

test("interactive errors surface and clear the marker", async () => {
  const key = await makeKey();
  const { client, store, loc } = harness(key);
  await client.login("");
  loc.search = `?error=access_denied&error_description=No&state=${authParams(loc).get("state")}`;
  await assert.rejects(client.start(), (e) => e.code === "access_denied");
  assert.equal(store.has(MARKER_KEY), false);
});

test("logout clears memory and marker and uses end-session with id_token_hint", async () => {
  const key = await makeKey();
  const { client, store, loc, issued } = harness(key);
  await client.login(""); issued.nonce = authParams(loc).get("nonce");
  loc.search = `?code=abc&state=${authParams(loc).get("state")}`;
  await client.start();
  const idt = client.idToken;
  await client.logout();
  const u = new URL(loc.assigned.at(-1));
  assert.equal(u.pathname, "/realms/asaa/logout");
  assert.equal(u.searchParams.get("id_token_hint"), idt);
  assert.equal(u.searchParams.get("post_logout_redirect_uri"), "https://app.test/admin/");
  assert.equal(client.accessToken, null);
  assert.equal(store.has(MARKER_KEY), false);
});

test("an expiring access token triggers silent renewal instead of being used", async () => {
  const key = await makeKey();
  const h = harness(key);
  h.client.accessToken = "T"; h.client.expiresAt = NOW + 10_000; // inside the 30 s safety window
  assert.equal(await h.client.getAccessToken(), null);
  assert.equal(authParams(h.loc).get("prompt"), "none");
});

test("discovery with a mismatching issuer is refused", async () => {
  const key = await makeKey();
  const h = harness(key);
  h.client.fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ issuer: "https://evil.test", authorization_endpoint: "a", token_endpoint: "b", jwks_uri: "c" }) });
  await assert.rejects(h.client.discover(), (e) => e.code === "bad_issuer");
});

// ---- Auth0-style issuer: discovery and the ID token "iss" end with "/" ----
test("trailing-slash issuer (Auth0): discovery matches with or without the slash in config, ID token iss is checked exactly", async () => {
  const A0 = "https://tenant.example.test/";
  const key = await makeKey();
  for (const configured of [A0, A0.replace(/\/$/, "")]) {
    const store = new Map();
    const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
    const loc = { search: "", hash: "", pathname: "/admin/", assigned: [], assign(u) { this.assigned.push(u); } };
    const seen = {};
    let tokenIss = A0;
    const fetchImpl = async (url, init) => {
      const ok = (body) => ({ ok: true, status: 200, json: async () => body });
      if (url === `${A0}.well-known/openid-configuration`) return ok({ issuer: A0, authorization_endpoint: `${A0}authorize`, token_endpoint: `${A0}oauth/token`, jwks_uri: `${A0}.well-known/jwks.json`, end_session_endpoint: `${A0}oidc/logout` });
      if (url === `${A0}.well-known/jwks.json`) return ok(key.jwks);
      if (url === `${A0}oauth/token`) return ok({ access_token: "OPAQUE", id_token: await signJwt(key, claims({ iss: tokenIss, nonce: seen.nonce })), expires_in: 86400 });
      throw new Error(`unexpected ${url} ${init ? "" : ""}`);
    };
    const client = new OidcClient({ issuer: configured, clientId: AUD, redirectUri: "https://app.test/admin/", storage, fetchImpl, location: loc, history: { replaceState() {} }, now: () => NOW });
    await client.login("");
    const p = new URL(loc.assigned.at(-1)).searchParams;
    assert.equal(new URL(loc.assigned.at(-1)).origin + new URL(loc.assigned.at(-1)).pathname, `${A0}authorize`);
    seen.nonce = p.get("nonce");
    loc.search = `?code=abc&state=${p.get("state")}`;
    assert.equal(await client.start(), "signed-in", `configured ${configured}`);
    assert.equal(client.claims.iss, A0);

    // An ID token whose iss differs from discovery (slash dropped) is refused.
    const c2 = new OidcClient({ issuer: configured, clientId: AUD, redirectUri: "https://app.test/admin/", storage, fetchImpl, location: loc, history: { replaceState() {} }, now: () => NOW });
    tokenIss = A0.replace(/\/$/, "");
    loc.search = ""; await c2.login("");
    const p2 = new URL(loc.assigned.at(-1)).searchParams; seen.nonce = p2.get("nonce");
    loc.search = `?code=abc&state=${p2.get("state")}`;
    await assert.rejects(c2.start(), (e) => e.code === "bad_issuer");
    tokenIss = A0;

    // Logout goes to the discovered end-session endpoint.
    await client.logout();
    const u = new URL(loc.assigned.at(-1));
    assert.equal(`${u.origin}${u.pathname}`, `${A0}oidc/logout`);
    assert.equal(u.searchParams.get("client_id"), AUD);
    assert.equal(u.searchParams.get("post_logout_redirect_uri"), "https://app.test/admin/");
  }
});

test("unreachable sign-in service gives a visible discovery_failed error, not a hang or raw TypeError", async () => {
  const key = await makeKey();
  const h = harness(key);
  h.client.fetchImpl = async () => { throw new TypeError("Failed to fetch"); };
  await assert.rejects(h.client.login(""), (e) => e.code === "discovery_failed" && /Could not reach the sign-in service/.test(e.message));
  h.client.meta = null;
  h.client.fetchImpl = async () => ({ ok: false, status: 404, json: async () => ({}) });
  await assert.rejects(h.client.login(""), (e) => e.code === "discovery_failed");
});

test("logout still signs out locally when discovery fails", async () => {
  const key = await makeKey();
  const h = harness(key);
  h.client.accessToken = "T"; h.store.set(MARKER_KEY, "1");
  h.client.fetchImpl = async () => { throw new TypeError("Failed to fetch"); };
  await h.client.logout();
  assert.equal(h.client.accessToken, null);
  assert.equal(h.store.has(MARKER_KEY), false);
  assert.equal(h.loc.assigned.at(-1), "https://app.test/admin/");
});

test("audience: sent on the authorize request only when configured (Auth0 API audience)", async () => {
  const base = { authorizationEndpoint: `${ISS}/auth`, clientId: AUD, redirectUri: "https://app.test/admin/", scope: "openid", state: "s", nonce: "n", challenge: "c" };
  assert.equal(new URL(buildAuthUrl(base)).searchParams.has("audience"), false);
  assert.equal(new URL(buildAuthUrl({ ...base, audience: "https://asaa-api.asaa1229" })).searchParams.get("audience"), "https://asaa-api.asaa1229");
  const loc = { search: "", hash: "", pathname: "/admin/", assigned: [], assign(u) { this.assigned.push(u); } };
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
  const fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ issuer: ISS, authorization_endpoint: `${ISS}/auth`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/certs` }) });
  const client = new OidcClient({ issuer: ISS, clientId: AUD, audience: "https://asaa-api.asaa1229", redirectUri: "https://app.test/admin/", storage, fetchImpl, location: loc, history: { replaceState() {} }, now: () => NOW });
  await client.login("");
  assert.equal(new URL(loc.assigned.at(-1)).searchParams.get("audience"), "https://asaa-api.asaa1229");
});
