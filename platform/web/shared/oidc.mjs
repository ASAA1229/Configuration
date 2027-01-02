// OIDC Authorization Code + PKCE (S256) client for a public OIDC client (Keycloak on the laptop/LAN, Auth0 when hosted).
// - The access and ID tokens live in memory only. Nothing token-like is ever written to storage.
// - sessionStorage holds only the short-lived login transaction (state, nonce, PKCE verifier) and a
//   "signed in" marker used to attempt silent re-authentication (prompt=none) after a reload.
// - The ID token is validated: RS256 signature via the issuer JWKS (WebCrypto), issuer, audience, expiry, nonce.

export const MARKER_KEY = "asaa.cfg.signedin";
export const PENDING_KEY = "asaa.cfg.pending";

export class OidcError extends Error {
  constructor(code, message) { super(message); this.name = "OidcError"; this.code = code; }
}

export function b64uEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomString(bytes = 32, c = globalThis.crypto) {
  return b64uEncode(c.getRandomValues(new Uint8Array(bytes)));
}

export async function pkceChallenge(verifier, c = globalThis.crypto) {
  const digest = await c.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64uEncode(new Uint8Array(digest));
}

export async function createPkce(c = globalThis.crypto) {
  const verifier = randomString(48, c); // 64 chars, within RFC 7636 43..128
  return { verifier, challenge: await pkceChallenge(verifier, c), method: "S256" };
}

export function buildAuthUrl({ authorizationEndpoint, clientId, redirectUri, scope, state, nonce, challenge, prompt, audience }) {
  const u = new URL(authorizationEndpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", clientId);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("scope", scope);
  u.searchParams.set("state", state);
  u.searchParams.set("nonce", nonce);
  u.searchParams.set("code_challenge", challenge);
  u.searchParams.set("code_challenge_method", "S256");
  if (prompt) u.searchParams.set("prompt", prompt);
  // Auth0 returns a JWT access token for an API only when the API audience is requested; Keycloak needs no audience.
  if (audience) u.searchParams.set("audience", audience);
  return u.toString();
}

export function parseCallbackParams(search) {
  const p = new URLSearchParams(search);
  return { code: p.get("code"), state: p.get("state"), error: p.get("error"), errorDescription: p.get("error_description") };
}

export function decodeJwt(token) {
  const parts = String(token ?? "").split(".");
  if (parts.length !== 3 || parts.some((p) => p === "")) throw new OidcError("bad_token", "Malformed token.");
  try {
    const dec = new TextDecoder();
    return {
      header: JSON.parse(dec.decode(b64uDecode(parts[0]))),
      payload: JSON.parse(dec.decode(b64uDecode(parts[1]))),
      signingInput: new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
      signature: b64uDecode(parts[2]),
    };
  } catch {
    throw new OidcError("bad_token", "Malformed token.");
  }
}

export async function verifyJwtSignature(jwt, jwks, c = globalThis.crypto) {
  if (jwt.header.alg !== "RS256") throw new OidcError("bad_alg", "Unsupported token signing algorithm.");
  const keys = (jwks?.keys ?? []).filter((k) => k.kty === "RSA" && (!k.use || k.use === "sig") && (!k.alg || k.alg === "RS256"));
  const candidates = jwt.header.kid ? keys.filter((k) => k.kid === jwt.header.kid) : keys.length === 1 ? keys : [];
  if (candidates.length === 0) throw new OidcError("unknown_key", "The token was signed with an unknown key.");
  const key = await c.subtle.importKey("jwk", { kty: "RSA", n: candidates[0].n, e: candidates[0].e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await c.subtle.verify("RSASSA-PKCS1-v1_5", key, jwt.signature, jwt.signingInput);
  if (!ok) throw new OidcError("bad_signature", "The token signature is not valid.");
}

// Validates an ID token and returns its claims. Throws OidcError otherwise.
export async function validateIdToken(idToken, { jwks, issuer, audience, nonce, now = Date.now(), skewSeconds = 60, crypto: c = globalThis.crypto }) {
  const jwt = decodeJwt(idToken);
  await verifyJwtSignature(jwt, jwks, c);
  const p = jwt.payload;
  if (p.iss !== issuer) throw new OidcError("bad_issuer", "The token issuer does not match.");
  const aud = Array.isArray(p.aud) ? p.aud : [p.aud];
  if (!aud.includes(audience)) throw new OidcError("bad_audience", "The token was not issued for this application.");
  if (aud.length > 1 && p.azp !== audience) throw new OidcError("bad_audience", "The token authorized party does not match.");
  const nowS = Math.floor(now / 1000);
  if (typeof p.exp !== "number" || p.exp + skewSeconds < nowS) throw new OidcError("expired", "The token has expired.");
  if (typeof p.iat === "number" && p.iat - skewSeconds > nowS) throw new OidcError("bad_iat", "The token was issued in the future.");
  if (!nonce || p.nonce !== nonce) throw new OidcError("bad_nonce", "The sign-in response did not match this browser session.");
  if (typeof p.sub !== "string" || p.sub === "") throw new OidcError("bad_subject", "The token has no subject.");
  return p;
}

// Constant-time-ish string compare for state checks.
export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// Issuers are compared without trailing slashes when matching config to discovery. Keycloak's issuer has none,
// Auth0's ends in "/". The ID token "iss" is then checked against the exact issuer string from discovery.
export const trimIssuer = (iss) => String(iss ?? "").replace(/\/+$/, "");

const DISCOVERY_TIMEOUT_MS = 15_000;

export class OidcClient {
  constructor({ issuer, clientId, audience, redirectUri, postLogoutRedirectUri, scope = "openid profile email", storage, fetchImpl, crypto: c, location, history, now }) {
    this.issuer = trimIssuer(issuer);
    this.clientId = clientId;
    this.audience = audience || "";
    this.redirectUri = redirectUri;
    this.postLogoutRedirectUri = postLogoutRedirectUri ?? redirectUri;
    this.scope = scope;
    this.storage = storage ?? globalThis.sessionStorage;
    this.fetchImpl = fetchImpl ?? ((...a) => globalThis.fetch(...a));
    this.crypto = c ?? globalThis.crypto;
    this.location = location ?? globalThis.location;
    this.history = history ?? globalThis.history;
    this.now = now ?? (() => Date.now());
    // In memory only:
    this.accessToken = null;
    this.idToken = null;
    this.expiresAt = 0;
    this.claims = null;
    this.meta = null;
  }

  _get(k) { try { return this.storage.getItem(k); } catch { return null; } }
  _set(k, v) { try { this.storage.setItem(k, v); } catch { /* storage unavailable */ } }
  _del(k) { try { this.storage.removeItem(k); } catch { /* ignore */ } }

  async discover() {
    if (this.meta) return this.meta;
    let res, meta;
    try {
      const signal = globalThis.AbortSignal?.timeout ? AbortSignal.timeout(DISCOVERY_TIMEOUT_MS) : undefined;
      res = await this.fetchImpl(`${this.issuer}/.well-known/openid-configuration`, signal ? { signal } : undefined);
    } catch {
      throw new OidcError("discovery_failed", `Could not reach the sign-in service at ${this.issuer}. Check your connection and try again.`);
    }
    if (!res.ok) throw new OidcError("discovery_failed", `Could not reach the sign-in service at ${this.issuer}. Check your connection and try again.`);
    try { meta = await res.json(); } catch { throw new OidcError("discovery_failed", "The sign-in service sent an unreadable response."); }
    if (!meta || typeof meta.issuer !== "string" || trimIssuer(meta.issuer) !== this.issuer) throw new OidcError("bad_issuer", "The sign-in service issuer does not match.");
    for (const k of ["authorization_endpoint", "token_endpoint", "jwks_uri"]) if (!meta[k]) throw new OidcError("discovery_failed", "The sign-in service configuration is incomplete.");
    this.meta = meta;
    return meta;
  }

  // Decides what to do on page load: finish a callback, try silent sign-in, or show the sign-in screen.
  // Returns "signed-in", "signed-out" or "redirecting".
  async start() {
    const cb = parseCallbackParams(this.location.search);
    if (cb.state && (cb.code || cb.error)) return this._handleCallback(cb);
    if (this._get(MARKER_KEY) === "1") { await this._redirect({ prompt: "none", silent: true }); return "redirecting"; }
    return "signed-out";
  }

  // prompt "login": show the sign-in page even while the person is signed in there, so that they can choose another account.
  async login(returnTo, { prompt } = {}) { await this._redirect({ returnTo, prompt }); }

  async _redirect({ prompt, silent = false, returnTo } = {}) {
    if (!this.crypto?.subtle) throw new OidcError("insecure_context", "Sign-in needs a secure (HTTPS) connection. Open this page over https:// and try again.");
    const meta = await this.discover();
    const pkce = await createPkce(this.crypto);
    const state = randomString(24, this.crypto);
    const nonce = randomString(24, this.crypto);
    this._set(PENDING_KEY, JSON.stringify({ state, nonce, verifier: pkce.verifier, silent, returnTo: returnTo ?? this.location.hash ?? "" }));
    this.location.assign(buildAuthUrl({ authorizationEndpoint: meta.authorization_endpoint, clientId: this.clientId, redirectUri: this.redirectUri, scope: this.scope, state, nonce, challenge: pkce.challenge, prompt, audience: this.audience }));
  }

  async _handleCallback(cb) {
    let pending = null;
    try { pending = JSON.parse(this._get(PENDING_KEY) ?? "null"); } catch { /* ignore */ }
    this._del(PENDING_KEY); // single use
    this._cleanUrl(pending?.returnTo);
    if (!pending || !safeEqual(cb.state, pending.state)) throw new OidcError("bad_state", "The sign-in response did not match this browser session. Please sign in again.");
    if (cb.error) {
      if (pending.silent && ["login_required", "interaction_required", "consent_required"].includes(cb.error)) {
        this._del(MARKER_KEY);
        return "signed-out";
      }
      this._del(MARKER_KEY);
      throw new OidcError(cb.error, cb.errorDescription || "Sign-in was not completed.");
    }
    const meta = await this.discover();
    // The keys are needed right after the token, so both are requested together.
    const jwksAnswer = Promise.resolve().then(() => this.fetchImpl(meta.jwks_uri)).catch(() => ({ ok: false }));
    let res;
    try {
      res = await this.fetchImpl(meta.token_endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: new URLSearchParams({ grant_type: "authorization_code", code: cb.code, redirect_uri: this.redirectUri, client_id: this.clientId, code_verifier: pending.verifier }).toString(),
      });
    } catch { res = { ok: false }; }
    if (!res.ok) { this._del(MARKER_KEY); throw new OidcError("token_exchange_failed", "Sign-in could not be completed. Please try again."); }
    const tok = await res.json();
    if (!tok.id_token || !tok.access_token) throw new OidcError("token_exchange_failed", "The sign-in service returned an incomplete response.");
    const jwksRes = await jwksAnswer;
    if (!jwksRes.ok) throw new OidcError("jwks_failed", "Could not load the sign-in service keys.");
    const claims = await validateIdToken(tok.id_token, { jwks: await jwksRes.json(), issuer: meta.issuer, audience: this.clientId, nonce: pending.nonce, now: this.now(), crypto: this.crypto });
    this.accessToken = tok.access_token;
    this.idToken = tok.id_token;
    this.claims = claims;
    this.expiresAt = this.now() + (Number(tok.expires_in) > 0 ? Number(tok.expires_in) : 300) * 1000;
    this._set(MARKER_KEY, "1");
    return "signed-in";
  }

  _cleanUrl(returnTo) {
    try { this.history.replaceState(null, "", this.location.pathname + (returnTo || "")); } catch { /* ignore */ }
  }

  // Returns a valid access token, or null while a silent renewal redirect is under way.
  async getAccessToken() {
    if (!this.accessToken) return null;
    if (this.expiresAt - this.now() > 30_000) return this.accessToken;
    this.accessToken = null;
    await this._redirect({ prompt: "none", silent: true });
    return null;
  }

  get signedIn() { return Boolean(this.accessToken); }

  async logout() {
    const idTokenHint = this.idToken;
    this.accessToken = null; this.idToken = null; this.claims = null; this.expiresAt = 0;
    this._del(MARKER_KEY); this._del(PENDING_KEY);
    let meta = null;
    try { meta = await this.discover(); } catch { /* still signed out locally */ }
    if (!meta?.end_session_endpoint) { this.location.assign(this.postLogoutRedirectUri); return; }
    const u = new URL(meta.end_session_endpoint);
    u.searchParams.set("client_id", this.clientId);
    u.searchParams.set("post_logout_redirect_uri", this.postLogoutRedirectUri);
    if (idTokenHint) u.searchParams.set("id_token_hint", idTokenHint);
    this.location.assign(u.toString());
  }
}
