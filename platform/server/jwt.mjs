// User access-token verification: RS256 only, keys from the identity provider's JWKS (cached, refreshed on unknown kid).
// Two modes, chosen by config.resolveUserAuth():
//   keycloak (default): exact realm issuer, token issued to an allowed client (azp/aud), roles from realm_access.roles.
//   oidc (OIDC_ISSUER set, e.g. Auth0): issuer, required audience, optional allowed clients (azp), JWKS from OIDC_JWKS_URL
//     or the issuer's discovery document, roles from a named claim (OIDC_ROLES_CLAIM) plus realm_access.roles.
// Issuers are compared without trailing slashes (Auth0's issuer ends in "/", Keycloak's does not).

import { createPublicKey } from "node:crypto";
import { unauthenticated } from "./errors.mjs";
import { verifyRs256 } from "./crypto.mjs";

const b64json = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
export const trimIssuer = (iss) => String(iss ?? "").replace(/\/+$/, "");

export function createJwtVerifier({ provider = "keycloak", issuer, jwksUrl, discovery = false, audiences = [], allowedClients = [], rolesClaim = "", claimNamespace = "", fetchImpl = fetch, cacheTtlMs = 10 * 60_000, minRefreshMs = 30_000, clockSkewSeconds = 30, now = () => Date.now() }) {
  let keys = new Map();
  let fetchedAt = 0;
  let inflight = null;
  let resolvedJwksUrl = jwksUrl || "";
  const wantIssuer = trimIssuer(issuer);

  // OIDC discovery: the JWKS URL comes from {issuer}/.well-known/openid-configuration, whose issuer must match and whose
  // jwks_uri must be on the issuer's origin.
  async function jwksLocation() {
    if (resolvedJwksUrl) return resolvedJwksUrl;
    if (!discovery) throw new Error("No JWKS URL configured");
    const res = await fetchImpl(`${wantIssuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`OIDC discovery failed with HTTP ${res.status}`);
    const meta = await res.json();
    if (trimIssuer(meta?.issuer) !== wantIssuer) throw new Error("OIDC discovery issuer does not match");
    if (typeof meta.jwks_uri !== "string" || new URL(meta.jwks_uri).origin !== new URL(wantIssuer).origin) throw new Error("OIDC discovery jwks_uri is not on the issuer origin");
    resolvedJwksUrl = meta.jwks_uri;
    return resolvedJwksUrl;
  }

  async function refresh() {
    if (inflight) return inflight;
    inflight = (async () => {
      const res = await fetchImpl(await jwksLocation(), { signal: AbortSignal.timeout(5000) });
      if (!res.ok) throw new Error(`JWKS fetch failed with HTTP ${res.status}`);
      const jwks = await res.json();
      const next = new Map();
      for (const jwk of jwks.keys ?? []) {
        if (jwk.kty === "RSA" && jwk.kid && (jwk.use === undefined || jwk.use === "sig")) next.set(jwk.kid, createPublicKey({ key: jwk, format: "jwk" }));
      }
      keys = next;
      fetchedAt = now();
    })().finally(() => { inflight = null; });
    return inflight;
  }

  async function keyFor(kid) {
    const stale = now() - fetchedAt > cacheTtlMs;
    if (stale || (!keys.has(kid) && now() - fetchedAt > minRefreshMs)) {
      try { await refresh(); } catch (err) { if (!keys.has(kid)) throw err; }
    }
    return keys.get(kid) ?? null;
  }

  async function verify(token) {
    if (!wantIssuer) throw unauthenticated("User authentication is not configured (KEYCLOAK_ISSUER or OIDC_ISSUER)");
    if (provider === "oidc" && audiences.length === 0) throw unauthenticated("User authentication is not configured (OIDC_AUDIENCE)");
    const parts = typeof token === "string" ? token.split(".") : [];
    if (parts.length !== 3) throw unauthenticated("Malformed bearer token");
    let header, claims;
    try {
      header = b64json(parts[0]);
      claims = b64json(parts[1]);
    } catch {
      throw unauthenticated("Malformed bearer token");
    }
    if (header.alg !== "RS256" || !header.kid) throw unauthenticated("Unsupported token algorithm");
    let key;
    try {
      key = await keyFor(header.kid);
    } catch {
      throw unauthenticated("Token signing keys are unavailable");
    }
    if (!key) throw unauthenticated("Unknown token signing key");
    if (!verifyRs256(`${parts[0]}.${parts[1]}`, Buffer.from(parts[2], "base64url"), key)) throw unauthenticated("Invalid token signature");
    const nowSec = Math.floor(now() / 1000);
    if (typeof claims.iss !== "string" || trimIssuer(claims.iss) !== wantIssuer) throw unauthenticated("Token issuer is not accepted");
    if (typeof claims.exp !== "number" || claims.exp + clockSkewSeconds < nowSec) throw unauthenticated("Token expired");
    if (typeof claims.nbf === "number" && claims.nbf - clockSkewSeconds > nowSec) throw unauthenticated("Token not yet valid");
    if (!claims.sub) throw unauthenticated("Token has no subject");
    const aud = [].concat(claims.aud ?? []);
    let client;
    if (provider === "oidc") {
      if (!aud.some((a) => audiences.includes(a))) throw unauthenticated("Token audience is not accepted");
      client = claims.azp ?? claims.client_id ?? null;
      if (allowedClients.length > 0 && !allowedClients.includes(client)) throw unauthenticated("Token was not issued to an accepted client");
    } else {
      client = claims.azp ?? aud.find((a) => allowedClients.includes(a));
      if (!allowedClients.includes(client) && !aud.some((a) => allowedClients.includes(a))) throw unauthenticated("Token was not issued to an accepted client");
    }
    // Namespaced fallbacks (OIDC mode only): Auth0 access tokens carry profile claims only when an Action adds them.
    const ns = provider === "oidc" && claimNamespace ? (k) => claims[claimNamespace + k] : () => undefined;
    const email = claims.email ?? ns("email");
    const roles = new Set(Array.isArray(claims.realm_access?.roles) ? claims.realm_access.roles : []);
    if (provider === "oidc" && rolesClaim && Array.isArray(claims[rolesClaim])) for (const r of claims[rolesClaim]) if (typeof r === "string") roles.add(r);
    return {
      sub: claims.sub,
      email: email ? String(email).toLowerCase() : null,
      emailVerified: (claims.email_verified ?? ns("email_verified")) === true,
      name: claims.name ?? claims.preferred_username ?? ns("name") ?? null,
      roles: [...roles],
      sid: claims.sid ?? claims.session_state ?? ns("sid") ?? null,
      amr: Array.isArray(claims.amr) ? claims.amr.map(String) : [],
      acr: claims.acr == null ? null : String(claims.acr),
      authTime: typeof claims.auth_time === "number" ? claims.auth_time : null,
      clientId: client ?? null,
    };
  }

  return { verify };
}
