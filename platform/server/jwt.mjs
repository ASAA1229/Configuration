// Keycloak access-token verification: RS256 only, keys from the realm JWKS (cached, refreshed on unknown kid).

import { createPublicKey } from "node:crypto";
import { unauthenticated } from "./errors.mjs";
import { verifyRs256 } from "./crypto.mjs";

const b64json = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

export function createJwtVerifier({ issuer, jwksUrl, allowedClients = [], fetchImpl = fetch, cacheTtlMs = 10 * 60_000, minRefreshMs = 30_000, clockSkewSeconds = 30, now = () => Date.now() }) {
  let keys = new Map();
  let fetchedAt = 0;
  let inflight = null;

  async function refresh() {
    if (inflight) return inflight;
    inflight = (async () => {
      const res = await fetchImpl(jwksUrl, { signal: AbortSignal.timeout(5000) });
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
    if (!issuer) throw unauthenticated("User authentication is not configured (KEYCLOAK_ISSUER)");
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
    if (claims.iss !== issuer) throw unauthenticated("Token issuer is not accepted");
    if (typeof claims.exp !== "number" || claims.exp + clockSkewSeconds < nowSec) throw unauthenticated("Token expired");
    if (typeof claims.nbf === "number" && claims.nbf - clockSkewSeconds > nowSec) throw unauthenticated("Token not yet valid");
    if (!claims.sub) throw unauthenticated("Token has no subject");
    const audiences = [].concat(claims.aud ?? []);
    const client = claims.azp ?? audiences.find((a) => allowedClients.includes(a));
    if (!allowedClients.includes(client) && !audiences.some((a) => allowedClients.includes(a))) throw unauthenticated("Token was not issued to an accepted client");
    return {
      sub: claims.sub,
      email: claims.email ? String(claims.email).toLowerCase() : null,
      emailVerified: claims.email_verified === true,
      name: claims.name ?? claims.preferred_username ?? null,
      roles: Array.isArray(claims.realm_access?.roles) ? claims.realm_access.roles : [],
      sid: claims.sid ?? claims.session_state ?? null,
      amr: Array.isArray(claims.amr) ? claims.amr.map(String) : [],
      acr: claims.acr == null ? null : String(claims.acr),
      authTime: typeof claims.auth_time === "number" ? claims.auth_time : null,
      clientId: client ?? null,
    };
  }

  return { verify };
}
