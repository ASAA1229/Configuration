// Picks the sign-in settings from config.json and checks whether the Configuration server answers.
//
// config.json keeps the laptop/LAN Keycloak settings at the top level (issuer, clientId, apiBase), because the
// LAN HTTPS proxy and deploy/provision.ps1 rewrite the top-level "issuer". An optional "hosted" object holds the
// settings for the public deployment (Auth0). It is used only when the page is served from a public host name;
// loopback, private (RFC 1918), link-local and *.local addresses keep the top-level Keycloak settings.

export function isLocalHost(hostname) {
  const h = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "" || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h === "::1") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
}

// Returns the effective config: top-level settings, overlaid with "hosted" on a public host. "hosted" is never exposed.
export function selectConfig(raw, hostname) {
  if (!raw || typeof raw !== "object") throw new Error("config.json is not valid");
  const { hosted, ...base } = raw;
  const useHosted = hosted && typeof hosted === "object" && !isLocalHost(hostname);
  const cfg = { apiBase: "/api/v1", ...base, ...(useHosted ? hosted : {}), profile: useHosted ? "hosted" : "local" };
  if (!cfg.issuer || !cfg.clientId) throw new Error("config.json needs issuer and clientId");
  return cfg;
}

// True when GET {apiBase}/health answers with JSON { status: "ok" }. A static host's 404 page, a network error or a
// timeout all count as offline.
export async function probeApi(apiBase, { fetchImpl = (...a) => globalThis.fetch(...a), timeoutMs = 8000 } = {}) {
  try {
    const signal = globalThis.AbortSignal?.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
    const res = await fetchImpl(`${String(apiBase ?? "/api/v1").replace(/\/+$/, "")}/health`, { headers: { Accept: "application/json" }, credentials: "omit", ...(signal ? { signal } : {}) });
    if (!res?.ok) return false;
    const body = await res.json();
    return body?.status === "ok";
  } catch {
    return false;
  }
}

// Display name for the signed-in user, from standard OIDC claims.
export function displayName(claims) {
  return claims?.name || claims?.email || claims?.preferred_username || claims?.nickname || "your account";
}
