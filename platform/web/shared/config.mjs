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

// One readiness check: GET {apiBase}/ready. "ready" only for 200 JSON { status: "ready" } (database answers and the
// signing key is loaded); "not_ready" for the server's own 503 { status: "not_ready" }; "offline" for anything else
// (a static host's 404 page, a network error, a timeout).
export async function checkApi(apiBase, { fetchImpl = (...a) => globalThis.fetch(...a), timeoutMs = 6000 } = {}) {
  try {
    const signal = globalThis.AbortSignal?.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
    const res = await fetchImpl(`${String(apiBase ?? "/api/v1").replace(/\/+$/, "")}/ready`, { headers: { Accept: "application/json" }, credentials: "omit", cache: "no-store", ...(signal ? { signal } : {}) });
    const body = await res.json().catch(() => null);
    if (res?.ok && body?.status === "ready") return "ready";
    if (res?.status === 503 && body?.status === "not_ready") return "not_ready";
    return "offline";
  } catch {
    return "offline";
  }
}

// checkApi with bounded retries and exponential backoff (1 s, 2 s, ...): at most `attempts` requests, never a loop.
export async function probeApi(apiBase, { attempts = 3, backoffMs = 1000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), ...opts } = {}) {
  let result = "offline";
  for (let i = 0; i < attempts; i++) {
    if (i > 0) await sleep(backoffMs * 2 ** (i - 1));
    result = await checkApi(apiBase, opts);
    if (result === "ready") return result;
  }
  return result;
}

// Display name for the signed-in user, from standard OIDC claims.
export function displayName(claims) {
  return claims?.name || claims?.email || claims?.preferred_username || claims?.nickname || "your account";
}

// The account exactly, for "which account am I using?": name and email, whichever the sign-in service sent.
export function accountText(claims) {
  const name = displayName(claims), email = claims?.email || claims?.preferred_username;
  return email && email !== name ? `${name} (${email})` : name;
}
