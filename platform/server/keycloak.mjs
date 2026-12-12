// Keycloak admin API client (service account, client_credentials). Only active when admin credentials are configured.
// When it is not configured the caller queues the change and reports it as queued: nothing is simulated here.

export function createKeycloakAdmin({ issuer, adminClientId, adminClientSecret }, fetchImpl = fetch) {
  const configured = Boolean(issuer && adminClientId && adminClientSecret && issuer.includes("/realms/"));
  const [base, realm] = configured ? [issuer.slice(0, issuer.indexOf("/realms/")), issuer.slice(issuer.indexOf("/realms/") + 8).replace(/\/$/, "")] : ["", ""];
  let token = null;
  let tokenExp = 0;

  async function accessToken() {
    if (token && Date.now() < tokenExp - 10_000) return token;
    const res = await fetchImpl(`${base}/realms/${realm}/protocol/openid-connect/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials", client_id: adminClientId, client_secret: adminClientSecret }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`Keycloak admin token request failed (HTTP ${res.status})`);
    const body = await res.json();
    token = body.access_token;
    tokenExp = Date.now() + (body.expires_in ?? 60) * 1000;
    return token;
  }

  async function call(method, path, body) {
    const res = await fetchImpl(`${base}/admin/realms/${realm}${path}`, {
      method,
      headers: { authorization: `Bearer ${await accessToken()}`, ...(body ? { "content-type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok && res.status !== 404) throw new Error(`Keycloak admin ${method} ${path.replace(/[0-9a-f-]{36}/g, ":id")} failed (HTTP ${res.status})`);
    return res;
  }

  const uid = (id) => encodeURIComponent(id);
  return {
    configured,
    async setUserEnabled(userId, enabled) {
      const current = await (await call("GET", `/users/${uid(userId)}`)).json();
      await call("PUT", `/users/${uid(userId)}`, { ...current, enabled });
    },
    async logoutUser(userId) {
      await call("POST", `/users/${uid(userId)}/logout`);
    },
    async listSessions(userId) {
      const res = await call("GET", `/users/${uid(userId)}/sessions`);
      return res.status === 404 ? [] : res.json();
    },
    async revokeSession(sessionId) {
      await call("DELETE", `/sessions/${uid(sessionId)}`);
    },
  };
}
