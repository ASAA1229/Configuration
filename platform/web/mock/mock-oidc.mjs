// TEMPORARY / TEST DATA ONLY.
// A minimal mock of the Keycloak realm "asaa" (OIDC code + PKCE S256) for local development of the web front-ends
// with `node platform/web/dev-server.mjs --mock`. Keys are generated in memory on every start. It is NOT an identity
// provider: no real accounts, no passwords, the "MFA" step accepts only the fixed test code below.
import { generateKeyPairSync, createSign, createVerify, createHash, randomBytes, randomUUID } from "node:crypto";

export const TEST_MFA_CODE = "000000";
export const MOCK_CLIENTS = ["config-admin", "config-portal"];
export const MOCK_USERS = {
  admin: { sub: "e-1001", name: "Alex Admin", preferred_username: "alex.admin", email: "alex.admin@example.test", roles: ["config-admin"] },
  helpdesk: { sub: "e-1002", name: "Hana Helpdesk", preferred_username: "hana.helpdesk", email: "hana.helpdesk@example.test", roles: ["config-helpdesk"] },
  employee: { sub: "e-1004", name: "Ravi Menon", preferred_username: "ravi.employee", email: "ravi.employee@example.test", roles: ["employee"] },
  // Used to demonstrate the "no access" screens: an employee opening the admin dashboard, an admin opening the portal.
};

const b64u = (b) => Buffer.from(b).toString("base64url");

export function createMockOidc({ origin, now = () => Date.now() }) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = `mock-${randomBytes(4).toString("hex")}`;
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };
  const base = `${origin}/mock-oidc/realms/asaa`;
  const codes = new Map();
  const sessions = new Map(); // sid -> userKey

  const sign = (payload) => {
    const head = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
    const body = b64u(JSON.stringify(payload));
    const sig = createSign("RSA-SHA256").update(`${head}.${body}`).sign(privateKey);
    return `${head}.${body}.${b64u(sig)}`;
  };

  function verifyAccessToken(token) {
    const [h, p, s] = String(token ?? "").split(".");
    if (!h || !p || !s) return null;
    if (!createVerify("RSA-SHA256").update(`${h}.${p}`).verify(publicKey, Buffer.from(s, "base64url"))) return null;
    const claims = JSON.parse(Buffer.from(p, "base64url").toString());
    if (claims.iss !== base || claims.exp * 1000 < now()) return null;
    return claims;
  }

  function claimsFor(user, clientId, extra = {}) {
    const t = Math.floor(now() / 1000);
    return { iss: base, sub: user.sub, aud: clientId, azp: clientId, iat: t, exp: t + 300, name: user.name, preferred_username: user.preferred_username, email: user.email, email_verified: true, realm_access: { roles: user.roles }, ...extra };
  }

  const redirect = (res, url) => { res.writeHead(302, { Location: url, "Cache-Control": "no-store" }); res.end(); };
  const page = (res, html, status = 200) => { res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'" }); res.end(html); };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  function validAuthRequest(q) {
    if (!MOCK_CLIENTS.includes(q.client_id)) return "Unknown client.";
    let ru; try { ru = new URL(q.redirect_uri); } catch { return "Bad redirect_uri."; }
    if (ru.origin !== origin) return "redirect_uri must be on this server.";
    if (q.response_type !== "code" || q.code_challenge_method !== "S256" || !q.code_challenge || !q.state || !q.nonce) return "Missing PKCE/state/nonce parameters.";
    return null;
  }

  function issueCode(res, q, userKey, sid) {
    const code = randomBytes(18).toString("base64url");
    codes.set(code, { q, userKey, sid, at: now() });
    const u = new URL(q.redirect_uri); u.searchParams.set("code", code); u.searchParams.set("state", q.state);
    redirect(res, u.toString());
  }

  async function readForm(req) {
    const chunks = []; for await (const c of req) chunks.push(c);
    return Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString()));
  }
  const cookieSid = (req) => /(?:^|;\s*)mock_sid=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];

  // Returns true when the request was handled.
  async function handle(req, res, url) {
    const p = url.pathname;
    if (!p.startsWith("/mock-oidc/realms/asaa/")) return false;
    const sub = p.slice("/mock-oidc/realms/asaa/".length);
    const q = Object.fromEntries(url.searchParams);

    if (sub === ".well-known/openid-configuration") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ issuer: base, authorization_endpoint: `${base}/protocol/openid-connect/auth`, token_endpoint: `${base}/protocol/openid-connect/token`, jwks_uri: `${base}/protocol/openid-connect/certs`, end_session_endpoint: `${base}/protocol/openid-connect/logout`, id_token_signing_alg_values_supported: ["RS256"], code_challenge_methods_supported: ["S256"] }));
      return true;
    }
    if (sub === "protocol/openid-connect/certs") { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ keys: [jwk] })); return true; }

    if (sub === "protocol/openid-connect/auth") {
      let params = q;
      let err = validAuthRequest(params);
      if (req.method === "POST") {
        const f = await readForm(req); params = f;
        err = validAuthRequest(params);
        if (!err) {
          if (!MOCK_USERS[f.user]) err = "Pick a test user.";
          else if (f.mfa !== TEST_MFA_CODE) { page(res, loginHtml(params, "Wrong one-time code (test code is 000000).")); return true; }
          else { const sid = randomUUID(); sessions.set(sid, f.user); res.setHeader("Set-Cookie", `mock_sid=${sid}; Path=/mock-oidc; HttpOnly; SameSite=Lax`); return issueCode(res, params, f.user, sid), true; }
        }
      }
      if (err) { page(res, `<!doctype html><title>Error</title><p>${esc(err)}</p>`, 400); return true; }
      const user = sessions.get(cookieSid(req));
      if (params.prompt === "none") {
        if (user) return issueCode(res, params, user, cookieSid(req)), true;
        const u = new URL(params.redirect_uri); u.searchParams.set("error", "login_required"); u.searchParams.set("state", params.state); redirect(res, u.toString()); return true;
      }
      if (user && params.prompt !== "login") return issueCode(res, params, user, cookieSid(req)), true; // one session for all apps, as the real services do
      page(res, loginHtml(params)); return true;
    }

    if (sub === "protocol/openid-connect/token" && req.method === "POST") {
      const f = await readForm(req); const rec = codes.get(f.code); codes.delete(f.code);
      const fail = (m) => { res.writeHead(400, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "invalid_grant", error_description: m })); return true; };
      if (!rec || now() - rec.at > 60_000) return fail("Bad or expired code.");
      if (f.client_id !== rec.q.client_id || f.redirect_uri !== rec.q.redirect_uri) return fail("Client mismatch.");
      if (createHash("sha256").update(f.code_verifier ?? "").digest("base64url") !== rec.q.code_challenge) return fail("PKCE verification failed.");
      const user = MOCK_USERS[rec.userKey];
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ token_type: "Bearer", expires_in: 300, access_token: sign(claimsFor(user, "config-api", { azp: rec.q.client_id, typ: "Bearer", sid: rec.sid })), id_token: sign(claimsFor(user, rec.q.client_id, { nonce: rec.q.nonce })) }));
      return true;
    }

    if (sub === "protocol/openid-connect/logout") {
      sessions.delete(cookieSid(req));
      res.setHeader("Set-Cookie", "mock_sid=; Path=/mock-oidc; Max-Age=0");
      const to = q.post_logout_redirect_uri; let ok = false;
      try { ok = new URL(to).origin === origin; } catch { /* ignore */ }
      redirect(res, ok ? to : `${origin}/`); return true;
    }
    res.writeHead(404); res.end(); return true;
  }

  function loginHtml(p, error) {
    const hidden = ["client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method"].map((k) => `<input type="hidden" name="${k}" value="${esc(p[k] ?? "")}">`).join("");
    const opts = Object.entries(MOCK_USERS).map(([k, u]) => `<option value="${k}">${esc(u.name)} (${esc(u.roles[0])})</option>`).join("");
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mock sign-in (TEST ONLY)</title><link rel="icon" href="data:,"><link rel="stylesheet" href="/shared/tokens.css"><link rel="stylesheet" href="/shared/base.css"></head><body><main class="signin"><form class="card" method="post" action="${esc(`${base}/protocol/openid-connect/auth`)}"><div class="banner-test">MOCK IDENTITY PROVIDER: TEST DATA ONLY</div><h1>Sign in (test)</h1>${error ? `<div class="alert bad" role="alert">${esc(error)}</div>` : ""}${hidden}<div class="field"><label for="user">Test user</label><select id="user" name="user">${opts}</select></div><div class="field"><label for="mfa">One-time code (test code: ${TEST_MFA_CODE})</label><input id="mfa" name="mfa" inputmode="numeric" autocomplete="off" required></div><button class="btn primary" type="submit">Sign in</button></form></main></body></html>`;
  }

  return { handle, verifyAccessToken, issuer: base, jwk };
}
