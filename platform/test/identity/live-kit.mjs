// Shared helpers for the opt-in LIVE Keycloak tests (CFG-D03, CFG-D09, CFG-I01). TEMPORARY / TEST DATA only.
// Loopback only. Credentials come from the environment (KC_TEST_ADMIN_USER / KC_TEST_ADMIN_PASSWORD) and are never printed.
// A real browser-style authorization-code + PKCE login is driven over HTTP (login form, TOTP, required actions).
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { totp } from "./totp.mjs";

export const LIVE = process.env.CONFIG_LIVE_KEYCLOAK === "1" || process.env.CONFIG_LIVE_MFA === "1";
export const BASE = (process.env.KC_TEST_BASE ?? "http://127.0.0.1:8281").replace(/\/$/, "");
export const REALM = "asaa";
export const ISSUER = `${BASE}/realms/${REALM}`;
export const skip = LIVE ? false : "set CONFIG_LIVE_KEYCLOAK=1 (and KC_TEST_BASE, KC_TEST_ADMIN_USER, KC_TEST_ADMIN_PASSWORD) to run the live Keycloak tests";
export const rand = () => randomBytes(4).toString("hex");
export const strongPassword = () => `Aa1!${randomBytes(12).toString("base64url")}`;
export const rawSecret = () => randomBytes(20).toString("latin1").replace(/[^\x21-\x7e]/g, "x");
export const bytesOf = (s) => Buffer.from(s, "latin1");
export const jwtClaims = (t) => JSON.parse(Buffer.from(t.split(".")[1], "base64url").toString());
const decodeEntities = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#x2F;/g, "/").replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#61;|&#x3D;/g, "=");

const created = [];
let adminToken, adminTokenAt = 0;
async function freshAdminToken() {
  if (adminToken && Date.now() - adminTokenAt < 30_000) return adminToken;
  const { KC_TEST_ADMIN_USER: u, KC_TEST_ADMIN_PASSWORD: p } = process.env;
  assert.ok(u && p, "KC_TEST_ADMIN_USER and KC_TEST_ADMIN_PASSWORD must be set");
  assert.ok(["127.0.0.1", "localhost", "::1"].includes(new URL(BASE).hostname), "live tests only run against loopback");
  const res = await fetch(`${BASE}/realms/master/protocol/openid-connect/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: u, password: p }) });
  assert.equal(res.status, 200, "admin login to the local Keycloak");
  adminToken = (await res.json()).access_token; adminTokenAt = Date.now();
  return adminToken;
}

export async function admin(method, path, body) {
  const res = await fetch(`${BASE}/admin/realms/${REALM}${path}`, { method, headers: { Authorization: `Bearer ${await freshAdminToken()}`, ...(body ? { "Content-Type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok && res.status !== 404) throw new Error(`admin ${method} ${path} -> ${res.status} ${await res.text()}`);
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
}

export async function createUser({ groups = [], requiredActions = [], otpSecret, password = strongPassword(), email } = {}) {
  const username = `cfg5-test-${rand()}`;
  const credentials = [{ type: "password", value: password, temporary: false }];
  if (otpSecret) credentials.push({ type: "otp", userLabel: "test", secretData: JSON.stringify({ value: otpSecret }), credentialData: JSON.stringify({ subType: "totp", digits: 6, period: 30, algorithm: "HmacSHA1" }) });
  const mail = email ?? `${username}@example.invalid`;
  const r = await admin("POST", "/users", { username, email: mail, firstName: "Cfg5", lastName: "Test", enabled: true, emailVerified: true, requiredActions, credentials });
  const id = r.headers.get("location").split("/").pop();
  created.push(id);
  const current = (await admin("GET", `/users/${id}`)).json;
  await admin("PUT", `/users/${id}`, { ...current, requiredActions });
  for (const g of groups) {
    const gr = await admin("GET", `/groups?search=${g}&exact=true`);
    await admin("PUT", `/users/${id}/groups/${gr.json[0].id}`);
  }
  return { id, username, password, email: mail, secret: otpSecret };
}
export async function deleteCreatedUsers() { for (const id of created.splice(0)) await admin("DELETE", `/users/${id}`).catch(() => {}); }

class Browser {
  constructor(redirect) { this.jar = new Map(); this.redirect = redirect; }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "); }
  store(res) { for (const c of res.headers.getSetCookie?.() ?? []) { const [pair] = c.split(";"); const i = pair.indexOf("="); const k = pair.slice(0, i).trim(); const v = pair.slice(i + 1); if (v === "" || /expires=Thu, 01 Jan 1970/i.test(c)) this.jar.delete(k); else this.jar.set(k, v); } }
  async go(url, init = {}) {
    for (let hops = 0; hops < 10; hops++) {
      const res = await fetch(url, { ...init, redirect: "manual", headers: { ...(init.headers ?? {}), Cookie: this.cookieHeader() } });
      this.store(res);
      if (res.status >= 300 && res.status < 400) {
        const loc = new URL(res.headers.get("location"), url).toString();
        if (loc.startsWith(this.redirect)) return { done: true, location: loc };
        url = loc; init = { method: "GET" };
        continue;
      }
      return { done: false, html: await res.text(), status: res.status, url };
    }
    throw new Error("too many redirects");
  }
}

export const pkce = () => { const verifier = randomBytes(32).toString("base64url"); return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") }; };

function parseForm(html) {
  const m = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)][0];
  if (!m) return null;
  const fields = {};
  for (const i of m[2].matchAll(/<input\b([^>]*)>/gi)) {
    const name = /name="([^"]*)"/i.exec(i[1])?.[1];
    if (name && /type="hidden"/i.test(i[1])) fields[name] = decodeEntities(/value="([^"]*)"/i.exec(i[1])?.[1] ?? "");
  }
  return { action: decodeEntities(/action="([^"]*)"/i.exec(m[1])?.[1] ?? ""), fields };
}
const classify = (html) => /name="otp"/.test(html) ? "otp" : /id="kc-totp-secret-key"|name="totpSecret"/.test(html) ? "configure-totp" : /name="username"/.test(html) && /name="password"/.test(html) ? "login" : /We are sorry|login-error/.test(html) ? "error" : "unknown";

/**
 * Real authorization-code + PKCE login. Returns { ok, tokens, claims } or { ok:false, kind, status }.
 * opts: client, redirect (must be a registered redirect URI), secret (confidential clients), otp() -> code,
 *       verifierOverride (to test PKCE failure at the token endpoint), scope.
 */
export async function login(user, { client, redirect, secret, otp, verifierOverride, scope = "openid" }) {
  const b = new Browser(redirect);
  const { verifier, challenge } = pkce();
  const authUrl = `${ISSUER}/protocol/openid-connect/auth?` + new URLSearchParams({ client_id: client, response_type: "code", scope, redirect_uri: redirect, state: rand(), nonce: rand(), code_challenge: challenge, code_challenge_method: "S256" });
  let r = await b.go(authUrl);
  for (let step = 0; step < 6; step++) {
    if (r.done) {
      const code = new URL(r.location).searchParams.get("code");
      assert.ok(code, "authorization code issued");
      const form = { grant_type: "authorization_code", client_id: client, code, redirect_uri: redirect, code_verifier: verifierOverride ?? verifier };
      if (secret) form.client_secret = secret;
      const tok = await fetch(`${ISSUER}/protocol/openid-connect/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(form) });
      const body = await tok.json();
      if (tok.status !== 200) return { ok: false, kind: "token-endpoint", status: tok.status, error: body.error };
      return { ok: true, tokens: body, claims: jwtClaims(body.access_token), idClaims: body.id_token ? jwtClaims(body.id_token) : null };
    }
    const kind = classify(r.html);
    if (kind === "error") return { ok: false, kind: "auth-error", status: r.status, html: r.html };
    const f = parseForm(r.html);
    const post = (fields) => b.go(f.action, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields) });
    if (kind === "login") r = await post({ ...f.fields, username: user.username, password: user.password });
    else if (kind === "otp") { assert.ok(otp, "an OTP code was required but none was supplied"); r = await post({ ...f.fields, otp: otp() }); }
    else return { ok: false, kind, html: r.html };
  }
  return { ok: false, kind: "too-many-steps" };
}
export const codeFor = (secret, offsetSteps = 0) => totp(bytesOf(secret), { offsetSteps });
