// Optional LIVE MFA test against a local Keycloak with the asaa realm imported (CFG-03, CFG-23).
//
// Gated: nothing runs unless CONFIG_LIVE_MFA=1. Start the throwaway server and run this with
// identity/scripts/test-mfa.ps1 (it uses its own container, port and a random bootstrap password), or point it at any
// local Keycloak that has the realm applied:
//   CONFIG_LIVE_MFA=1 KC_TEST_BASE=http://127.0.0.1:8281 KC_TEST_ADMIN_USER=... KC_TEST_ADMIN_PASSWORD=... node --test platform/test/identity/live-mfa.test.mjs
// KC_TEST_ADMIN_PASSWORD is read from the environment only and never printed. Test users are created with random
// passwords and deleted at the end. Local loopback only: the test refuses any other host.
//
// It drives the real browser login flow (HTML forms, PKCE) the way a browser does, and generates TOTP codes with the
// RFC 6238 implementation in totp.mjs, exactly like Google Authenticator would from the QR-code secret.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { base32Decode, totp } from "./totp.mjs";

const LIVE = process.env.CONFIG_LIVE_MFA === "1";
const BASE = (process.env.KC_TEST_BASE ?? "http://127.0.0.1:8281").replace(/\/$/, "");
const REALM = "asaa";
const CLIENT = "config-admin";
const REDIRECT = "http://127.0.0.1:8090/admin/callback";
const skip = LIVE ? false : "set CONFIG_LIVE_MFA=1 to run the live MFA test (needs a local Keycloak, see test-mfa.ps1)";

const rand = () => randomBytes(4).toString("hex");
const strongPassword = () => `Aa1!${randomBytes(12).toString("base64url")}`;
const decodeEntities = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#x2F;/g, "/").replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#61;|&#x3D;/g, "=");
const created = [];
let adminToken, adminTokenAt = 0;
const ADMIN_USER = process.env.KC_TEST_ADMIN_USER, ADMIN_PASS = process.env.KC_TEST_ADMIN_PASSWORD;
// Master-realm admin tokens last about 60 s; fetch a fresh one when the current one is older than 30 s.
async function refreshAdminToken() {
  if (adminToken && Date.now() - adminTokenAt < 30_000) return adminToken;
  const res = await fetch(`${BASE}/realms/master/protocol/openid-connect/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: ADMIN_USER, password: ADMIN_PASS }) });
  assert.equal(res.status, 200, "admin login to the local Keycloak");
  adminToken = (await res.json()).access_token; adminTokenAt = Date.now();
  return adminToken;
}

async function admin(method, path, body) {
  const res = await fetch(`${BASE}/admin/realms/${REALM}${path}`, {
    method, headers: { Authorization: `Bearer ${adminToken}`, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok && res.status !== 404) throw new Error(`admin ${method} ${path} -> ${res.status} ${await res.text()}`);
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
}

async function createUser({ groups = [], requiredActions = [], otpSecret, password = strongPassword() }) {
  const username = `mfa-test-${rand()}`;
  const credentials = [{ type: "password", value: password, temporary: false }];
  if (otpSecret) credentials.push({ type: "otp", userLabel: "test", secretData: JSON.stringify({ value: otpSecret }), credentialData: JSON.stringify({ subType: "totp", digits: 6, period: 30, algorithm: "HmacSHA1" }) });
  const r = await admin("POST", "/users", { username, email: `${username}@example.invalid`, firstName: "Mfa", lastName: "Test", enabled: true, emailVerified: true, requiredActions, credentials });
  const id = r.headers.get("location").split("/").pop();
  created.push(id);
  // Realm default required actions (enrol OTP, recovery codes) are added to every new user; set exactly what the test wants.
  const current = (await admin("GET", `/users/${id}`)).json;
  await admin("PUT", `/users/${id}`, { ...current, requiredActions });
  for (const g of groups) {
    const gr = await admin("GET", `/groups?search=${g}&exact=true`);
    await admin("PUT", `/users/${id}/groups/${gr.json[0].id}`);
  }
  return { id, username, password };
}

class Browser {
  constructor() { this.jar = new Map(); }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "); }
  store(res) { for (const c of res.headers.getSetCookie?.() ?? []) { const [pair] = c.split(";"); const i = pair.indexOf("="); const k = pair.slice(0, i).trim(); const v = pair.slice(i + 1); if (v === "" || /expires=Thu, 01 Jan 1970/i.test(c)) this.jar.delete(k); else this.jar.set(k, v); } }
  // One request; follows redirects inside Keycloak, stops at the application redirect URI.
  async go(url, init = {}) {
    for (let hops = 0; hops < 10; hops++) {
      const res = await fetch(url, { ...init, redirect: "manual", headers: { ...(init.headers ?? {}), Cookie: this.cookieHeader() } });
      this.store(res);
      if (res.status >= 300 && res.status < 400) {
        const loc = new URL(res.headers.get("location"), url).toString();
        if (loc.startsWith(REDIRECT)) return { done: true, location: loc };
        url = loc; init = { method: "GET" };
        continue;
      }
      return { done: false, html: await res.text(), url };
    }
    throw new Error("too many redirects");
  }
}

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

function parseForm(html, id) {
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)];
  const m = id ? forms.find((f) => new RegExp(`id="${id}"`).test(f[1])) : forms[0];
  if (!m) return null;
  const action = decodeEntities(/action="([^"]*)"/i.exec(m[1])?.[1] ?? "");
  const fields = {};
  for (const i of m[2].matchAll(/<input\b([^>]*)>/gi)) {
    const name = /name="([^"]*)"/i.exec(i[1])?.[1];
    const type = /type="([^"]*)"/i.exec(i[1])?.[1] ?? "text";
    if (name && type === "hidden") fields[name] = decodeEntities(/value="([^"]*)"/i.exec(i[1])?.[1] ?? "");
  }
  return { action, fields };
}

function classify(html) {
  if (/name="otp"/.test(html)) return "otp";
  if (/name="recoveryCodeInput"/.test(html)) return "recovery";
  if (/id="kc-totp-secret-key"|name="totpSecret"/.test(html)) return "configure-totp";
  if (/kcRecoveryCodesConfirmationCheck|kc-recovery-codes-list/.test(html)) return "recovery-setup";
  if (/name="authenticationExecution"/.test(html)) return "select";
  if (/name="password-new"/.test(html)) return "update-password";
  if (/name="username"/.test(html) && /name="password"/.test(html)) return "login";
  return "unknown";
}
const feedback = (html) => decodeEntities(/class="[^"]*(?:kc-feedback-text|pf-m-danger)[^"]*"[^>]*>([\s\S]*?)<\//i.exec(html)?.[1]?.trim() ?? "");

// Drives the browser login. handlers: { otp(secretInfo) -> code, recoveryCode, totpSecret (callback) , selectRecovery }
async function signIn(user, handlers = {}) {
  const b = new Browser();
  const { verifier, challenge } = pkce();
  const authUrl = `${BASE}/realms/${REALM}/protocol/openid-connect/auth?` + new URLSearchParams({ client_id: CLIENT, response_type: "code", scope: "openid", redirect_uri: REDIRECT, state: rand(), nonce: rand(), code_challenge: challenge, code_challenge_method: "S256" });
  let r = await b.go(authUrl);
  const trace = [];
  for (let step = 0; step < 10; step++) {
    if (r.done) {
      const code = new URL(r.location).searchParams.get("code");
      assert.ok(code, "redirect carries an authorization code");
      const tok = await fetch(`${BASE}/realms/${REALM}/protocol/openid-connect/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", client_id: CLIENT, code, redirect_uri: REDIRECT, code_verifier: verifier }) });
      assert.equal(tok.status, 200, "PKCE code exchange succeeds");
      const body = await tok.json();
      const claims = JSON.parse(Buffer.from(body.access_token.split(".")[1], "base64url").toString());
      if (process.env.LIVE_DEBUG) console.error("CLAIMS", JSON.stringify(claims)); return { ok: true, claims, trace, browser: b };
    }
    const kind = classify(r.html);
    trace.push(kind);
    const form = parseForm(r.html);
    const post = (fields) => b.go(decodeEntities(form.action), { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields) });
    if (kind === "login") {
      if (step > 0 && feedback(r.html)) return { ok: false, kind, message: feedback(r.html), trace, browser: b };
      r = await post({ ...form.fields, username: user.username, password: user.password });
    } else if (kind === "otp") {
      const attempt = handlers.otp?.();
      if (attempt === undefined) return { ok: false, kind, trace, browser: b, html: r.html };
      if (attempt === "TRY_ANOTHER") {
        const other = parseForm(r.html, "kc-select-try-another-way-form");
        if (!other) return { ok: false, kind: "no-try-another-way", trace, browser: b };
        r = await b.go(decodeEntities(other.action), { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ ...other.fields, tryAnotherWay: "on" }) });
        continue;
      }
      r = await post({ ...form.fields, otp: attempt });
      if (!r.done && classify(r.html) === "otp") return { ok: false, kind: "otp-rejected", message: feedback(r.html), trace: [...trace, "otp-rejected"], browser: b };
    } else if (kind === "select") {
      const options = [...r.html.matchAll(/<(?:input|button)\b[^>]*name="authenticationExecution"[^>]*value="([^"]+)"[^>]*>([\s\S]*?)(?=<(?:input|button|\/form))/gi)];
      // The hidden input sits in its own <form>; the headline follows it, up to the next option's input.
      const pick = options.find((o, n) => /recovery/i.test(r.html.slice(o.index, options[n + 1]?.index ?? r.html.length)));
      if (!pick) return { ok: false, kind, message: "no recovery option offered", trace, browser: b };
      r = await post({ ...form.fields, authenticationExecution: pick[1] });
    } else if (kind === "recovery") {
      const code = handlers.recoveryCode;
      if (!code) return { ok: false, kind, trace, browser: b };
      handlers.recoveryCode = undefined;
      r = await post({ ...form.fields, recoveryCodeInput: code });
      if (!r.done && classify(r.html) === "recovery") return { ok: false, kind: "recovery-rejected", message: feedback(r.html), trace: [...trace, "recovery-rejected"], browser: b };
    } else if (kind === "configure-totp") {
      const display = decodeEntities(/id="kc-totp-secret-key"[^>]*>([\s\S]*?)<\//.exec(r.html)?.[1] ?? "").replace(/\s+/g, "");
      const secretBytes = base32Decode(display);
      handlers.enrolled = { secretBytes, base32: display };
      r = await post({ ...form.fields, totp: totp(secretBytes), userLabel: "live-test", ...(form.fields.mode ? {} : { mode: "manual" }) });
    } else if (kind === "recovery-setup") {
      handlers.recoveryCodes = [...decodeEntities(r.html).matchAll(/\b([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b/g)].map((x) => x[1]);
      r = await post({ ...form.fields, kcRecoveryCodesConfirmationCheck: "on" });
    } else if (kind === "update-password") {
      const np = strongPassword();
      r = await post({ ...form.fields, "password-new": np, "password-confirm": np });
    } else {
      if (process.env.LIVE_DEBUG) console.error("UNKNOWN PAGE", r.url, r.html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, "").replace(/\s+/g, " ").slice(0, 1500));
      return { ok: false, kind, trace, browser: b, html: r.html };
    }
  }
  return { ok: false, kind: "too-many-steps", trace, browser: b };
}

before(async () => {
  if (!LIVE) return;
  const host = new URL(BASE).hostname;
  assert.ok(["127.0.0.1", "localhost", "::1"].includes(host), "live MFA test only runs against loopback");
  assert.ok(ADMIN_USER && ADMIN_PASS, "KC_TEST_ADMIN_USER and KC_TEST_ADMIN_PASSWORD must be set in the environment");
  await refreshAdminToken();
});

after(async () => {
  if (!LIVE || !adminToken) return;
  await refreshAdminToken();
  for (const id of created) await fetch(`${BASE}/admin/realms/${REALM}/users/${id}`, { method: "DELETE", headers: { Authorization: `Bearer ${adminToken}` } }).catch(() => {});
});

const SECRET = () => randomBytes(20).toString("latin1").replace(/[^\x21-\x7e]/g, "x"); // raw TOTP secret string, as Keycloak stores it
const bytesOf = (s) => Buffer.from(s, "latin1");

test("realm imported: asaa answers discovery and the config clients exist", { skip }, async () => {
  const d = await fetch(`${BASE}/realms/${REALM}/.well-known/openid-configuration`);
  assert.equal(d.status, 200);
  const clients = (await admin("GET", "/clients?max=100")).json.map((c) => c.clientId);
  for (const c of ["config-admin", "config-portal", "config-backend"]) assert.ok(clients.includes(c), c);
});

test("valid code signs an admin in; token has aud=config-backend, config-admin role and the otp method", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-admins"], otpSecret: secret });
  const r = await signIn(u, { otp: () => totp(bytesOf(secret)) });
  assert.ok(r.ok, JSON.stringify(r.trace));
  assert.ok([].concat(r.claims.aud).includes("config-backend"));
  assert.ok(r.claims.realm_access.roles.includes("config-admin"));
  assert.ok(r.claims.amr?.includes("otp"), `amr=${JSON.stringify(r.claims.amr)}`);
});

test("one period late (look-around 1) is accepted", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-employees"], otpSecret: secret });
  const r = await signIn(u, { otp: () => totp(bytesOf(secret), { offsetSteps: 1 }) });
  assert.ok(r.ok, JSON.stringify(r.trace));
});

test("expired code (10 periods old) is rejected", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-admins"], otpSecret: secret });
  const r = await signIn(u, { otp: () => totp(bytesOf(secret), { offsetSteps: -10 }) });
  assert.equal(r.ok, false);
  assert.equal(r.kind, "otp-rejected");
});

test("wrong code is rejected", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-admins"], otpSecret: secret });
  const valid = new Set([-1, 0, 1].map((o) => totp(bytesOf(secret), { offsetSteps: o })));
  let wrong = "000000"; for (let n = 0; valid.has(wrong); n++) wrong = String(n).padStart(6, "0");
  const r = await signIn(u, { otp: () => wrong });
  assert.equal(r.ok, false);
  assert.equal(r.kind, "otp-rejected");
});

test("a code that was already used is rejected on replay", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-admins"], otpSecret: secret });
  const code = totp(bytesOf(secret), { offsetSteps: 1 });
  const first = await signIn(u, { otp: () => code });
  assert.ok(first.ok, JSON.stringify(first.trace));
  const replay = await signIn(u, { otp: () => code });
  assert.equal(replay.ok, false);
  assert.equal(replay.kind, "otp-rejected");
});

test("an administrator without an authenticator is forced to enrol one (never signed in on a password alone)", { skip }, async () => {
  const u = await createUser({ groups: ["config-admins"] });
  const handlers = {};
  const r = await signIn(u, handlers);
  assert.ok(r.trace.includes("configure-totp"), `trace=${JSON.stringify(r.trace)}`);
  assert.ok(handlers.enrolled, "QR/manual secret was offered for enrolment");
});

test("first login: enrol with the QR secret, receive recovery codes; lost authenticator is recovered with a recovery code (single use)", { skip }, async () => {
  const u = await createUser({ groups: ["config-admins"], requiredActions: ["CONFIGURE_TOTP", "CONFIGURE_RECOVERY_AUTHN_CODES"] });
  const enrol = {};
  const first = await signIn(u, enrol);
  assert.ok(first.ok, JSON.stringify(first.trace));
  assert.ok(enrol.enrolled, "authenticator enrolled");
  assert.ok(enrol.recoveryCodes?.length >= 8, `recovery codes were shown (${enrol.recoveryCodes?.length})`);
  // Normal login with the enrolled authenticator (next time window, so it differs from the enrolment code).
  const normal = await signIn(u, { otp: () => totp(enrol.enrolled.secretBytes, { offsetSteps: 1 }) });
  assert.ok(normal.ok, JSON.stringify(normal.trace));
  // Authenticator lost: use a recovery code through "try another way".
  const code = enrol.recoveryCodes[0];
  const viaRecovery = await signIn(u, { otp: () => "TRY_ANOTHER", recoveryCode: code });
  assert.ok(viaRecovery.ok, JSON.stringify(viaRecovery.trace) + viaRecovery.message + " codes=" + JSON.stringify(enrol.recoveryCodes));
  assert.ok(viaRecovery.trace.includes("recovery"), "the recovery code form was used");
  // The same recovery code cannot be used twice.
  const again = await signIn(u, { otp: () => "TRY_ANOTHER", recoveryCode: code });
  assert.equal(again.ok, false);
});

test("administrator reset of the authenticator removes the old secret and requires re-enrolment", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-admins"], otpSecret: secret });
  // What reset-authenticator.ps1 does: delete otp credential(s), add the required action, end sessions.
  const creds = (await admin("GET", `/users/${u.id}/credentials`)).json;
  for (const c of creds.filter((x) => x.type === "otp")) await admin("DELETE", `/users/${u.id}/credentials/${c.id}`);
  const user = (await admin("GET", `/users/${u.id}`)).json;
  await admin("PUT", `/users/${u.id}`, { ...user, requiredActions: ["CONFIGURE_TOTP"] });
  await admin("POST", `/users/${u.id}/logout`);
  const handlers = {};
  const r = await signIn(u, handlers);
  assert.ok(r.ok, JSON.stringify(r.trace));
  assert.ok(r.trace.includes("configure-totp"), "re-enrolment was required");
  assert.notDeepEqual(handlers.enrolled.secretBytes, bytesOf(secret), "a new secret was issued");
  const after = (await admin("GET", `/users/${u.id}/credentials`)).json.filter((c) => c.type === "otp");
  assert.equal(after.length, 1);
  // The old authenticator no longer works.
  const old = await signIn(u, { otp: () => totp(bytesOf(secret), { offsetSteps: 1 }) });
  assert.equal(old.ok, false);
});

test("brute force detection: repeated wrong passwords lock the account temporarily", { skip }, async () => {
  const secret = SECRET();
  const u = await createUser({ groups: ["config-employees"], otpSecret: secret });
  for (let i = 0; i < 6; i++) await signIn({ username: u.username, password: "Wrong-password-1!" }, {});
  const r = await signIn(u, { otp: () => totp(bytesOf(secret)) });
  assert.equal(r.ok, false, "the right password is refused during the lockout");
});
