// Test harness. All data created here is TEMPORARY / TEST DATA: temp directories, generated keys, fake identity
// provider on loopback. Nothing here touches a real Keycloak, the repository's .data folder or any secret.

import { createServer } from "node:http";
import { createPrivateKey, createSign, generateKeyPairSync, randomUUID, sign as cryptoSign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../../server/app.mjs";
import { deviceSigningString, sha256Hex } from "../../server/crypto.mjs";

export const TEST_LABEL = "TEMPORARY / TEST DATA";

// ---- fake Keycloak: JWKS endpoint plus a token minting function
export async function startFakeKeycloak() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "test-key-1";
  const state = { kid, jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" }] }, jwksHits: 0, admin: [] };
  const server = createServer((req, res) => {
    if (req.url.endsWith("/protocol/openid-connect/certs")) {
      state.jwksHits++;
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify(state.jwks));
    }
    // Minimal admin API used by the configured-Keycloak tests.
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      state.admin.push({ method: req.method, url: req.url, body });
      res.setHeader("content-type", "application/json");
      if (req.url.endsWith("/protocol/openid-connect/token")) return res.end(JSON.stringify({ access_token: "fake-admin-token", expires_in: 300 }));
      if (/\/users\/[^/]+$/.test(req.url) && req.method === "GET") return res.end(JSON.stringify({ id: "u", enabled: true }));
      if (/\/users\/[^/]+\/sessions$/.test(req.url)) return res.end(JSON.stringify(state.sessions ?? []));
      res.statusCode = 204;
      res.end();
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const issuer = `http://127.0.0.1:${port}/realms/asaa`;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  function mint({ sub = "kc-user-1", roles = [], email, emailVerified = true, azp = "config-portal", sid = randomUUID(), expIn = 600, iss = issuer, signWith = privateKey, kidOverride = kid, extra = {} } = {}) {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = b64({ alg: "RS256", typ: "JWT", kid: kidOverride });
    const payload = b64({ iss, sub, azp, sid, email, email_verified: emailVerified, exp: nowSec + expIn, iat: nowSec, realm_access: { roles }, ...extra });
    const sig = createSign("RSA-SHA256").update(`${header}.${payload}`).sign(signWith).toString("base64url");
    return `${header}.${payload}.${sig}`;
  }
  return { issuer, mint, state, port, privateKey, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

// ---- app under test
export async function startApp({ keycloak, configOverrides = {}, deps = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "cfg-backend-test-"));
  const app = createApp({
    host: "127.0.0.1", port: 0, logLevel: "silent", dataDir: dir, dbPath: join(dir, "test.db"), backupDir: join(dir, "backups"),
    packageStoreDir: join(dir, "packages"), signingKeyPath: join(dir, "keys", "signing.pem"),
    ...configOverrides,
    keycloak: { issuer: keycloak?.issuer ?? "", jwksUrl: keycloak ? `${keycloak.issuer}/protocol/openid-connect/certs` : "", allowedClients: ["config-admin", "config-portal"], ...(configOverrides.keycloak ?? {}) },
  }, deps);
  const base = await app.listen();
  const api = async (method, path, { token, body, headers = {}, raw } = {}) => {
    const res = await fetch(`${base}/api/v1${path}`, {
      method,
      headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers },
      body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* binary */ }
    return { status: res.status, json, text, headers: res.headers };
  };
  return { app, base, dir, api, cleanup: async () => { await app.close(); rmSync(dir, { recursive: true, force: true }); } };
}

// ---- device key and signed requests
export function newDeviceKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { privateKey, publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) };
}

export function signRequest(device, { method, path, body = "", timestamp = new Date().toISOString(), nonce = randomUUID(), encoding = "ieee-p1363", signWith }) {
  const bodyBuf = Buffer.from(body);
  const message = deviceSigningString({ method, path, timestamp, nonce, body: bodyBuf });
  const signature = cryptoSign("sha256", Buffer.from(message), { key: signWith ?? device.key.privateKey, dsaEncoding: encoding }).toString("base64");
  return { "x-device-id": device.id, "x-timestamp": timestamp, "x-nonce": nonce, "x-signature": signature };
}

// Performs a signed agent call. opts can override timestamp, nonce, signWith, encoding.
export async function agentCall(ctx, device, method, path, bodyObj, opts = {}) {
  const body = bodyObj === undefined ? "" : JSON.stringify(bodyObj);
  const headers = opts.headers ?? signRequest(device, { method, path: `/api/v1${path}`, body, ...opts });
  const res = await fetch(`${ctx.base}/api/v1${path}`, { method, headers: { ...headers, ...(body ? { "content-type": "application/json" } : {}) }, body: body || undefined });
  const buf = Buffer.from(await res.arrayBuffer());
  let json = null;
  try { json = buf.length ? JSON.parse(buf.toString("utf8")) : null; } catch { /* binary */ }
  return { status: res.status, json, buf, headers: res.headers };
}

// ---- seeding helpers
export const adminToken = (kc) => kc.mint({ sub: "admin-sub", roles: ["config-admin"], azp: "config-admin", email: "admin@test.invalid", extra: { amr: ["pwd", "otp"] } }); // amr counts only with MFA_SOURCE=keycloak

export async function createActiveEmployee(ctx, kc, { email = "alice@test.invalid", displayName = `Alice (${TEST_LABEL})`, kcId = "kc-alice" } = {}) {
  const admin = adminToken(kc);
  const created = await ctx.api("POST", "/admin/employees", { token: admin, body: { email, displayName, keycloakUserId: kcId } });
  if (created.status !== 201) throw new Error(`employee create failed: ${created.text}`);
  const act = await ctx.api("POST", `/admin/employees/${created.json.id}/activate`, { token: admin });
  if (act.status !== 200) throw new Error(`activate failed: ${act.text}`);
  return created.json;
}

export async function enrollDevice(ctx, kc, employeeId, { serial = "TEST-SERIAL-1", hostname = "TEST-LAPTOP-1" } = {}) {
  const admin = adminToken(kc);
  const tok = await ctx.api("POST", "/admin/enrollment-tokens", { token: admin, body: { employeeId, expiresInMinutes: 30 } });
  const key = newDeviceKey();
  const res = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: tok.json.token, publicKeyPem: key.publicKeyPem, hardware: { serial, hostname, osName: "Windows 11", osVersion: "10.0.26100", tpmPresent: true, manufacturer: "TEST", model: "TEST-MODEL" }, agentVersion: "1.0.0" } });
  if (res.status !== 201) throw new Error(`enroll failed: ${res.text}`);
  return { id: res.json.deviceId, key, enrollment: res.json, token: tok.json.token };
}

export async function approvedDevice(ctx, kc, employeeId, opts) {
  const d = await enrollDevice(ctx, kc, employeeId, opts);
  const r = await ctx.api("POST", `/admin/devices/${d.id}/approve`, { token: adminToken(kc) });
  if (r.status !== 200) throw new Error(`approve failed: ${r.text}`);
  return d;
}

export { sha256Hex, createPrivateKey };
