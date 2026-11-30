// Contract fixtures for the Windows agent and the web apps. TEMPORARY / TEST DATA.
// Default run: verifies the committed fixtures in platform/contracts/fixtures/ and that the live server still produces
// the same structure. `UPDATE_FIXTURES=1 npm test` regenerates them (new signing key, new signatures).
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, verifyJson, verifyManifest, verifyOverrideToken } from "../../core/index.mjs";
import { deviceSigningString } from "../../server/crypto.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, newDeviceKey, signRequest, startApp, startFakeKeycloak } from "./helpers.mjs";

const FIX = fileURLToPath(new URL("../../contracts/fixtures/", import.meta.url));
const UPDATE = process.env.UPDATE_FIXTURES === "1";
const sha = (b) => createHash("sha256").update(b).digest("hex");
const ARTIFACT = Buffer.from("TEMPORARY / TEST DATA contract fixture installer bytes");
const AGENT_ARTIFACT = Buffer.from("TEMPORARY / TEST DATA contract fixture agent bytes");

let kc, ctx, admin, live;

// Builds every signed payload from a real server run.
async function generate() {
  const e = await createActiveEmployee(ctx, kc, { email: "fixture@test.invalid", kcId: "kc-fixture" });
  const device = await approvedDevice(ctx, kc, e.id, { serial: "FIXTURE-1" });
  await ctx.api("PATCH", `/admin/devices/${device.id}`, { token: admin, body: { ring: "pilot" } });
  const mk = (name, document) => ctx.api("POST", "/admin/policies", { token: admin, body: { name, document } });
  await mk("fixture-baseline", { type: "securityBaseline", name: "Fixture baseline", mode: "enforce", settings: { diskEncryption: true, defenderRealtime: true, firewall: true, screenLock: true, screenLockMinutes: 10, minOsVersion: "10.0.22621", localAdminRestricted: true } });
  await mk("fixture-apps", { type: "applicationRestrictions", name: "Fixture apps", mode: "enforce", settings: { blocklist: ["torrent*", "badtool.exe"], managedOnly: true } });
  for (const policyName of ["fixture-baseline", "fixture-apps"]) await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName, targetType: "all" } });
  const ov = await ctx.api("POST", "/admin/overrides", { token: admin, body: { scope: "device", deviceId: device.id, reason: "TEST fixture override", ttlMinutes: 60 } });
  assert.equal(ov.status, 201, ov.text);
  const policy = await agentCall(ctx, device, "GET", "/agent/policy?fixture=1");
  assert.equal(policy.status, 200);

  const app = (await ctx.api("POST", "/admin/applications", { token: admin, body: { name: "Fixture App", publisher: "TEST Publisher" } })).json;
  const pkg = (await ctx.api("POST", "/admin/packages", { token: admin, body: { applicationId: app.id, version: "1.2.3", file: "fixture-app.msi", installerType: "msi", sha256: sha(ARTIFACT), size: ARTIFACT.length, detection: { type: "registry", key: "HKLM\\SOFTWARE\\Fixture", value: "Version" }, silentInstallArgs: ["/qn"], expectedPublisher: "TEST Publisher" } })).json;
  await ctx.api("PUT", `/admin/packages/${pkg.id}/content`, { token: admin, raw: ARTIFACT, headers: { "content-type": "application/octet-stream" } });
  await ctx.api("POST", `/admin/packages/${pkg.id}/assign`, { token: admin, body: { targetType: "device", targetId: device.id, required: true } });
  const assigned = (await agentCall(ctx, device, "GET", "/agent/packages/assigned")).json;
  const dl = await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`);

  await ctx.api("POST", "/admin/agent-releases", { token: admin, body: { version: "9.9.9", file: "agent.msi", installerType: "msi", sha256: sha(AGENT_ARTIFACT), size: AGENT_ARTIFACT.length, strategy: { type: "rings", stage: "pilot" } } });
  await ctx.api("PUT", "/admin/agent-releases/9.9.9/artifact", { token: admin, raw: AGENT_ARTIFACT, headers: { "content-type": "application/octet-stream" } });
  const update = await agentCall(ctx, device, "GET", "/agent/update");
  assert.equal(update.status, 200, JSON.stringify(update.json));

  // Signed device request sample (with a query string, which is part of the signed path).
  const key = newDeviceKey();
  const sample = { id: "00000000-0000-4000-8000-000000000001", key };
  const path = "/api/v1/agent/policy?since=0";
  const base = { method: "GET", path, timestamp: "2026-01-01T00:00:00.000Z", nonce: "0123456789abcdef0123456789abcdef", body: "" };
  const p1363 = signRequest(sample, { ...base, encoding: "ieee-p1363" });
  const der = signRequest(sample, { ...base, encoding: "der" });

  return {
    "policy-bundle.json": { note: "TEMPORARY / TEST DATA. Verify Ed25519 over the canonical JSON in signedCanonical, which is canonical {version, issuedAt, policies}.", serverSigningPublicKeyPem: device.enrollment.serverSigningPublicKeyPem, signedCanonical: canonicalize({ version: policy.json.version, issuedAt: policy.json.issuedAt, policies: policy.json.policies }), response: policy.json },
    "package-assigned.json": { note: "TEMPORARY / TEST DATA. item.manifest is canonicalized (sorted keys) and signed with Ed25519; the same signature is the X-Package-Signature download header.", serverSigningPublicKeyPem: device.enrollment.serverSigningPublicKeyPem, manifestCanonical: canonicalize(assigned.items[0].manifest), item: assigned.items[0], artifactBase64: ARTIFACT.toString("base64"), download: { status: dl.status, "x-package-sha256": dl.headers.get("x-package-sha256"), "x-package-signature": dl.headers.get("x-package-signature") } },
    "update-manifest.json": { note: "TEMPORARY / TEST DATA. signature is Ed25519 over canonical {version, url, sha256}.", serverSigningPublicKeyPem: device.enrollment.serverSigningPublicKeyPem, signedCanonical: canonicalize({ version: update.json.version, url: update.json.url, sha256: update.json.sha256 }), response: update.json, artifactBase64: AGENT_ARTIFACT.toString("base64") },
    "device-request.json": { note: "TEMPORARY / TEST DATA. Signed request sample; PATH includes the query string. Signature is ECDSA P-256 SHA-256 in both IEEE P1363 and DER encodings.", publicKeyPem: key.publicKeyPem, method: base.method, path, timestamp: base.timestamp, nonce: base.nonce, bodySha256: sha(""), stringToSign: deviceSigningString({ method: base.method, path, timestamp: base.timestamp, nonce: base.nonce, body: Buffer.alloc(0) }), signatureP1363: p1363["x-signature"], signatureDer: der["x-signature"] },
  };
}

before(async () => {
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc, configOverrides: { portalUrl: "https://portal.example.test" } });
  admin = adminToken(kc);
  live = await generate();
  if (UPDATE) {
    mkdirSync(FIX, { recursive: true });
    for (const [name, content] of Object.entries(live)) writeFileSync(join(FIX, name), JSON.stringify(content, null, 2) + "\n");
  }
});
after(async () => { await ctx.cleanup(); await kc.close(); });

const load = (name) => JSON.parse(readFileSync(join(FIX, name), "utf8"));
const noFloats = (v, path = "$") => {
  if (typeof v === "number") assert.ok(Number.isInteger(v), `float in signed payload at ${path}`);
  else if (Array.isArray(v)) v.forEach((x, i) => noFloats(x, `${path}[${i}]`));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) noFloats(x, `${path}.${k}`);
};
const shape = (v) => (Array.isArray(v) ? "array" : v === null ? "null" : typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, shape(v[k])])) : typeof v);

test("committed policy bundle fixture verifies and matches the agent's policies shape", () => {
  const f = load("policy-bundle.json");
  const r = f.response;
  const payload = { version: r.version, issuedAt: r.issuedAt, policies: r.policies };
  assert.equal(f.signedCanonical, canonicalize(payload));
  assert.equal(verifyJson(payload, r.signature, f.serverSigningPublicKeyPem), true);
  noFloats(payload);
  const p = r.policies;
  assert.equal(p.apps.mode, "enforce");
  assert.deepEqual(p.apps.blocklist, ["badtool.exe", "torrent*"]);
  assert.equal(p.apps.flagUnmanagedInstalls, true);
  assert.equal(p.compliance.requireDiskEncryption, true);
  assert.equal(p.compliance.requireDefender, true);
  assert.equal(p.compliance.maxScreenLockSeconds, 600);
  assert.equal(p.compliance.minOsBuild, 22621);
  assert.deepEqual(p.compliance.allowedLocalAdmins, []);
  assert.equal(p.session.portalUrl, "https://portal.example.test");
  assert.equal(p.packages.uninstallUnassigned, false);
  assert.ok(p.override.token.expiresAt && p.override.signature);
  assert.equal(verifyOverrideToken({ payload: p.override.token, signature: p.override.signature }, f.serverSigningPublicKeyPem, { deviceId: p.meta.deviceId, now: new Date(Date.parse(p.override.token.issuedAt) + 60_000) }).valid, true); // fixture token is time-bound (1 h): check inside its validity window, not at wall-clock now
});

test("committed package fixture: manifest signature, hash and the unsigned agent hints", () => {
  const f = load("package-assigned.json");
  const it = f.item;
  assert.equal(f.manifestCanonical, canonicalize(it.manifest));
  assert.equal(verifyManifest({ manifest: it.manifest, signature: it.signature }, f.serverSigningPublicKeyPem).valid, true);
  noFloats(it.manifest);
  const bytes = Buffer.from(f.artifactBase64, "base64");
  assert.equal(sha(bytes), it.manifest.sha256);
  assert.equal(bytes.length, it.manifest.size);
  assert.equal(f.download["x-package-signature"], it.signature);
  assert.equal(f.download["x-package-sha256"], it.manifest.sha256);
  for (const k of ["packageId", "version", "sha256", "size", "installerType", "createdAt", "expectedPublisher"]) assert.ok(k in it.manifest, k);
  assert.equal(it.silentArgs, "/qn");
  assert.equal(it.detectionName, "Fixture App");
  assert.equal(it.installMode, "required");
});

test("committed update manifest fixture: Ed25519 over canonical {version, url, sha256}", () => {
  const f = load("update-manifest.json");
  const r = f.response;
  const payload = { version: r.version, url: r.url, sha256: r.sha256 };
  assert.equal(f.signedCanonical, canonicalize(payload));
  assert.equal(verifyJson(payload, r.signature, f.serverSigningPublicKeyPem), true);
  assert.equal(sha(Buffer.from(f.artifactBase64, "base64")), r.sha256);
  assert.equal(r.rollout.percent, 100);
});

test("committed signed-request fixture verifies in both signature encodings", () => {
  const f = load("device-request.json");
  const key = createPublicKey(f.publicKeyPem);
  const data = Buffer.from(f.stringToSign);
  assert.equal(f.stringToSign, `${f.method}\n${f.path}\n${f.timestamp}\n${f.nonce}\n${f.bodySha256}`);
  assert.ok(f.path.includes("?"), "the signed path includes the query string");
  assert.equal(cryptoVerify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(f.signatureP1363, "base64")), true);
  assert.equal(cryptoVerify("sha256", data, { key, dsaEncoding: "der" }, Buffer.from(f.signatureDer, "base64")), true);
});

test("the live server still produces the committed structure", () => {
  const stored = load("policy-bundle.json").response;
  assert.deepEqual(shape(live["policy-bundle.json"].response.policies.compliance), shape(stored.policies.compliance));
  assert.deepEqual(Object.keys(live["policy-bundle.json"].response.policies).sort(), Object.keys(stored.policies).sort());
  assert.deepEqual(shape(live["package-assigned.json"].item.manifest), shape(load("package-assigned.json").item.manifest));
  assert.deepEqual(Object.keys(live["update-manifest.json"].response).sort(), Object.keys(load("update-manifest.json").response).sort());
  assert.equal(verifyJson({ version: live["update-manifest.json"].response.version, url: live["update-manifest.json"].response.url, sha256: live["update-manifest.json"].response.sha256 }, live["update-manifest.json"].response.signature, live["update-manifest.json"].serverSigningPublicKeyPem), true);
});

test("a signed request whose path includes a query string verifies only with that query signed", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "qs@test.invalid", kcId: "kc-qs" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "QS-1" });
  assert.equal((await agentCall(ctx, d, "GET", "/agent/status?x=1")).status, 200);
  const unsignedQuery = signRequest(d, { method: "GET", path: "/api/v1/agent/status" });
  assert.equal((await agentCall(ctx, d, "GET", "/agent/status?x=1", undefined, { headers: unsignedQuery })).json.error.code, "invalid_signature");
});

void existsSync; void mkdtempSync; void tmpdir; void rmSync;
