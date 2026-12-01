// Server signing-key roll-over (CFG-O05): the signed key set, activation, signing with the new key, and package manifests
// signed before the roll-over. All keys are generated here (TEMPORARY / TEST DATA).
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";
import { canonicalJson, verifyEd25519 } from "../../server/crypto.mjs";
import { createHash } from "node:crypto";

let kc, ctx, admin, dir, clock = Date.now();
const NEXT_AT_OFFSET = 7 * 24 * 3600_000;
const sha = (b) => createHash("sha256").update(b).digest("hex");

before(async () => {
  kc = await startFakeKeycloak();
  dir = mkdtempSync(join(tmpdir(), "cfg-rollover-"));
  const next = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  writeFileSync(join(dir, "next.pem"), next);
  ctx = await startApp({
    keycloak: kc,
    configOverrides: { signingNextKeyPath: join(dir, "next.pem"), signingNextActivatesAt: new Date(clock + NEXT_AT_OFFSET).toISOString() },
    deps: { now: () => new Date(clock) },
  });
  admin = adminToken(kc);
});
after(async () => { await ctx.cleanup(); await kc.close(); rmSync(dir, { recursive: true, force: true }); });

const keyOk = (pem, set) => verifyEd25519(createPublicKey(pem), canonicalJson({ current: set.current, next: set.next, issuedAt: set.issuedAt }), set.signature);

test("before activation: the key set announces the next key and is signed by the current key", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "roll1@test.invalid", kcId: "kc-roll1" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "ROLL-1" });
  globalThis.__roll = { d, pinned: d.enrollment.serverSigningPublicKeyPem };
  const res = await agentCall(ctx, d, "GET", "/agent/keys");
  assert.equal(res.status, 200, JSON.stringify(res.json));
  const set = res.json;
  assert.equal(set.current.publicKeyPem, d.enrollment.serverSigningPublicKeyPem, "devices enrolled now pin the current key");
  assert.ok(set.next && set.next.publicKeyPem && set.next.activatesAt, "next key with an activation time");
  assert.notEqual(set.next.publicKeyPem, set.current.publicKeyPem);
  assert.equal(new Date(set.next.activatesAt).getTime(), clock + NEXT_AT_OFFSET);
  assert.ok(keyOk(set.current.publicKeyPem, set), "signed by the current key");
  assert.ok(!keyOk(set.next.publicKeyPem, set), "not signed by the next key yet");
  const tampered = { ...set, next: { ...set.next, activatesAt: new Date(clock).toISOString() } };
  assert.ok(!keyOk(set.current.publicKeyPem, tampered), "any change breaks the signature");
});

test("before activation: policies are still signed with the current key", async () => {
  const { d, pinned } = globalThis.__roll;
  await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "roll-pol", document: { type: "securityBaseline", name: "Roll (TEST DATA)", mode: "audit", settings: { diskEncryption: true } } } });
  await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "roll-pol", targetType: "all" } });
  const p = await agentCall(ctx, d, "GET", "/agent/policy");
  assert.equal(p.status, 200);
  assert.ok(verifyEd25519(createPublicKey(pinned), canonicalJson({ version: p.json.version, issuedAt: p.json.issuedAt, policies: p.json.policies }), p.json.signature));
});

test("a package manifest signed before the roll-over is re-signed with the new key once it is active and stays deliverable", async () => {
  const e = await createActiveEmployee(ctx, kc, { email: "roll2@test.invalid", kcId: "kc-roll2" });
  const d = await approvedDevice(ctx, kc, e.id, { serial: "ROLL-2" });
  const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });
  const bytes = Buffer.from("TEMPORARY / TEST DATA roll-over package");
  const app = (await A("POST", "/admin/applications", { body: { name: "Roll App", publisher: "TEST" } })).json;
  const pkg = await A("POST", "/admin/packages", { body: { applicationId: app.id, version: "1.0.0", file: "roll.msi", installerType: "msi", sha256: sha(bytes), size: bytes.length, detection: { type: "registry", key: "HKLM\\SOFTWARE\\RollApp", value: "Version" } } });
  assert.equal(pkg.status, 201, pkg.text);
  assert.equal((await A("PUT", `/admin/packages/${pkg.json.id}/artifact`, { raw: bytes, headers: { "content-type": "application/octet-stream" } })).status, 200);
  assert.equal((await A("POST", `/admin/packages/${pkg.json.id}/assignments`, { body: { targetType: "all", required: true } })).status, 201);
  const before = (await agentCall(ctx, d, "GET", "/agent/packages/assigned")).json.items[0].signature;
  globalThis.__roll.pkgId = pkg.json.id; globalThis.__roll.dev2 = d; globalThis.__roll.sigBefore = before;
  assert.ok(before);
});

test("after activation: the key set names the new key as current, is signed by it, and new policies carry the new keyId", async () => {
  const { d, pinned } = globalThis.__roll;
  clock += NEXT_AT_OFFSET + 60_000; // the backend clock passes the activation time; device timestamps follow it
  const set = (await agentCall(ctx, d, "GET", "/agent/keys", undefined, { timestamp: new Date(clock).toISOString() })).json;
  assert.notEqual(set.current.publicKeyPem, pinned, "current is now the new key");
  assert.equal(set.next, null);
  assert.ok(keyOk(set.current.publicKeyPem, set), "signed by the new key");
  const p = await agentCall(ctx, d, "GET", "/agent/policy", undefined, { timestamp: new Date(clock).toISOString() });
  assert.equal(p.status, 200);
  assert.ok(verifyEd25519(createPublicKey(set.current.publicKeyPem), canonicalJson({ version: p.json.version, issuedAt: p.json.issuedAt, policies: p.json.policies }), p.json.signature));
  assert.ok(!verifyEd25519(createPublicKey(pinned), canonicalJson({ version: p.json.version, issuedAt: p.json.issuedAt, policies: p.json.policies }), p.json.signature), "no longer signed with the old key");
  assert.equal(p.json.keyId, ctx.app.signingKey.keyId);
  globalThis.__roll.newPem = set.current.publicKeyPem;
});

test("after activation: the old manifest is re-signed with the new key when served, and stays deliverable", async () => {
  const { dev2, sigBefore, newPem, pkgId } = globalThis.__roll;
  const ts = { timestamp: new Date(clock).toISOString() };
  const assigned = await agentCall(ctx, dev2, "GET", "/agent/packages/assigned", undefined, ts);
  assert.equal(assigned.status, 200);
  const item = assigned.json.items.find((i) => i.packageId === pkgId);
  assert.ok(item, "the package is still offered");
  assert.notEqual(item.signature, sigBefore, "re-signed");
  assert.ok(verifyEd25519(createPublicKey(newPem), canonicalJson(item.manifest), item.signature), "verifies with the new key");
});
