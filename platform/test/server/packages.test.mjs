// Packages, portal, install status, agent update rollout. TEMPORARY / TEST DATA.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { verifyJson, verifyManifest } from "../../core/index.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin, emp, device;
const sha = (b) => createHash("sha256").update(b).digest("hex");
const BYTES = Buffer.from("TEMPORARY / TEST DATA installer bytes 0123456789");
const DETECTION = { type: "registry", key: "HKLM\\SOFTWARE\\TEST\\App", value: "Version" };

before(async () => {
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc });
  admin = adminToken(kc);
  emp = await createActiveEmployee(ctx, kc, { email: "pkg-owner@test.invalid", kcId: "kc-pkg-owner" });
  device = await approvedDevice(ctx, kc, emp.id, { serial: "PKG-1" });
});
after(async () => { await ctx.cleanup(); await kc.close(); });

const upload = (id, bytes, token = admin) => ctx.api("PUT", `/admin/packages/${id}/artifact`, { token, raw: bytes, headers: { "content-type": "application/octet-stream" } });

async function newPackage(name, { version = "1.0.0", bytes = BYTES, declared = bytes } = {}) {
  const app = (await ctx.api("POST", "/admin/applications", { token: admin, body: { name, publisher: "TEST Publisher" } })).json;
  const pkg = await ctx.api("POST", "/admin/packages", { token: admin, body: { applicationId: app.id, version, file: `${name}.msi`, installerType: "msi", sha256: sha(declared), size: declared.length, detection: DETECTION, silentInstallArgs: ["/qn"] } });
  assert.equal(pkg.status, 201, pkg.text);
  return { app, pkg: pkg.json };
}

describe("package verification", () => {
  test("package refused when the artifact hash does not match the declared sha256", async () => {
    const { pkg } = await newPackage("TEST Hash Mismatch", { bytes: Buffer.from("different bytes of the same size!!!!!!!!"), declared: BYTES });
    const r = await upload(pkg.id, Buffer.from("X".repeat(BYTES.length)));
    assert.equal(r.status, 422);
    assert.equal(r.json.error.code, "hash_mismatch");
    const after = await ctx.api("GET", `/admin/packages/${pkg.id}`, { token: admin });
    assert.equal(after.json.status, "rejected");
    assert.equal(after.json.sha256, null);
    // Nothing remains in the artifact store.
    assert.equal(readdirSync(ctx.app.config.packageStoreDir).filter((f) => f.includes(pkg.id)).length, 0);
    assert.ok(readdirSync(ctx.app.config.packageStoreDir).every((f) => !f.startsWith(".upload-")), "no temp files left behind");
    // A rejected package is never offered, even if assigned.
    await ctx.api("POST", `/admin/packages/${pkg.id}/assignments`, { token: admin, body: { targetType: "all", required: true } });
    const assigned = await agentCall(ctx, device, "GET", "/agent/packages/assigned");
    assert.ok(!assigned.json.items.some((i) => i.packageId === pkg.id));
    assert.equal((await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`)).status, 403);
  });
  test("an artifact larger than declared is refused while streaming", async () => {
    const { pkg } = await newPackage("TEST Too Large");
    const r = await upload(pkg.id, Buffer.concat([BYTES, Buffer.from("extra")]));
    assert.equal(r.status, 413);
  });
  test("metadata is validated by platform/core", async () => {
    const app = (await ctx.api("POST", "/admin/applications", { token: admin, body: { name: "TEST Bad Meta" } })).json;
    const r = await ctx.api("POST", "/admin/packages", { token: admin, body: { applicationId: app.id, version: "1.0", file: "x.msi", installerType: "msi", sha256: "a".repeat(64), size: 5, detection: { type: "nonsense" } } });
    assert.equal(r.status, 422);
    assert.equal(r.json.error.code, "invalid_package");
  });
  test("only admins upload; helpdesk is refused", async () => {
    const { pkg } = await newPackage("TEST Role Upload");
    const helpdesk = kc.mint({ roles: ["config-helpdesk"], azp: "config-admin" });
    assert.equal((await upload(pkg.id, BYTES, helpdesk)).status, 403);
  });
});

describe("verified package delivery", () => {
  let pkg;
  before(async () => {
    ({ pkg } = await newPackage("TEST Delivered App"));
    const up = await upload(pkg.id, BYTES);
    assert.equal(up.status, 200, up.text);
    assert.equal(up.json.status, "verified");
    assert.equal(up.json.sha256, sha(BYTES));
  });

  test("not offered until assigned; assignment targets the device", async () => {
    const before = await agentCall(ctx, device, "GET", "/agent/packages/assigned");
    assert.ok(!before.json.items.some((i) => i.packageId === pkg.id));
    assert.equal((await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`)).status, 403);
    const a = await ctx.api("POST", `/admin/packages/${pkg.id}/assignments`, { token: admin, body: { targetType: "device", targetId: device.id, required: true } });
    assert.equal(a.status, 201);
    const list = await agentCall(ctx, device, "GET", "/agent/packages/assigned");
    const item = list.json.items.find((i) => i.packageId === pkg.id);
    assert.ok(item);
    assert.equal(item.required, true);
    assert.equal(item.sha256, sha(BYTES));
    assert.deepEqual(item.silentInstallArgs, ["/qn"]);
    assert.equal(item.silentArgs, "/qn");
    assert.equal(item.detectionName, "TEST Delivered App");
    assert.equal(item.installMode, "required");
    assert.equal(verifyManifest({ manifest: item.manifest, signature: item.signature }, device.enrollment.serverSigningPublicKeyPem).valid, true);
  });

  test("download returns the bytes with X-Package-Sha256 and a verifiable X-Package-Signature", async () => {
    const r = await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`);
    assert.equal(r.status, 200);
    assert.deepEqual(r.buf, BYTES);
    assert.equal(r.headers.get("x-package-sha256"), sha(BYTES));
    const manifest = JSON.parse(Buffer.from(r.headers.get("x-package-manifest"), "base64url").toString());
    assert.equal(verifyManifest({ manifest, signature: r.headers.get("x-package-signature") }, device.enrollment.serverSigningPublicKeyPem).valid, true);
    assert.equal(manifest.sha256, r.headers.get("x-package-sha256"));
  });

  test("a different device that is not assigned cannot download", async () => {
    const e2 = await createActiveEmployee(ctx, kc, { email: "pkg-other@test.invalid", kcId: "kc-pkg-other" });
    const d2 = await approvedDevice(ctx, kc, e2.id, { serial: "PKG-2" });
    assert.equal((await agentCall(ctx, d2, "GET", `/agent/packages/${pkg.id}/download`)).json.error.code, "package_not_assigned");
  });

  test("install status is recorded and shown on the device", async () => {
    const ok = await agentCall(ctx, device, "POST", "/agent/install-status", { packageId: pkg.id, version: "1.0.0", status: "installed", detail: "TEST ok" });
    assert.equal(ok.status, 202);
    assert.equal((await agentCall(ctx, device, "POST", "/agent/install-status", { packageId: randomUUID(), status: "installed" })).status, 403);
    const detail = await ctx.api("GET", `/admin/devices/${device.id}`, { token: admin });
    assert.equal(detail.json.installStatus[0].status, "installed");
  });

  test("a tampered artifact on disk is refused at download (hash mismatch)", async () => {
    const file = readdirSync(ctx.app.config.packageStoreDir).find((f) => f.startsWith(pkg.id));
    writeFileSync(join(ctx.app.config.packageStoreDir, file), Buffer.from("TAMPERED".padEnd(BYTES.length, "!")));
    const r = await agentCall(ctx, device, "GET", `/agent/packages/${pkg.id}/download`);
    assert.equal(r.status, 409);
    assert.equal(r.json.error.code, "package_integrity_failed");
    assert.match(r.json.error.message, /sha256 mismatch/);
  });

  test("a package whose stored signature no longer verifies is refused and withdrawn from the assigned list", async () => {
    const { pkg: p2 } = await newPackage("TEST Signature Tamper");
    await upload(p2.id, BYTES);
    await ctx.api("POST", `/admin/packages/${p2.id}/assignments`, { token: admin, body: { targetType: "device", targetId: device.id } });
    assert.ok((await agentCall(ctx, device, "GET", "/agent/packages/assigned")).json.items.some((i) => i.packageId === p2.id));
    // Corrupt the signature (attacker with DB access, or a manifest edit).
    const row = ctx.app.db.prepare("SELECT signature, manifest FROM packages WHERE id = ?").get(p2.id);
    const flipped = (row.signature[0] === "A" ? "B" : "A") + row.signature.slice(1);
    ctx.app.db.prepare("UPDATE packages SET signature = ? WHERE id = ?").run(flipped, p2.id);
    assert.ok(!(await agentCall(ctx, device, "GET", "/agent/packages/assigned")).json.items.some((i) => i.packageId === p2.id));
    const r = await agentCall(ctx, device, "GET", `/agent/packages/${p2.id}/download`);
    assert.equal(r.status, 409);
    assert.match(r.json.error.message, /signature mismatch/);
    // Editing the manifest (e.g. pointing at a different hash) fails the signature as well.
    ctx.app.db.prepare("UPDATE packages SET signature = ?, manifest = ? WHERE id = ?").run(row.signature, row.manifest.replace(sha(BYTES), "0".repeat(64)), p2.id);
    assert.equal((await agentCall(ctx, device, "GET", `/agent/packages/${p2.id}/download`)).status, 409);
    const audit = await ctx.api("GET", "/admin/audit?action=package.integrity_failure", { token: admin });
    assert.ok(audit.json.total >= 2);
  });
});

describe("employee portal", () => {
  test("catalog, install request, history; installs need a trusted device", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "portal@test.invalid", kcId: "kc-portal" });
    const jwt = kc.mint({ sub: "kc-portal", roles: ["employee"], email: "portal@test.invalid" });
    const trusted = await approvedDevice(ctx, kc, e.id, { serial: "PORTAL-1" });
    const { pkg } = await newPackage("TEST Portal App");
    await upload(pkg.id, BYTES);
    const notOffered = await ctx.api("GET", `/portal/catalog?deviceId=${trusted.id}`, { token: jwt });
    assert.ok(!notOffered.json.items.some((i) => i.packageId === pkg.id));
    const denied = await ctx.api("POST", "/portal/install-requests", { token: jwt, body: { packageId: pkg.id, deviceId: trusted.id } });
    assert.equal(denied.json.error.code, "not_available");
    await ctx.api("POST", `/admin/packages/${pkg.id}/assignments`, { token: admin, body: { targetType: "employee", targetId: e.id, required: false } });
    const cat = await ctx.api("GET", `/portal/catalog?deviceId=${trusted.id}`, { token: jwt });
    const item = cat.json.items.find((i) => i.packageId === pkg.id);
    assert.equal(item.installable, true);
    assert.equal(item.required, false);
    const req = await ctx.api("POST", "/portal/install-requests", { token: jwt, body: { packageId: pkg.id, deviceId: trusted.id } });
    assert.equal(req.status, 201);
    assert.equal(req.json.status, "approved");
    // The agent now sees it as an assigned, required package for this device.
    const assigned = (await agentCall(ctx, trusted, "GET", "/agent/packages/assigned")).json.items.find((i) => i.packageId === pkg.id);
    assert.equal(assigned.required, true);
    await agentCall(ctx, trusted, "POST", "/agent/install-status", { packageId: pkg.id, version: "1.0.0", status: "installed" });
    const hist = await ctx.api("GET", "/portal/history", { token: jwt });
    assert.equal(hist.json.requests[0].status, "approved");
    assert.equal(hist.json.installs[0].status, "installed");
    // Without a device id the catalog lists apps but nothing is installable.
    const noDev = await ctx.api("GET", "/portal/catalog", { token: jwt });
    assert.equal(noDev.json.deviceTrusted, false);
    assert.ok(noDev.json.items.every((i) => i.installable === false));
  });
});

describe("agent updates with staged rollout", () => {
  const AGENT = Buffer.from("TEMPORARY / TEST DATA agent installer v2");
  let pilot, bystander;
  before(async () => {
    const e1 = await createActiveEmployee(ctx, kc, { email: "ring1@test.invalid", kcId: "kc-ring1" });
    const e2 = await createActiveEmployee(ctx, kc, { email: "ring2@test.invalid", kcId: "kc-ring2" });
    pilot = await approvedDevice(ctx, kc, e1.id, { serial: "RING-1" });
    bystander = await approvedDevice(ctx, kc, e2.id, { serial: "RING-2" });
    await ctx.api("PATCH", `/admin/devices/${pilot.id}`, { token: admin, body: { ring: "pilot" } });
    await ctx.api("PATCH", `/admin/devices/${bystander.id}`, { token: admin, body: { ring: "all" } });
  });
  const control = (action, extra = {}, version = "2.0.0") => ctx.api("POST", `/admin/agent-releases/${version}/rollout`, { token: admin, body: { action, ...extra } });

  test("only devices inside the current ring get a signed manifest; advance widens, pause stops", async () => {
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).status, 204, "nothing offered before a release exists");
    const created = await ctx.api("POST", "/admin/agent-releases", { token: admin, body: { version: "2.0.0", file: "agent-2.0.0.msi", installerType: "msi", sha256: sha(AGENT), size: AGENT.length, strategy: { type: "rings", stage: "pilot" } } });
    assert.equal(created.status, 201, created.text);
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).status, 204, "not offered until the artifact is verified");
    const up = await ctx.api("PUT", "/admin/agent-releases/2.0.0/artifact", { token: admin, raw: AGENT, headers: { "content-type": "application/octet-stream" } });
    assert.equal(up.status, 200, up.text);
    const offer = await agentCall(ctx, pilot, "GET", "/agent/update");
    assert.equal(offer.status, 200);
    assert.equal(offer.json.version, "2.0.0");
    assert.equal(offer.json.sha256, sha(AGENT));
    assert.match(offer.json.url, /\/agent\/update\/2\.0\.0\/download$/);
    assert.equal(offer.json.rollout.strategy.stage, "pilot");
    assert.equal(offer.json.rollout.percent, 100);
    // The update signature is Ed25519 over canonical {version, url, sha256} (what the Windows agent verifies).
    assert.equal(verifyJson({ version: offer.json.version, url: offer.json.url, sha256: offer.json.sha256 }, offer.json.signature, pilot.enrollment.serverSigningPublicKeyPem), true);
    assert.equal(verifyJson({ version: offer.json.version, url: offer.json.url + "x", sha256: offer.json.sha256 }, offer.json.signature, pilot.enrollment.serverSigningPublicKeyPem), false);
    assert.equal(verifyManifest({ manifest: offer.json.manifest, signature: offer.json.manifestSignature }, pilot.enrollment.serverSigningPublicKeyPem).valid, true);
    assert.equal((await agentCall(ctx, bystander, "GET", "/agent/update")).status, 204);
    assert.equal((await agentCall(ctx, bystander, "GET", "/agent/update/2.0.0/download")).status, 403);
    const dl = await agentCall(ctx, pilot, "GET", "/agent/update/2.0.0/download");
    assert.equal(dl.status, 200);
    assert.deepEqual(dl.buf, AGENT);
    assert.equal(dl.headers.get("x-package-sha256"), sha(AGENT));
    // Widening the rollout reaches the other ring.
    await control("advance");
    await control("advance");
    assert.equal((await agentCall(ctx, bystander, "GET", "/agent/update")).status, 200);
    // A device already on the version is not offered it again.
    await agentCall(ctx, bystander, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks: [] }, agentVersion: "2.0.0" });
    assert.equal((await agentCall(ctx, bystander, "GET", "/agent/update")).status, 204);
    await control("pause", { reason: "TEST" });
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).status, 204);
    await control("resume");
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).status, 200);
  });

  test("a wrong-hash agent artifact is refused and failures auto-halt the rollout", async () => {
    await ctx.api("POST", "/admin/agent-releases", { token: admin, body: { version: "2.1.0", file: "agent-2.1.0.msi", installerType: "msi", sha256: sha(AGENT), size: AGENT.length, strategy: { type: "percentage", percent: 100 }, previousVersion: "2.0.0", failureThreshold: { maxFailures: 1 } } });
    const bad = await ctx.api("PUT", "/admin/agent-releases/2.1.0/artifact", { token: admin, raw: Buffer.from("Z".repeat(AGENT.length)), headers: { "content-type": "application/octet-stream" } });
    assert.equal(bad.json.error.code, "hash_mismatch");
    await ctx.api("PUT", "/admin/agent-releases/2.1.0/artifact", { token: admin, raw: AGENT, headers: { "content-type": "application/octet-stream" } });
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).json.version, "2.1.0");
    await agentCall(ctx, pilot, "POST", "/agent/install-status", { packageId: "agent@2.1.0", version: "2.1.0", status: "failed", detail: "TEST failure" });
    const rel = await ctx.api("GET", "/admin/agent-releases/2.1.0", { token: admin });
    assert.equal(rel.json.rollout.state, "halted");
    // Halted rollout offers nothing new; the pilot device falls back to the still-active 2.0.0 release.
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).json.version, "2.0.0");
  });

  test("rollback makes devices fall back to the previous version", async () => {
    const mk = await ctx.api("POST", "/admin/agent-releases", { token: admin, body: { version: "2.2.0", file: "agent-2.2.0.msi", installerType: "msi", sha256: sha(AGENT), size: AGENT.length, strategy: { type: "percentage", percent: 100 }, previousVersion: "2.0.0" } });
    assert.equal(mk.status, 201, mk.text);
    await ctx.api("PUT", "/admin/agent-releases/2.2.0/artifact", { token: admin, raw: AGENT, headers: { "content-type": "application/octet-stream" } });
    assert.equal((await agentCall(ctx, pilot, "GET", "/agent/update")).json.version, "2.2.0");
    const rb = await control("rollback", { reason: "TEST bad release" }, "2.2.0");
    assert.equal(rb.status, 200, rb.text);
    assert.equal(rb.json.rollout.state, "rolled-back");
    const offer = await agentCall(ctx, pilot, "GET", "/agent/update");
    assert.equal(offer.json.version, "2.0.0");
    assert.equal(offer.json.rollout.reason, "rollback");
    assert.equal(verifyManifest({ manifest: offer.json.manifest, signature: offer.json.manifestSignature }, pilot.enrollment.serverSigningPublicKeyPem).valid, true);
  });
});
