// TEMPORARY / TEST DATA: synthetic fixtures; keys generated at test time.
import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createHash } from "node:crypto";
import * as core from "../../core/index.mjs";

const { createCatalog, ingestPackage, buildManifest, signManifest, verifyManifest, verifyArtifact, createIntegrityStream, verifyDelivery, installPlan, updatePlan, removalPlan, generateSigningKeyPair } = core;

const emp = { id: "e1", department: "finance", role: "analyst" };
const dev = { id: "d1", os: "windows", arch: "x64", osVersion: "10.0.22631" };

test("catalog lifecycle: draft -> approved -> deprecated -> retired, illegal jumps rejected", () => {
  const c = createCatalog();
  c.addApplication({ id: "teams", name: "Microsoft Teams", publisher: "Microsoft", category: "collab", license: "commercial", homepage: "https://example.invalid" });
  c.addVersion("teams", { version: "1.0" });
  assert.throws(() => c.transition("teams", "1.0", "retired", "admin"));
  assert.throws(() => c.transition("teams", "1.0", "deprecated", "admin"));
  c.transition("teams", "1.0", "approved", "admin");
  c.transition("teams", "1.0", "deprecated", "admin");
  c.transition("teams", "1.0", "retired", "admin");
  assert.throws(() => c.transition("teams", "1.0", "approved", "admin"));
  assert.equal(c.history("teams").length, 3);
  assert.throws(() => c.addApplication({ id: "teams", name: "x", publisher: "p", category: "c", license: "l" }));
  assert.throws(() => c.addApplication({ id: "z", name: "", publisher: "p", category: "c", license: "l" }));
});

test("catalogFor: availability rules, deny precedence, lifecycle and compatibility", () => {
  const c = createCatalog();
  const add = (id, availability, versions) => {
    c.addApplication({ id, name: id, publisher: "P", category: "c", license: "l", availability });
    for (const [v, state, compatibility] of versions) { c.addVersion(id, { version: v, compatibility }); if (state !== "draft") c.transition(id, v, "approved", "a"); if (state === "deprecated") c.transition(id, v, "deprecated", "a"); }
  };
  add("teams", [{ effect: "allow", departments: ["finance"] }], [["1.0", "approved"], ["2.0", "approved"], ["3.0", "draft"]]);
  add("hr-only", [{ effect: "allow", departments: ["hr"] }], [["1.0", "approved"]]);
  add("denied", [{ effect: "allow", all: true }, { effect: "deny", roles: ["analyst"] }], [["1.0", "approved"]]);
  add("norules", [], [["1.0", "approved"]]);
  add("old", [{ effect: "allow", all: true }], [["1.0", "deprecated"]]);
  add("arm", [{ effect: "allow", all: true }], [["1.0", "approved", { arch: ["arm64"] }]]);
  add("newos", [{ effect: "allow", all: true }], [["1.0", "approved", { os: ["windows"], minOsVersion: "11.0.0" }]]);
  add("byDevice", [{ effect: "allow", devices: ["d1"] }], [["1.0", "approved", { os: ["windows"], arch: ["x64"], minOsVersion: "10.0.19045" }]]);
  const list = c.catalogFor(emp, dev);
  assert.deepEqual(list.map((x) => [x.appId, x.version]), [["byDevice", "1.0"], ["teams", "2.0"]]);
  assert.deepEqual(c.catalogFor({ id: "x", department: "hr", role: "r" }, { ...dev, id: "d2", osVersion: "11.0.1" }).map((x) => x.appId), ["denied", "hr-only", "newos"]);
});

// ---- packages ----
const bytes = Buffer.from("TEST DATA installer bytes");
const meta = () => ({ name: "7zip", version: "24.1", file: "7z.msi", size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex"), installerType: "msi", silentInstallArgs: ["ALLUSERS=1"], detection: { type: "product-code", productCode: "{12345678-1234-1234-1234-123456789ABC}" }, expectedPublisher: "Igor Pavlov" });

test("ingestPackage validates metadata", () => {
  const r = ingestPackage(meta());
  assert.ok(r.valid);
  assert.equal(r.record.id, "7zip@24.1");
  assert.ok(!ingestPackage({ ...meta(), sha256: "abc" }).valid);
  assert.ok(!ingestPackage({ ...meta(), installerType: "dmg" }).valid);
  assert.ok(!ingestPackage({ ...meta(), detection: { type: "registry" } }).valid);
  assert.ok(ingestPackage({ ...meta(), detection: { type: "file-version", path: "C:\\a.exe", minVersion: "1.0" } }).valid);
  assert.ok(ingestPackage({ ...meta(), detection: { type: "registry", key: "HKLM\\Software\\X" } }).valid);
});

test("manifest signing: valid, tampered, wrong key, incomplete all handled (fail closed)", () => {
  const k = generateSigningKeyPair(), o = generateSigningKeyPair();
  const rec = ingestPackage(meta()).record;
  const m = buildManifest(rec, new Date("2026-01-01T00:00:00Z"));
  assert.deepEqual(Object.keys(m).sort(), ["createdAt", "expectedPublisher", "installerType", "packageId", "sha256", "size", "version"]);
  const s = signManifest(m, k.privateKey);
  assert.deepEqual(verifyManifest(s, k.publicKey), { valid: true, reason: null });
  assert.equal(verifyManifest(s, o.publicKey).valid, false);
  assert.equal(verifyManifest({ ...s, manifest: { ...m, sha256: "0".repeat(64) } }, k.publicKey).valid, false);
  assert.equal(verifyManifest({ ...s, manifest: { ...m, size: 1 } }, k.publicKey).valid, false);
  assert.equal(verifyManifest({ ...s, signature: "AAAA" }, k.publicKey).valid, false);
  assert.equal(verifyManifest({ manifest: { packageId: "x" }, signature: s.signature }, k.publicKey).valid, false);
  assert.equal(verifyManifest(undefined, k.publicKey).valid, false);
  assert.equal(verifyManifest(s, "not a key").valid, false);
});

test("artifact integrity: stream and buffer, tamper and size mismatch", async () => {
  const rec = ingestPackage(meta()).record;
  assert.ok((await verifyArtifact(Readable.from([bytes.subarray(0, 5), bytes.subarray(5)]), rec)).valid);
  assert.equal((await verifyArtifact(bytes, rec)).valid, true);
  const t = Buffer.from(bytes); t[0] ^= 1;
  assert.equal((await verifyArtifact(t, rec)).reason, "sha256 mismatch");
  assert.equal((await verifyArtifact(bytes.subarray(1), rec)).reason, "size mismatch");
  const sink = [];
  const collect = async function* (src) { for await (const c of src) sink.push(c); };
  await pipeline(Readable.from([bytes]), createIntegrityStream(rec), collect);
  assert.equal(Buffer.concat(sink).length, bytes.length);
  await assert.rejects(pipeline(Readable.from([t]), createIntegrityStream(rec), collect), /sha256 mismatch/);
  await assert.rejects(pipeline(Readable.from([Buffer.concat([bytes, bytes])]), createIntegrityStream(rec), collect), /larger/);
  await assert.rejects(pipeline(Readable.from([bytes.subarray(2)]), createIntegrityStream(rec), collect), /size mismatch/);
});

test("verifyDelivery checks headers, signature and artifact", async () => {
  const k = generateSigningKeyPair();
  const rec = ingestPackage(meta()).record;
  const s = signManifest(buildManifest(rec), k.privateKey);
  const d = { sha256Header: rec.sha256, signatureHeader: s.signature, manifest: s.manifest, publicKey: k.publicKey, source: bytes };
  assert.equal((await verifyDelivery(d)).valid, true);
  assert.equal((await verifyDelivery({ ...d, sha256Header: "0".repeat(64) })).valid, false);
  assert.equal((await verifyDelivery({ ...d, publicKey: generateSigningKeyPair().publicKey })).valid, false);
  assert.equal((await verifyDelivery({ ...d, source: Buffer.from("evil") })).valid, false);
});

test("install, update and removal plans", () => {
  const k = generateSigningKeyPair();
  const rec = ingestPackage(meta()).record;
  const rec2 = ingestPackage({ ...meta(), version: "25.0" }).record;
  const s = signManifest(buildManifest(rec), k.privateKey);
  const p = installPlan(rec, s);
  assert.deepEqual(p.steps.map((x) => x.op), ["download", "verify-manifest-signature", "verify-sha256", "verify-authenticode", "run", "detect"]);
  assert.deepEqual(p.steps[4].args.slice(0, 4), ["/i", "7z.msi", "/qn", "/norestart"]);
  const u = updatePlan(rec, rec2, signManifest(buildManifest(rec2), k.privateKey));
  assert.equal(u.steps[0].expect, "installed");
  assert.deepEqual([u.from, u.to], ["24.1", "25.0"]);
  const r = removalPlan(rec);
  assert.deepEqual(r.steps[0].args.slice(0, 2), ["/x", "{12345678-1234-1234-1234-123456789ABC}"]);
  assert.equal(r.steps[1].expect, "absent");
});
