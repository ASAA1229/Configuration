// Package ingestion metadata, Ed25519 manifest signing/verification (fail closed), artifact integrity checks and
// install/update/removal plan generation. Authenticode verification is the Windows agent's job; the manifest only
// records the expected publisher.
import { createHash } from "node:crypto";
import { Transform } from "node:stream";
import { validate } from "../../checks/lib/schema.mjs";
import { clone, signJson, verifyJson, toDate } from "./util.mjs";

export const INSTALLER_TYPES = ["msi", "exe", "msix", "zip"];

const DETECTION = {
  oneOf: [
    { type: "object", required: ["type", "key"], additionalProperties: false, properties: { type: { const: "registry" }, key: { type: "string", minLength: 1 }, value: { type: "string" }, equals: { type: "string" } } },
    { type: "object", required: ["type", "path", "minVersion"], additionalProperties: false, properties: { type: { const: "file-version" }, path: { type: "string", minLength: 1 }, minVersion: { type: "string", pattern: "^\\d+(\\.\\d+)*$" } } },
    { type: "object", required: ["type", "productCode"], additionalProperties: false, properties: { type: { const: "product-code" }, productCode: { type: "string", pattern: "^\\{[0-9A-Fa-f-]{36}\\}$" } } },
  ],
};

export const PACKAGE_SCHEMA = {
  type: "object",
  required: ["name", "version", "file", "size", "sha256", "installerType", "detection"],
  additionalProperties: false,
  properties: {
    id: { type: "string", minLength: 1 },
    name: { type: "string", minLength: 1 },
    version: { type: "string", pattern: "^\\d+(\\.\\d+)*$" },
    file: { type: "string", minLength: 1 },
    size: { type: "integer", minimum: 0 },
    sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
    installerType: { enum: INSTALLER_TYPES },
    silentInstallArgs: { type: "array", items: { type: "string" } },
    silentUninstallArgs: { type: "array", items: { type: "string" } },
    expectedPublisher: { type: "string" },
    detection: DETECTION,
  },
};

/**
 * Validates ingestion metadata and returns a normalised package record (id defaults to `name@version`).
 * @param {object} meta
 * @returns {{valid: boolean, errors: Array<{path:string,message:string}>, record?: object}}
 */
export function ingestPackage(meta) {
  const errors = validate(PACKAGE_SCHEMA, meta);
  if (errors.length) return { valid: false, errors };
  return { valid: true, errors: [], record: { ...clone(meta), id: meta.id ?? `${meta.name}@${meta.version}` } };
}

/**
 * Builds the unsigned manifest `{packageId, version, sha256, size, installerType, createdAt}` (+ expectedPublisher when known).
 * @param {object} record package record from ingestPackage @param {Date} [now]
 */
export function buildManifest(record, now) {
  const m = { packageId: record.id, version: record.version, sha256: record.sha256, size: record.size, installerType: record.installerType, createdAt: toDate(now).toISOString() };
  if (record.expectedPublisher) m.expectedPublisher = record.expectedPublisher;
  return m;
}

/**
 * Signs a manifest. The signature is base64 Ed25519 over canonical JSON of the manifest and is the value of the
 * `X-Package-Signature` header.
 * @param {object} manifest @param {string} privateKey PEM @returns {{manifest: object, signature: string, alg: "Ed25519"}}
 */
export function signManifest(manifest, privateKey) {
  return { manifest, signature: signJson(manifest, privateKey), alg: "Ed25519" };
}

const MANIFEST_FIELDS = ["packageId", "version", "sha256", "size", "installerType", "createdAt"];

/**
 * Verifies a signed manifest. Fails closed: missing fields, bad signature, wrong key or any error returns invalid.
 * @param {{manifest: object, signature: string}} signed @param {string} publicKey PEM
 * @returns {{valid: boolean, reason: string|null}}
 */
export function verifyManifest(signed, publicKey) {
  try {
    const m = signed?.manifest;
    if (!m || MANIFEST_FIELDS.some((f) => m[f] === undefined || m[f] === null)) return { valid: false, reason: "incomplete manifest" };
    if (!/^[a-f0-9]{64}$/.test(m.sha256) || !INSTALLER_TYPES.includes(m.installerType)) return { valid: false, reason: "malformed manifest" };
    return verifyJson(m, signed.signature, publicKey) ? { valid: true, reason: null } : { valid: false, reason: "signature mismatch" };
  } catch {
    return { valid: false, reason: "verification error" };
  }
}

/**
 * Hashes an artifact stream (or Buffer) without buffering it, and compares to the manifest size and sha256.
 * @param {AsyncIterable<Uint8Array>|Uint8Array} source @param {{sha256: string, size: number}} expected
 * @returns {Promise<{valid: boolean, sha256: string|null, size: number, reason: string|null}>}
 */
export async function verifyArtifact(source, expected) {
  try {
    const h = createHash("sha256");
    let size = 0;
    const chunks = source instanceof Uint8Array ? [source] : source;
    for await (const c of chunks) { h.update(c); size += c.length; }
    const sha = h.digest("hex");
    if (size !== expected.size) return { valid: false, sha256: sha, size, reason: "size mismatch" };
    if (sha !== expected.sha256) return { valid: false, sha256: sha, size, reason: "sha256 mismatch" };
    return { valid: true, sha256: sha, size, reason: null };
  } catch {
    return { valid: false, sha256: null, size: 0, reason: "read error" };
  }
}

/**
 * A pass-through Transform that verifies size and sha256 at end of stream and errors (fails closed) on mismatch.
 * Pipe a download through it before writing to disk; do not trust the output until the stream finishes without error.
 * @param {{sha256: string, size: number}} expected @returns {Transform}
 */
export function createIntegrityStream(expected) {
  const h = createHash("sha256");
  let size = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      size += chunk.length;
      if (size > expected.size) return cb(new Error("artifact larger than manifest size"));
      h.update(chunk);
      cb(null, chunk);
    },
    flush(cb) {
      if (size !== expected.size) return cb(new Error("size mismatch"));
      cb(h.digest("hex") === expected.sha256 ? null : new Error("sha256 mismatch"));
    },
  });
}

/**
 * Verifies a delivered package: headers `X-Package-Sha256` / `X-Package-Signature` against the signed manifest and
 * pinned public key, then the artifact stream.
 * @param {{sha256Header: string, signatureHeader: string, manifest: object, publicKey: string, source: AsyncIterable<Uint8Array>|Uint8Array}} d
 * @returns {Promise<{valid: boolean, reason: string|null}>}
 */
export async function verifyDelivery(d) {
  const m = verifyManifest({ manifest: d.manifest, signature: d.signatureHeader }, d.publicKey);
  if (!m.valid) return m;
  if (d.sha256Header !== d.manifest.sha256) return { valid: false, reason: "header sha256 does not match manifest" };
  const a = await verifyArtifact(d.source, d.manifest);
  return { valid: a.valid, reason: a.reason };
}

function installCommand(rec, file) {
  const args = rec.silentInstallArgs ?? [];
  switch (rec.installerType) {
    case "msi": return { exe: "msiexec.exe", args: ["/i", file, "/qn", "/norestart", ...args] };
    case "exe": return { exe: file, args };
    case "msix": return { exe: "powershell.exe", args: ["-NoProfile", "-Command", `Add-AppxPackage -Path '${file}'`] };
    default: return { exe: "powershell.exe", args: ["-NoProfile", "-Command", `Expand-Archive -Path '${file}' -DestinationPath '${args[0] ?? "."}' -Force`] };
  }
}
function removeCommand(rec) {
  const args = rec.silentUninstallArgs ?? [];
  if (rec.installerType === "msi" && rec.detection.type === "product-code") return { exe: "msiexec.exe", args: ["/x", rec.detection.productCode, "/qn", "/norestart", ...args] };
  if (rec.installerType === "msix") return { exe: "powershell.exe", args: ["-NoProfile", "-Command", `Get-AppxPackage -Name '${rec.name}' | Remove-AppxPackage`] };
  return { exe: rec.uninstallExe ?? rec.file, args };
}
const verifySteps = (rec, manifest) => [
  { op: "download", file: rec.file, headers: ["X-Package-Sha256", "X-Package-Signature"] },
  { op: "verify-manifest-signature", pinnedKey: "server-public-key" },
  { op: "verify-sha256", sha256: manifest.sha256, size: manifest.size },
  ...(manifest.expectedPublisher ? [{ op: "verify-authenticode", expectedPublisher: manifest.expectedPublisher }] : []),
];

/**
 * Install plan for the endpoint agent: ordered steps; the agent must abort on any failing verify step.
 * @param {object} record package record @param {{manifest: object}} signed signed manifest
 */
export function installPlan(record, signed) {
  return { action: "install", packageId: record.id, version: record.version, steps: [...verifySteps(record, signed.manifest), { op: "run", ...installCommand(record, record.file) }, { op: "detect", rule: record.detection }] };
}

/** Update plan from an installed package to a newer one (same verification, then install over the old version). */
export function updatePlan(fromRecord, toRecord, signed) {
  return { action: "update", packageId: toRecord.id, from: fromRecord.version, to: toRecord.version, steps: [{ op: "detect", rule: fromRecord.detection, expect: "installed" }, ...verifySteps(toRecord, signed.manifest), { op: "run", ...installCommand(toRecord, toRecord.file) }, { op: "detect", rule: toRecord.detection }] };
}

/** Removal plan: run the uninstall command, then confirm the detection rule no longer matches. */
export function removalPlan(record) {
  return { action: "remove", packageId: record.id, version: record.version, steps: [{ op: "run", ...removeCommand(record) }, { op: "detect", rule: record.detection, expect: "absent" }] };
}
