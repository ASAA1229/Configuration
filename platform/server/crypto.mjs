// Cryptographic primitives (node:crypto only). platform/server/core-adapter.mjs decides whether platform/core
// implementations replace the ones used for bundles and packages; device-request verification stays here.

import { createHash, createPrivateKey, createPublicKey, createVerify, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");
export const randomToken = (bytes = 32) => randomBytes(bytes).toString("base64url");

// Deterministic JSON: object keys sorted recursively, no whitespace.
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    if (value === undefined || typeof value === "function") throw new TypeError("value is not canonicalizable");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function publicKeyId(publicKeyPem) {
  return sha256Hex(createPublicKey(publicKeyPem).export({ type: "spki", format: "der" })).slice(0, 16);
}

// Loads the Ed25519 server signing key, generating a development key on first run when the file does not exist.
export function loadOrCreateSigningKey(path, { log } = {}) {
  let generated = false;
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const { privateKey } = generateKeyPairSync("ed25519");
    writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    try { chmodSync(path, 0o600); } catch { /* not supported on every platform */ }
    generated = true;
    log?.warn?.("server signing key generated (development); provision a managed key for production", { path });
  }
  const privateKey = createPrivateKey(readFileSync(path));
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("server signing key must be Ed25519");
  const publicKey = createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  return { privateKey, publicKey, publicKeyPem, keyId: publicKeyId(publicKeyPem), generated };
}

export function signEd25519(privateKey, data) {
  return sign(null, Buffer.from(data), privateKey).toString("base64");
}

export function verifyEd25519(publicKey, data, signatureB64) {
  try {
    return verify(null, Buffer.from(data), publicKey, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

// Device public keys must be ECDSA P-256 SPKI.
export function parseDevicePublicKey(pem) {
  let key;
  try {
    key = createPublicKey(pem);
  } catch {
    return null;
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return null;
  return key.export({ type: "spki", format: "pem" });
}

// Accepts both IEEE P1363 (r||s, what .NET ECDsa produces) and ASN.1 DER signatures.
export function verifyEcdsaP256(publicKeyPem, data, signatureB64) {
  let sig;
  try {
    sig = Buffer.from(signatureB64, "base64");
  } catch {
    return false;
  }
  if (sig.length === 0) return false;
  const key = createPublicKey(publicKeyPem);
  for (const dsaEncoding of ["ieee-p1363", "der"]) {
    try {
      if (verify("sha256", Buffer.from(data), { key, dsaEncoding }, sig)) return true;
    } catch { /* try next encoding */ }
  }
  return false;
}

export function verifyRs256(signingInput, signature, publicKey) {
  const v = createVerify("RSA-SHA256");
  v.update(signingInput);
  return v.verify(publicKey, signature);
}

// Message signed by the agent for every request.
export const deviceSigningString = ({ method, path, timestamp, nonce, body }) => `${method}\n${path}\n${timestamp}\n${nonce}\n${sha256Hex(body)}`;

// Signed payloads carry integers only: the Node and .NET canonicalizers can format floats differently.
// Any non-integer number is encoded as a string.
export function intsOnly(value) {
  if (typeof value === "number") return Number.isInteger(value) ? value : String(value);
  if (Array.isArray(value)) return value.map(intsOnly);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).map(([k, v]) => [k, intsOnly(v)]));
  return value;
}
