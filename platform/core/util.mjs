// Shared helpers for the core domain libraries. Standard library only, pure functions.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

/**
 * Canonical JSON: object keys sorted lexicographically, no whitespace. `undefined` members are dropped.
 * This is the byte form that is signed (Ed25519) for policy bundles, manifests and override tokens.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalize(value) {
  if (value === null || typeof value === "number" || typeof value === "boolean") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError("canonicalize: non-finite number");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonicalize(v))).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`canonicalize: unsupported type ${typeof value}`);
}

/** @param {string|Uint8Array} data @returns {string} lowercase hex SHA-256 */
export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

/** SHA-256 of the canonical JSON of a value. @param {unknown} value @returns {string} */
export function hashJson(value) {
  return sha256Hex(canonicalize(value));
}

/** Recursively freezes a value (immutability for stored versions). @template T @param {T} v @returns {T} */
export function deepFreeze(v) {
  if (v && typeof v === "object" && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v)) deepFreeze(v[k]);
  }
  return v;
}

/** Deep clone of plain JSON data. @template T @param {T} v @returns {T} */
export const clone = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));

/**
 * Compares dotted numeric versions ("10.0.19045" vs "10.0.22631"). Returns -1, 0 or 1.
 * @param {string} a @param {string} b @returns {number}
 */
export function compareVersions(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Generates an Ed25519 key pair (PEM). Callers keep the private key out of source control.
 * @returns {{publicKey: string, privateKey: string}}
 */
export function generateSigningKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { publicKey: publicKey.export({ type: "spki", format: "pem" }), privateKey: privateKey.export({ type: "pkcs8", format: "pem" }) };
}

/**
 * Signs the canonical JSON of `value` with an Ed25519 private key (PEM or KeyObject). Returns base64.
 * @param {unknown} value @param {string|import("node:crypto").KeyObject} privateKey @returns {string}
 */
export function signJson(value, privateKey) {
  const key = typeof privateKey === "string" ? createPrivateKey(privateKey) : privateKey;
  return cryptoSign(null, Buffer.from(canonicalize(value)), key).toString("base64");
}

/**
 * Verifies a base64 Ed25519 signature over canonical JSON. Fails closed: any error returns false.
 * @param {unknown} value @param {string} signature @param {string|import("node:crypto").KeyObject} publicKey @returns {boolean}
 */
export function verifyJson(value, signature, publicKey) {
  try {
    if (typeof signature !== "string" || !signature) return false;
    const key = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
    return cryptoVerify(null, Buffer.from(canonicalize(value)), key, Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

/** @param {Date|string|number|undefined} now @returns {Date} */
export const toDate = (now) => (now === undefined ? new Date() : new Date(now));
