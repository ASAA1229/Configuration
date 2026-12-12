// Emergency override: a signed, expiring token that forces policies to audit mode so a bad policy cannot lock
// everyone out. Signed with the server's Ed25519 key over canonical JSON, verified with the pinned public key.
import { randomUUID } from "node:crypto";
import { signJson, verifyJson, toDate } from "./util.mjs";

export const MAX_OVERRIDE_MS = 72 * 3600 * 1000;

/**
 * Creates a signed override token.
 * @param {{scope: "all"|"device", deviceId?: string, reason: string, issuedBy: string, ttlMs: number, now?: Date}} opts
 * @param {string} privateKey Ed25519 PEM
 * @returns {{payload: object, signature: string}}
 */
export function createOverrideToken(opts, privateKey) {
  if (!opts.reason?.trim()) throw new Error("override needs a reason");
  if (opts.scope === "device" && !opts.deviceId) throw new Error("device scope needs deviceId");
  if (!(opts.ttlMs > 0) || opts.ttlMs > MAX_OVERRIDE_MS) throw new Error("ttlMs must be between 1 and 72 hours");
  const issued = toDate(opts.now);
  const payload = { id: randomUUID(), scope: opts.scope, deviceId: opts.deviceId, reason: opts.reason, issuedBy: opts.issuedBy, issuedAt: issued.toISOString(), expiresAt: new Date(issued.getTime() + opts.ttlMs).toISOString() };
  return { payload, signature: signJson(payload, privateKey) };
}

/**
 * Verifies a token: signature, expiry (strictly before expiresAt), maximum lifetime, and scope. Fails closed.
 * @param {{payload: object, signature: string}} token
 * @param {string} publicKey
 * @param {{deviceId?: string, now?: Date}} [ctx]
 * @returns {{valid: boolean, reason: string|null, payload?: object}}
 */
export function verifyOverrideToken(token, publicKey, ctx = {}) {
  try {
    const p = token?.payload;
    if (!p || !verifyJson(p, token.signature, publicKey)) return { valid: false, reason: "bad signature" };
    const now = toDate(ctx.now).getTime();
    const issued = Date.parse(p.issuedAt), exp = Date.parse(p.expiresAt);
    if (!(exp > issued) || exp - issued > MAX_OVERRIDE_MS) return { valid: false, reason: "invalid lifetime" };
    if (now >= exp) return { valid: false, reason: "expired" };
    if (now < issued) return { valid: false, reason: "not yet valid" };
    if (p.scope === "device" && p.deviceId !== ctx.deviceId) return { valid: false, reason: "different device" };
    if (p.scope !== "device" && p.scope !== "all") return { valid: false, reason: "unknown scope" };
    return { valid: true, reason: null, payload: p };
  } catch {
    return { valid: false, reason: "malformed token" };
  }
}
