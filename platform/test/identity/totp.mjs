// RFC 6238 TOTP and RFC 4226 HOTP, no dependencies. Used by the identity tests only.
import { createHmac } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  let bits = 0, value = 0; const out = [];
  for (const ch of text.replace(/=+$/, "").replace(/\s+/g, "").toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error("invalid base32 character");
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export function hotp(secret, counter, { digits = 6, algorithm = "sha1" } = {}) {
  const key = Buffer.isBuffer(secret) ? secret : Buffer.from(secret);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(algorithm, key).update(msg).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

// offsetSteps shifts the time window: 0 = current, -1 = previous period, +1 = next.
export function totp(secret, { nowMs = Date.now(), period = 30, digits = 6, algorithm = "sha1", offsetSteps = 0 } = {}) {
  const counter = Math.floor(nowMs / 1000 / period) + offsetSteps;
  return hotp(secret, counter, { digits, algorithm });
}
