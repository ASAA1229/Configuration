// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 second step: the Google Authenticator profile) and RFC 4648 base32.

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = text.replace(/=+$/, "").replace(/\s+/g, "").toUpperCase();
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error("invalid base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export const generateSecret = (bytes = 20) => randomBytes(bytes);

export function hotp(secret, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac("sha1", secret).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const code = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(code % 10 ** digits).padStart(digits, "0");
}

export const totp = (secret, timeMs, { step = 30, digits = 6 } = {}) => hotp(secret, Math.floor(timeMs / 1000 / step), digits);

// Returns the matched counter (so callers can refuse replays) or null. Accepts +-window steps of clock drift.
export function verifyTotp(secret, code, timeMs, { step = 30, digits = 6, window = 1, minCounter = 0 } = {}) {
  if (typeof code !== "string" || !/^\d+$/.test(code) || code.length !== digits) return null;
  const center = Math.floor(timeMs / 1000 / step);
  let hit = null;
  for (let c = center - window; c <= center + window; c++) {
    if (c <= minCounter) continue;
    if (timingSafeEqual(Buffer.from(hotp(secret, c, digits)), Buffer.from(code)) && hit === null) hit = c;
  }
  return hit;
}

export const otpauthUri = ({ issuer, account, secretBase32 }) =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
