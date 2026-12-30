// Pure MFA (TOTP) helpers for the portal Security page (unit tested).

// Groups a base32 key in blocks of four for manual entry: "JBSW Y3DP EHPK 3PXP".
export function groupSecret(secret) {
  return String(secret ?? "").replace(/[\s=-]/g, "").toUpperCase().replace(/(.{4})/g, "$1 ").trim();
}

// Accepts "123 456" or "123456"; returns the 6 digits or null.
export function normalizeTotp(input) {
  const v = String(input ?? "").replace(/\s+/g, "");
  return /^\d{6}$/.test(v) ? v : null;
}

// Accepts "abcde-fghij", "ABCDEFGHIJ" or with spaces; returns "ABCDE-FGHIJ" or null.
export function normalizeRecovery(input) {
  const v = String(input ?? "").replace(/[\s-]/g, "").toUpperCase();
  return /^[A-Z2-7]{10}$/.test(v) || /^[0-9A-F]{10}$/.test(v) ? `${v.slice(0, 5)}-${v.slice(5)}` : null;
}

// Only the otpauth scheme is ever offered as a link.
export const isOtpauthUri = (u) => /^otpauth:\/\/totp\/\S+$/.test(String(u ?? ""));

// What the Security page should offer for an /me/mfa status.
export function mfaStage(st) {
  if (st?.enrolled) return "enrolled";
  if (st?.pending) return "pending";
  return "none";
}
