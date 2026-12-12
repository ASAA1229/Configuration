// Generates the platform's local signing key pair (Ed25519) for signing agent policies and manifests. The private key is
// written to <data>/keys/server-signing.pem (owner-only where the OS supports it) and never printed; only the public key
// path and a SHA-256 fingerprint are shown. Existing keys are never overwritten (use --rotate to keep the old pair aside).
//   node deploy/ops/gen-keys.mjs [--dir <folder>] [--rotate]
//   node deploy/ops/gen-keys.mjs --next --at <ISO time> [--dir <folder>]   schedule a roll-over WITHOUT re-enrolling devices: creates
//     server-signing.next.pem next to the current key and prints the two environment variables (SIGNING_NEXT_KEY_PATH,
//     SIGNING_NEXT_ACTIVATES_AT). Agents learn the new key from the signed key set (GET /api/v1/agent/keys) and trust it from the
//     activation time. Keep the activation at least 7 days out so every device syncs once before it. Keep the ORIGINAL key file in
//     place (SIGNING_KEY_PATH): MFA secrets and older package manifests depend on it.
import { createHash, generateKeyPairSync } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DATA, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const dir = args.dir ?? join(DATA, "keys");
mkdirSync(dir, { recursive: true });
const priv = join(dir, "server-signing.pem"), pub = join(dir, "server-signing.pub.pem");
if (args.next) {
  const at = Date.parse(args.at ?? "");
  if (!Number.isFinite(at) || at < Date.now()) { console.error("--next needs --at <future ISO 8601 time>"); process.exit(2); }
  const nextPriv = join(dir, "server-signing.next.pem"), nextPub = join(dir, "server-signing.next.pub.pem");
  if (existsSync(nextPriv)) { console.error(`${nextPriv} already exists; refusing to overwrite a scheduled key`); process.exit(1); }
  const kp = generateKeyPairSync("ed25519");
  writeFileSync(nextPriv, kp.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(nextPub, kp.publicKey.export({ type: "spki", format: "pem" }));
  try { chmodSync(nextPriv, 0o600); } catch { /* not supported on this file system */ }
  console.log(`next signing key created: ${nextPriv}`);
  console.log(`public key fingerprint (sha256): ${createHash("sha256").update(kp.publicKey.export({ type: "spki", format: "der" })).digest("hex")}`);
  console.log(`set SIGNING_NEXT_KEY_PATH=${nextPriv}`);
  console.log(`set SIGNING_NEXT_ACTIVATES_AT=${new Date(at).toISOString()}`);
  process.exit(0);
}
if (existsSync(priv)) {
  if (!args.rotate) { console.log(`signing key already exists in ${dir}; not overwritten (use --rotate to replace).`); process.exit(0); }
  const stamp = new Date().toISOString().replace(/[-:.]/g, "");
  renameSync(priv, `${priv}.${stamp}.old`);
  if (existsSync(pub)) renameSync(pub, `${pub}.${stamp}.old`);
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
writeFileSync(priv, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
writeFileSync(pub, publicKey.export({ type: "spki", format: "pem" }));
try { chmodSync(priv, 0o600); } catch { /* not supported on this file system */ }
const der = publicKey.export({ type: "spki", format: "der" });
console.log(`signing key pair created in ${dir}`);
console.log(`public key fingerprint (sha256): ${createHash("sha256").update(der).digest("hex")}`);
