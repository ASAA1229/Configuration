// Generates the platform's local signing key pair (Ed25519) for signing agent policies and manifests. The private key is
// written to <data>/keys/server-signing.pem (owner-only where the OS supports it) and never printed; only the public key
// path and a SHA-256 fingerprint are shown. Existing keys are never overwritten (use --rotate to keep the old pair aside).
//   node deploy/ops/gen-keys.mjs [--dir <folder>] [--rotate]
import { createHash, generateKeyPairSync } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DATA, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const dir = args.dir ?? join(DATA, "keys");
mkdirSync(dir, { recursive: true });
const priv = join(dir, "server-signing.pem"), pub = join(dir, "server-signing.pub.pem");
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
