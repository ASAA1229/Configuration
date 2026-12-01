// Server signing-key roll-over (CFG-O05). Agents pin ONE server Ed25519 public key at enrollment. To change it without
// re-enrolling devices the backend publishes a signed key set:
//   { current: {keyId, publicKeyPem}, next: {keyId, publicKeyPem, activatesAt} | null, issuedAt, signature, signatureAlg, signerKeyId }
// The signature covers canonical {current, next, issuedAt} and is made by the key that is active at issue time. An agent accepts a
// `next` key only from a key set verified with a key it already trusts (the pinned one), and trusts `next` from its activation time on.
//
// Files: SIGNING_KEY_PATH is the ROOT key (never deleted: the platform's MFA secret encryption is derived from it, and its public key
// verifies manifests it signed before the roll-over). SIGNING_NEXT_KEY_PATH + SIGNING_NEXT_ACTIVATES_AT (ISO 8601) schedule the new key.
// From the activation time the server signs everything with the new key; stored package manifests signed by the root key are
// re-signed lazily with the active key when they are next served.
import { existsSync, readFileSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { canonicalJson, loadOrCreateSigningKey, publicKeyId, signEd25519 } from "./crypto.mjs";

function loadExisting(path) {
  const privateKey = createPrivateKey(readFileSync(path));
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("next server signing key must be Ed25519");
  const publicKey = createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  return { privateKey, publicKey, publicKeyPem, keyId: publicKeyId(publicKeyPem) };
}

export function createSigningKeys({ path, nextPath = "", nextActivatesAt = "", now = () => new Date(), log } = {}) {
  const root = loadOrCreateSigningKey(path, { log });
  let next = null;
  if (nextPath) {
    if (!existsSync(nextPath)) throw new Error(`SIGNING_NEXT_KEY_PATH does not exist: ${nextPath}`);
    const at = Date.parse(nextActivatesAt);
    if (!Number.isFinite(at)) throw new Error("SIGNING_NEXT_ACTIVATES_AT must be an ISO 8601 time when SIGNING_NEXT_KEY_PATH is set");
    next = { ...loadExisting(nextPath), activatesAtMs: at, activatesAt: new Date(at).toISOString() };
    if (next.keyId === root.keyId) throw new Error("the next signing key must differ from the current key");
  }
  const activated = () => Boolean(next) && now().getTime() >= next.activatesAtMs;
  const active = () => (activated() ? next : root);
  const pub = (k) => ({ keyId: k.keyId, publicKeyPem: k.publicKeyPem });

  return {
    generated: root.generated,
    // Everything that signs or verifies "as the server" reads these at call time, so the switch happens without a restart.
    get privateKey() { return active().privateKey; },
    get publicKey() { return active().publicKey; },
    get publicKeyPem() { return active().publicKeyPem; },
    get keyId() { return active().keyId; },
    // MFA secret protection stays on the root key for the life of the deployment.
    root,
    get rolloverScheduled() { return Boolean(next); },
    get activated() { return activated(); },
    // Public keys that may legitimately have signed stored data: the active key and the root key.
    verificationKeys() { return activated() ? [next.publicKey, root.publicKey] : [root.publicKey]; },
    isActive(publicKey) { return publicKey === active().publicKey; },
    keySet() {
      const a = active();
      const body = { current: pub(a), next: !activated() && next ? { ...pub(next), activatesAt: next.activatesAt } : null, issuedAt: now().toISOString() };
      return { ...body, signature: signEd25519(a.privateKey, canonicalJson(body)), signatureAlg: "Ed25519", signerKeyId: a.keyId };
    },
  };
}
