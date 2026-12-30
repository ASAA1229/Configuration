// Encrypted backup archives (*.cfgbak). Node standard library only.
//
// The server holds only a PUBLIC key (BACKUP_PUBLIC_KEY), so a copy of the server or of the backups cannot open a
// backup. The private key stays with the owner, away from the server and away from the backups.
// Each archive has its own AES-256-GCM key: an ephemeral X25519 exchange with the public key, then HKDF-SHA256.
//
//   node deploy/oracle/backup-crypto.mjs keygen <private-key-file>      (on the owner's own machine, never on the server)
//       BACKUP_KEY_PASSPHRASE, when set, encrypts the private key file. Prints the public key for the server's .env.
//
// File: "CFGBAK1\n", u32 header length, header JSON, ciphertext, 16-byte tag. The bytes before the ciphertext are
// authenticated too. Plaintext: per file a u32 length, JSON { path, size } and the content; a zero length ends the list.
// The tag proves the archive is complete and unchanged for the holder of the private key. It does not prove who made
// it (anybody with the public key can make one), so restore only archives taken from your own backup location.
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from "node:crypto";
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MAGIC = Buffer.from("CFGBAK1\n");
const CHUNK = 1024 * 1024;
const TAG = 16;
const MAX_HEADER = 64 * 1024;

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const spki = (key) => key.export({ type: "spki", format: "der" });
const keyIdOf = (key) => createHash("sha256").update(spki(key)).digest("hex").slice(0, 16);

export function generateBackupKey({ passphrase = "" } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  return {
    publicKey: spki(publicKey).toString("base64"),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem", ...(passphrase ? { cipher: "aes-256-cbc", passphrase } : {}) }),
    keyId: keyIdOf(publicKey),
  };
}

export function loadBackupPublicKey(text) {
  let key;
  try { key = createPublicKey({ key: Buffer.from(String(text).trim(), "base64"), type: "spki", format: "der" }); } catch { /* reported below, without the value */ }
  if (key?.asymmetricKeyType !== "x25519") throw new Error("BACKUP_PUBLIC_KEY is not a backup public key (create one with: backup-crypto.mjs keygen)");
  return key;
}

export function loadBackupPrivateKey(pem, passphrase = process.env.BACKUP_KEY_PASSPHRASE || undefined) {
  let key;
  try { key = createPrivateKey({ key: pem, format: "pem", passphrase }); } catch { throw new Error("the backup private key could not be read (wrong file, or BACKUP_KEY_PASSPHRASE is missing or wrong)"); }
  if (key.asymmetricKeyType !== "x25519") throw new Error("that file is not a backup private key");
  return key;
}

const contentKey = (secret, ephemeralDer, recipientDer) => Buffer.from(hkdfSync("sha256", secret, Buffer.concat([ephemeralDer, recipientDer]), "asaa-configuration-backup-v1", 32));

function listFiles(dir, base = dir) {
  return readdirSync(dir).sort().flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? listFiles(full, base) : [{ full, path: relative(base, full).replace(/\\/g, "/") }];
  });
}

// writeSync may write only part of a buffer.
function writeAll(fd, buf) { for (let at = 0; at < buf.length;) at += writeSync(fd, buf, at, buf.length - at); }

function eachChunk(fd, length, fn) {
  const buf = Buffer.allocUnsafe(Math.min(CHUNK, Math.max(1, length)));
  for (let left = length; left > 0;) {
    const n = readSync(fd, buf, 0, Math.min(left, buf.length), null);
    if (n === 0) throw new Error("file ended early");
    fn(buf.subarray(0, n));
    left -= n;
  }
}

// Encrypts every file under `dir` into `file`, then reads the archive back and checks it before returning.
export function sealDirectory(dir, file, publicKey) {
  const ephemeral = generateKeyPairSync("x25519");
  const recipient = publicKey;
  const eph = spki(ephemeral.publicKey);
  const key = contentKey(diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient }), eph, spki(recipient));
  const iv = randomBytes(12);
  const header = Buffer.from(JSON.stringify({ schema: "asaa.configuration.encrypted-backup.v1", createdAt: new Date().toISOString(), keyId: keyIdOf(recipient), ephemeral: eph.toString("base64"), iv: iv.toString("base64") }));
  const prefix = Buffer.concat([MAGIC, u32(header.length), header]);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(prefix);
  const out = openSync(file, "wx", 0o600);
  try {
    writeAll(out, prefix);
    const put = (b) => { const c = cipher.update(b); writeAll(out, c); };
    for (const f of listFiles(dir)) {
      const fd = openSync(f.full, "r");
      try {
        const size = fstatSync(fd).size;
        const meta = Buffer.from(JSON.stringify({ path: f.path, size }));
        put(Buffer.concat([u32(meta.length), meta]));
        eachChunk(fd, size, put);
      } finally { closeSync(fd); }
    }
    put(u32(0));
    cipher.final();
    writeAll(out, cipher.getAuthTag());
  } finally { closeSync(out); }
  decryptStream(file, () => key, () => {});
  return { bytes: statSync(file).size, sha256: sha256File(file), keyId: keyIdOf(recipient) };
}

export function sha256File(file) {
  const hash = createHash("sha256");
  const fd = openSync(file, "r");
  try { eachChunk(fd, fstatSync(fd).size, (b) => hash.update(b)); } finally { closeSync(fd); }
  return hash.digest("hex");
}

function readHeader(fd) {
  const take = (n) => { const parts = []; eachChunk(fd, n, (b) => parts.push(Buffer.from(b))); return Buffer.concat(parts); };
  let start, len, header, raw;
  try {
    start = take(MAGIC.length + 4);
    len = start.readUInt32BE(MAGIC.length);
    if (!start.subarray(0, MAGIC.length).equals(MAGIC) || len > MAX_HEADER) throw new Error("bad start");
    raw = take(len);
    header = JSON.parse(raw.toString("utf8"));
  } catch { throw new Error("not a Configuration backup archive"); }
  return { header, prefix: Buffer.concat([start, raw]) };
}

function decryptStream(file, keyFor, onData) {
  const fd = openSync(file, "r");
  try {
    const { header, prefix } = readHeader(fd);
    const key = keyFor(header);
    const left = fstatSync(fd).size - prefix.length - TAG;
    if (left < 0) throw new Error("the backup archive is cut short");
    const d = createDecipheriv("aes-256-gcm", key, Buffer.from(header.iv, "base64"), { authTagLength: TAG });
    d.setAAD(prefix);
    eachChunk(fd, left, (b) => onData(d.update(b)));
    const tag = Buffer.alloc(TAG);
    readSync(fd, tag, 0, TAG, null);
    d.setAuthTag(tag);
    try { d.final(); } catch { throw new Error("the backup archive is damaged or was changed"); }
    return header;
  } finally { closeSync(fd); }
}

const safePath = (p) => typeof p === "string" && p !== "" && !/[\\:\0]/.test(p) && p.split("/").every((s) => s !== "" && s !== "." && s !== "..");

// Decrypts `file` into the new folder `dir`. When anything is wrong the folder is removed, so unauthenticated content
// is never left behind.
export function openArchive(file, dir, privateKey) {
  if (existsSync(dir)) throw new Error(`folder already exists: ${dir}`);
  const recipient = createPublicKey(privateKey);
  const keyFor = (h) => {
    if (h.keyId !== keyIdOf(recipient)) throw new Error(`wrong key: this backup needs the private key ${String(h.keyId).slice(0, 16)}, not ${keyIdOf(recipient)}`);
    const eph = Buffer.from(h.ephemeral, "base64");
    return contentKey(diffieHellman({ privateKey, publicKey: createPublicKey({ key: eph, type: "spki", format: "der" }) }), eph, spki(recipient));
  };
  let pending = Buffer.alloc(0), fd = null, left = 0, ended = false;
  const onData = (chunk) => {
    pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
    for (;;) {
      if (fd !== null) {
        const n = Math.min(left, pending.length);
        writeAll(fd, pending.subarray(0, n));
        pending = pending.subarray(n);
        left -= n;
        if (left > 0) return;
        closeSync(fd); fd = null;
      }
      if (ended || pending.length < 4) return;
      const len = pending.readUInt32BE(0);
      if (len === 0) { ended = true; pending = pending.subarray(4); return; }
      if (len > MAX_HEADER) throw new Error("the backup archive is damaged or was changed");
      if (pending.length < 4 + len) return;
      let meta;
      try { meta = JSON.parse(pending.subarray(4, 4 + len).toString("utf8")); } catch { throw new Error("the backup archive is damaged or was changed"); }
      if (!safePath(meta.path) || !Number.isSafeInteger(meta.size) || meta.size < 0) throw new Error("the backup archive has an unsafe file name");
      pending = pending.subarray(4 + len);
      const target = join(dir, ...meta.path.split("/"));
      mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
      fd = openSync(target, "wx", 0o600);
      left = meta.size;
    }
  };
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const header = decryptStream(file, keyFor, onData);
    if (!ended || pending.length || fd !== null) throw new Error("the backup archive is incomplete");
    return header;
  } catch (err) {
    if (fd !== null) { closeSync(fd); fd = null; }
    rmSync(dir, { recursive: true, force: true });
    throw err;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, file] = process.argv.slice(2);
  try {
    if (cmd !== "keygen" || !file) throw new Error("usage: backup-crypto.mjs keygen <private-key-file>");
    const passphrase = process.env.BACKUP_KEY_PASSPHRASE || "";
    const k = generateBackupKey({ passphrase });
    writeFileSync(file, k.privateKeyPem, { mode: 0o600, flag: "wx" });
    loadBackupPrivateKey(readFileSync(file, "utf8"), passphrase || undefined);
    console.log(`Private key written to ${resolve(file)}${passphrase ? " (protected by the passphrase)" : " (NOT protected by a passphrase: set BACKUP_KEY_PASSPHRASE to add one)"}.`);
    console.log("Keep it off the server and away from the backups, with a second copy. Without it no backup can be opened.");
    console.log(`Key id: ${k.keyId}\nPublic key for deploy/oracle/.env on the server (not a secret):\nBACKUP_PUBLIC_KEY=${k.publicKey}`);
  } catch (err) { console.error(`error: ${err.code === "EEXIST" ? "that file already exists; nothing was changed" : err.message}`); process.exitCode = 1; }
}
