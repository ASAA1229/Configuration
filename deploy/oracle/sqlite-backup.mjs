// Backup and restore of the Configuration server data inside the container (deploy/oracle). Standard library only.
//   node deploy/oracle/sqlite-backup.mjs backup  [--keep <n>]
//   node deploy/oracle/sqlite-backup.mjs list | latest
//   node deploy/oracle/sqlite-backup.mjs check                     exit code 1 when the backups need attention
//   node deploy/oracle/sqlite-backup.mjs mark-copied <name> <sha256>   (pull-backup.sh, after a copy left the server)
//   node deploy/oracle/sqlite-backup.mjs restore <name> --yes [--key-stdin]   (server must be stopped: use restore.sh)
//   node deploy/oracle/sqlite-backup.mjs restore-test <file or folder> [--key-file <file>] [--log <file>]
//       restores into a temporary folder and checks it; never touches live data; runs on any machine with this repository
// Paths come from the container environment: DB_PATH, PACKAGE_STORE_DIR, SIGNING_KEY_PATH, SIGNING_NEXT_KEY_PATH, BACKUP_DIR.
//
// A backup holds a consistent SQLite snapshot (VACUUM INTO, safe while the server runs; the audit log is in it), the
// package artifacts and the server signing keys (they sign policies and packages, and the MFA secret encryption is
// derived from the first: a database without its key cannot decrypt enrolled authenticators). Every backup is verified
// against its SHA-256 manifest.
//
// With BACKUP_PUBLIC_KEY set the backup is one encrypted file, <time>.cfgbak (backup-crypto.mjs); the private key is
// never on the server. Without it the backup is a plain folder, as before: it is reported as not encrypted and is
// never sent off the server. BACKUP_UPLOAD_URL (a secret, write-only address) sends each encrypted backup off the
// server with an HTTP PUT. The outcome of every run goes to <BACKUP_DIR>/status.json, which the server reports.
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, openAsBlob, readFileSync, readdirSync, renameSync, rmSync, statSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createBackup, integrityCheck, restoreBackup, timestamp, verifyBackup } from "../ops/backup-lib.mjs";
import { loadBackupPrivateKey, loadBackupPublicKey, openArchive, sealDirectory, sha256File } from "./backup-crypto.mjs";
import { createAudit } from "../../platform/server/audit.mjs";
import { loadConfig } from "../../platform/server/config.mjs";
import { openDb, schemaVersion } from "../../platform/server/db.mjs";
import { backupHealth, readBackupStatus, writeBackupStatus } from "../../platform/server/backup-status.mjs";

const NAME = /^\d{8}T\d{6}Z(\.cfgbak)?$/;
const ARCHIVE = ".cfgbak";
const STAGING = ".staging-"; // plain copy that exists only while an archive is written or opened

export function paths(env = process.env) {
  const data = env.DATA_DIR || "/data";
  return {
    db: env.DB_PATH || join(data, "configuration.db"),
    artifacts: env.PACKAGE_STORE_DIR || join(data, "packages"),
    key: env.SIGNING_KEY_PATH || join(data, "keys", "server-signing.pem"),
    nextKey: env.SIGNING_NEXT_KEY_PATH || "",
    backups: env.BACKUP_DIR || "/backups",
  };
}

export const listBackups = (dir) => (existsSync(dir) ? readdirSync(dir).filter((n) => NAME.test(n) && statSync(join(dir, n)).isDirectory() !== n.endsWith(ARCHIVE)).sort() : []);

const clearStaging = (dir) => { if (existsSync(dir)) for (const n of readdirSync(dir)) if (n.startsWith(STAGING)) rmSync(join(dir, n), { recursive: true, force: true }); };

// Writes one verified backup, then removes the oldest beyond `keep`. Returns { name, dir (file or folder), pruned, encrypted }.
export function backup(p, { keep = 14, publicKey = "" } = {}) {
  const recipient = publicKey ? loadBackupPublicKey(publicKey) : null;
  const stamp = timestamp();
  const extraFiles = [p.key, p.nextKey].filter(Boolean);
  let target, sealed = null;
  if (recipient) {
    target = join(p.backups, stamp + ARCHIVE);
    if (existsSync(target)) throw new Error(`backup already exists: ${basename(target)}`);
    clearStaging(p.backups);
    try {
      const { dir } = createBackup({ dbPath: p.db, artifactDir: p.artifacts, outDir: p.backups, extraFiles, label: STAGING + stamp });
      assertVerified(dir);
      const partial = join(p.backups, `${STAGING}${stamp}${ARCHIVE}`);
      sealed = sealDirectory(dir, partial, recipient);
      renameSync(partial, target);
    } finally { clearStaging(p.backups); }
  } else {
    target = createBackup({ dbPath: p.db, artifactDir: p.artifacts, outDir: p.backups, extraFiles, label: stamp }).dir;
    assertVerified(target);
  }
  const pruned = [];
  const all = listBackups(p.backups);
  if (keep > 0) for (const old of all.slice(0, Math.max(0, all.length - keep))) { rmSync(join(p.backups, old), { recursive: true, force: true }); pruned.push(old); }
  return { name: basename(target), dir: target, pruned, encrypted: Boolean(sealed), ...(sealed ?? {}) };
}

function assertVerified(dir) {
  const problems = verifyBackup(dir);
  if (problems.length) throw new Error(`backup verification failed: ${problems.join("; ")}`);
}

// Sends one encrypted backup off the server. The address is a secret: it never appears in an error or a log.
export async function upload(file, url, { fetchImpl = fetch } = {}) {
  if (!file.endsWith(ARCHIVE)) throw new Error("only an encrypted backup may leave the server: set BACKUP_PUBLIC_KEY");
  let target;
  try { target = new URL(url); } catch { throw new Error("BACKUP_UPLOAD_URL is not a valid address"); }
  if (target.protocol !== "https:" && target.hostname !== "127.0.0.1") throw new Error("BACKUP_UPLOAD_URL must use https");
  target.pathname = `${target.pathname.replace(/\/$/, "")}/${basename(file)}`;
  let res;
  try { res = await fetchImpl(target, { method: "PUT", body: await openAsBlob(file), redirect: "error", signal: AbortSignal.timeout(30 * 60_000) }); } catch (err) { throw new Error(`the copy off the server failed: ${err.cause?.code ?? err.name}`); }
  await res.body?.cancel();
  if (!res.ok) throw new Error(`the copy off the server failed with HTTP ${res.status}`);
}

// The daily run: back up, record the outcome, send the copy off the server. A failure is recorded before it is thrown.
export async function runBackup(p, { keep, publicKey = "", uploadUrl = "", fetchImpl, now = () => new Date() } = {}) {
  const at = now().toISOString();
  let r;
  try { r = backup(p, { keep, publicKey }); } catch (err) {
    writeBackupStatus(p.backups, { lastAttemptAt: at, lastError: err.message });
    throw err;
  }
  writeBackupStatus(p.backups, { lastAttemptAt: at, lastError: null, lastSuccessAt: at, name: r.name, encrypted: r.encrypted, bytes: r.bytes ?? null, sha256: r.sha256 ?? null });
  if (!uploadUrl) return { ...r, uploaded: false };
  try { await upload(r.dir, uploadUrl, { fetchImpl }); } catch (err) {
    writeBackupStatus(p.backups, { offsiteError: err.message });
    throw err;
  }
  writeBackupStatus(p.backups, { offsiteAt: now().toISOString(), offsiteName: r.name, offsiteError: null });
  return { ...r, uploaded: true };
}

// Records that a copy made by somebody else (pull-backup.sh) arrived complete.
export function markCopied(p, name, sha256, { now = () => new Date() } = {}) {
  if (!NAME.test(String(name ?? "")) || !name.endsWith(ARCHIVE)) throw new Error("only an encrypted backup can be marked as copied");
  if (sha256File(join(p.backups, name)) !== String(sha256).toLowerCase()) throw new Error("the copy does not match the backup on the server");
  writeBackupStatus(p.backups, { offsiteAt: now().toISOString(), offsiteName: name, offsiteError: null });
}

// Calls fn with the plain folder of a backup: the backup itself, or a decrypted copy under `scratch` that is removed after.
function withOpened(path, scratch, privateKey, fn) {
  if (!path.endsWith(ARCHIVE)) return fn(path);
  if (!privateKey) throw new Error("this backup is encrypted: the backup private key is needed");
  const dir = join(scratch, `${STAGING}open-${timestamp()}`);
  try { openArchive(path, dir, privateKey); mkdirSync(join(dir, "artifacts"), { recursive: true }); return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

// Restores a backup into a temporary folder and checks what a real restore depends on. Never touches live data.
export function restoreTest(path, { privateKey = null } = {}) {
  const scratch = mkdtempSync(join(tmpdir(), "cfg-restore-test-"));
  try {
    return withOpened(resolve(path), scratch, privateKey, (dir) => {
      const dbPath = join(scratch, "restored", "configuration.db");
      const artifactDir = join(scratch, "restored", "packages");
      restoreBackup({ backupDir: dir, dbPath, artifactDir }); // verifies the manifest first
      if (!existsSync(dbPath) || integrityCheck(dbPath) !== "ok") throw new Error("the restored database failed its integrity check");
      const extra = join(dir, "extra");
      const keys = existsSync(extra) ? readdirSync(extra) : [];
      if (!keys.length) throw new Error("the backup has no signing key");
      for (const k of keys) if (createPrivateKey(readFileSync(join(extra, k))).asymmetricKeyType !== "ed25519") throw new Error("a signing key in the backup is not usable");
      const db = openDb(dbPath);
      try {
        const audit = createAudit(db).verify();
        if (!audit.ok) throw new Error(`the restored audit log is not intact: ${audit.reason}`);
        return { ok: true, at: new Date().toISOString(), backup: basename(path), encrypted: path.endsWith(ARCHIVE), schemaVersion: schemaVersion(db), auditEntries: audit.count, signingKeys: keys.length };
      } finally { db.close(); }
    });
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}

// Restores <name> over the live paths. Existing files are kept aside as <file>.pre-restore-<time>. The SQLite -wal and
// -shm files of the old database are moved aside too, so they are never replayed onto the restored file.
export function restore(p, name, { privateKey = null } = {}) {
  if (!NAME.test(String(name ?? ""))) throw new Error("backup name must look like 20261219T120000Z (see: list)");
  const source = join(p.backups, name);
  if (!existsSync(source)) throw new Error(`no such backup: ${name}`);
  return withOpened(source, p.backups, privateKey, (dir) => restoreFolder(p, name, dir));
}

function restoreFolder(p, name, dir) {
  const problems = verifyBackup(dir); // before anything live is moved
  if (problems.length) throw new Error(`backup failed verification: ${problems.join("; ")}`);
  const stamp = timestamp();
  const aside = [];
  for (const suffix of ["-wal", "-shm"]) {
    const f = p.db + suffix;
    if (existsSync(f)) { renameSync(f, `${f}.pre-restore-${stamp}`); aside.push(`${f}.pre-restore-${stamp}`); }
  }
  const result = restoreBackup({ backupDir: dir, dbPath: p.db, artifactDir: p.artifacts, force: true });
  aside.push(...result.keptAside);
  for (const key of [p.key, p.nextKey].filter(Boolean)) {
    const saved = join(dir, "extra", basename(key));
    if (!existsSync(saved)) continue;
    if (existsSync(key)) { renameSync(key, `${key}.pre-restore-${stamp}`); aside.push(`${key}.pre-restore-${stamp}`); }
    mkdirSync(dirname(key), { recursive: true, mode: 0o700 });
    cpSync(saved, key);
  }
  return { restored: name, keptAside: aside };
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  const p = paths();
  const opt = (name) => { const i = rest.indexOf(name); return i >= 0 ? rest[i + 1] : undefined; };
  if (cmd === "backup") {
    const keep = rest.includes("--keep") ? Number(opt("--keep")) : 14;
    if (!Number.isInteger(keep) || keep < 0) throw new Error("--keep must be a whole number");
    const r = await runBackup(p, { keep, publicKey: process.env.BACKUP_PUBLIC_KEY, uploadUrl: process.env.BACKUP_UPLOAD_URL });
    console.log(`backup written and verified: ${r.name}${r.pruned.length ? ` (pruned ${r.pruned.join(", ")})` : ""}`);
    if (r.uploaded) console.log("copied off the server");
    if (!r.encrypted) console.error("WARNING: this backup is NOT encrypted and stays on this server only. Set BACKUP_PUBLIC_KEY (docs/deploy/PRODUCTION_SAFETY.md).");
  } else if (cmd === "list") {
    for (const n of listBackups(p.backups)) console.log(n);
  } else if (cmd === "latest") {
    const name = listBackups(p.backups).filter((n) => n.endsWith(ARCHIVE)).pop();
    if (!name) throw new Error("there is no encrypted backup yet");
    console.log(`${name} ${sha256File(join(p.backups, name))}`);
  } else if (cmd === "mark-copied") {
    markCopied(p, rest[0], rest[1]);
    console.log(`recorded: ${rest[0]} was copied off the server`);
  } else if (cmd === "check") {
    const h = backupHealth(readBackupStatus(p.backups), { maxAgeHours: loadConfig().backupMaxAgeHours || 26 });
    console.log(JSON.stringify(h));
    if (!h.ok) process.exitCode = 1;
  } else if (cmd === "restore") {
    if (!rest.includes("--yes")) throw new Error("restore replaces the live database: stop the server and pass --yes (restore.sh does both)");
    const privateKey = rest.includes("--key-stdin") ? loadBackupPrivateKey(readFileSync(0, "utf8")) : null;
    const r = restore(p, rest.find((a) => !a.startsWith("--")), { privateKey });
    console.log(`restored ${r.restored}; kept aside: ${r.keptAside.length ? r.keptAside.join(", ") : "nothing"}`);
  } else if (cmd === "restore-test" && rest[0]) {
    const log = (o) => { const line = JSON.stringify(o); console.log(line); if (opt("--log")) appendFileSync(opt("--log"), line + "\n"); };
    try {
      log(restoreTest(rest[0], { privateKey: opt("--key-file") ? loadBackupPrivateKey(readFileSync(opt("--key-file"), "utf8")) : null }));
    } catch (err) { log({ ok: false, at: new Date().toISOString(), backup: basename(rest[0]), error: err.message }); process.exitCode = 1; }
  } else {
    console.error("usage: sqlite-backup.mjs backup [--keep n] | list | latest | check | mark-copied <name> <sha256> | restore <name> --yes [--key-stdin] | restore-test <file> [--key-file f] [--log f]");
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => { console.error(`error: ${err.message}`); process.exitCode = 1; });
}
