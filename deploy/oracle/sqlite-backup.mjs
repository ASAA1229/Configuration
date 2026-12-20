// Backup and restore of the Configuration server data inside the container (deploy/oracle). Standard library only.
//   node deploy/oracle/sqlite-backup.mjs backup  [--keep <n>]
//   node deploy/oracle/sqlite-backup.mjs list
//   node deploy/oracle/sqlite-backup.mjs restore <name> --yes      (server must be stopped: use restore.sh)
// Paths come from the container environment: DB_PATH, PACKAGE_STORE_DIR, SIGNING_KEY_PATH, BACKUP_DIR.
//
// A backup holds a consistent SQLite snapshot (VACUUM INTO, safe while the server runs), the package artifacts and the
// server signing key (it signs policies and packages, and the MFA secret encryption is derived from it: a database
// without its key cannot decrypt enrolled authenticators). Every backup is verified against its SHA-256 manifest.
import { cpSync, existsSync, mkdirSync, readdirSync, renameSync, rmSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createBackup, restoreBackup, timestamp, verifyBackup } from "../ops/backup-lib.mjs";

const NAME = /^\d{8}T\d{6}Z$/;

export function paths(env = process.env) {
  const data = env.DATA_DIR || "/data";
  return {
    db: env.DB_PATH || join(data, "configuration.db"),
    artifacts: env.PACKAGE_STORE_DIR || join(data, "packages"),
    key: env.SIGNING_KEY_PATH || join(data, "keys", "server-signing.pem"),
    backups: env.BACKUP_DIR || "/backups",
  };
}

export const listBackups = (dir) => (existsSync(dir) ? readdirSync(dir).filter((n) => NAME.test(n) && statSync(join(dir, n)).isDirectory()).sort() : []);

export function backup(p, { keep = 14 } = {}) {
  const { dir } = createBackup({ dbPath: p.db, artifactDir: p.artifacts, outDir: p.backups, extraFiles: [p.key] });
  const problems = verifyBackup(dir);
  if (problems.length) throw new Error(`backup verification failed: ${problems.join("; ")}`);
  const pruned = [];
  const all = listBackups(p.backups);
  if (keep > 0) for (const old of all.slice(0, Math.max(0, all.length - keep))) { rmSync(join(p.backups, old), { recursive: true, force: true }); pruned.push(old); }
  return { dir, pruned };
}

// Restores <name> over the live paths. Existing files are kept aside as <file>.pre-restore-<time>. The SQLite -wal and
// -shm files of the old database are moved aside too, so they are never replayed onto the restored file.
export function restore(p, name) {
  if (!NAME.test(String(name ?? ""))) throw new Error("backup name must look like 20261219T120000Z (see: list)");
  const dir = join(p.backups, name);
  if (!existsSync(dir)) throw new Error(`no such backup: ${name}`);
  const stamp = timestamp();
  const aside = [];
  for (const suffix of ["-wal", "-shm"]) {
    const f = p.db + suffix;
    if (existsSync(f)) { renameSync(f, `${f}.pre-restore-${stamp}`); aside.push(`${f}.pre-restore-${stamp}`); }
  }
  const result = restoreBackup({ backupDir: dir, dbPath: p.db, artifactDir: p.artifacts, force: true });
  aside.push(...result.keptAside);
  const savedKey = join(dir, "extra", basename(p.key));
  if (existsSync(savedKey)) {
    if (existsSync(p.key)) { renameSync(p.key, `${p.key}.pre-restore-${stamp}`); aside.push(`${p.key}.pre-restore-${stamp}`); }
    mkdirSync(dirname(p.key), { recursive: true });
    cpSync(savedKey, p.key);
  }
  return { restored: name, keptAside: aside };
}

async function main(argv) {
  const [cmd, ...rest] = argv;
  const p = paths();
  if (cmd === "backup") {
    const i = rest.indexOf("--keep");
    const keep = i >= 0 ? Number(rest[i + 1]) : 14;
    if (!Number.isInteger(keep) || keep < 0) throw new Error("--keep must be a whole number");
    const r = backup(p, { keep });
    console.log(`backup written and verified: ${basename(r.dir)}${r.pruned.length ? ` (pruned ${r.pruned.join(", ")})` : ""}`);
  } else if (cmd === "list") {
    for (const n of listBackups(p.backups)) console.log(n);
  } else if (cmd === "restore") {
    if (!rest.includes("--yes")) throw new Error("restore replaces the live database: stop the server and pass --yes (restore.sh does both)");
    const r = restore(p, rest.find((a) => !a.startsWith("--")));
    console.log(`restored ${r.restored}; kept aside: ${r.keptAside.length ? r.keptAside.join(", ") : "nothing"}`);
  } else {
    console.error("usage: sqlite-backup.mjs backup [--keep n] | list | restore <name> --yes");
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => { console.error(`error: ${err.message}`); process.exitCode = 1; });
}
