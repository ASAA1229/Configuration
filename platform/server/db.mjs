// SQLite access (node:sqlite), versioned migrations, backup and restore.

import { DatabaseSync } from "node:sqlite";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { MIGRATIONS_DIR } from "./config.mjs";
import { sha256Hex } from "./crypto.mjs";

export function openDb(path) {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  if (path !== ":memory:") db.exec("PRAGMA journal_mode = WAL;");
  db._txDepth = 0;
  return db;
}

const norm = (params) => params.map((p) => (p === undefined ? null : typeof p === "boolean" ? (p ? 1 : 0) : p));
export const one = (db, sql, ...params) => db.prepare(sql).get(...norm(params)) ?? null;
export const all = (db, sql, ...params) => db.prepare(sql).all(...norm(params));
export const run = (db, sql, ...params) => db.prepare(sql).run(...norm(params));

// Atomic block; nested calls use savepoints. Exceptions roll back and propagate.
export function tx(db, fn) {
  const depth = db._txDepth ?? 0;
  const name = `sp${depth}`;
  db.exec(depth === 0 ? "BEGIN IMMEDIATE" : `SAVEPOINT ${name}`);
  db._txDepth = depth + 1;
  try {
    const result = fn();
    db._txDepth = depth;
    db.exec(depth === 0 ? "COMMIT" : `RELEASE ${name}`);
    return result;
  } catch (err) {
    db._txDepth = depth;
    try { db.exec(depth === 0 ? "ROLLBACK" : `ROLLBACK TO ${name}; RELEASE ${name}`); } catch { /* connection already reset */ }
    throw err;
  }
}

export function listMigrationFiles(dir = MIGRATIONS_DIR) {
  return readdirSync(dir)
    .filter((f) => /^\d{3,}_[a-z0-9_]+\.sql$/.test(f))
    .sort()
    .map((file) => ({ version: Number.parseInt(file, 10), name: file, sql: readFileSync(join(dir, file), "utf8") }));
}

// Migration checksums ignore line endings: a Windows checkout (core.autocrlf) has CRLF files, Linux and the image LF,
// and the same migration must match on both. The canonical checksum is over LF text; a row recorded from a CRLF
// checkout is still accepted and rewritten to the canonical value. Any other change is drift and stops the server.
export const migrationChecksum = (sql) => sha256Hex(sql.replace(/\r\n/g, "\n"));
const crlfChecksum = (sql) => sha256Hex(sql.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n"));

// Applies pending migrations in order, each in its own transaction. Refuses to run when an already-applied
// migration file has changed (checksum drift) so history cannot be silently rewritten.
export function migrate(db, dir = MIGRATIONS_DIR) {
  db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)");
  const applied = new Map(all(db, "SELECT version, name, checksum FROM schema_migrations").map((r) => [r.version, r]));
  const files = listMigrationFiles(dir);
  const ran = [];
  for (const m of files) {
    const checksum = migrationChecksum(m.sql);
    const prior = applied.get(m.version);
    if (prior) {
      if (prior.checksum === checksum) continue;
      if (prior.checksum !== crlfChecksum(m.sql)) throw new Error(`migration ${m.name} was modified after it was applied`);
      run(db, "UPDATE schema_migrations SET checksum = ? WHERE version = ?", checksum, m.version);
      continue;
    }
    tx(db, () => {
      db.exec(m.sql);
      run(db, "INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?,?,?,?)", m.version, m.name, checksum, new Date().toISOString());
    });
    ran.push(m.name);
  }
  return { applied: ran, current: Math.max(0, ...files.map((f) => f.version)) };
}

export const schemaVersion = (db) => one(db, "SELECT MAX(version) AS v FROM schema_migrations")?.v ?? 0;

// Consistent online backup into a new standalone database file.
export function backupDb(db, destPath) {
  mkdirSync(dirname(destPath), { recursive: true });
  if (existsSync(destPath)) throw new Error(`backup target already exists: ${destPath}`);
  db.exec(`VACUUM INTO '${destPath.replace(/'/g, "''")}'`);
  return destPath;
}

// Replaces the database file with a verified backup. The server must be stopped. The previous file is kept beside it.
export function restoreDb(backupPath, dbPath) {
  if (!existsSync(backupPath)) throw new Error(`backup not found: ${backupPath}`);
  const probe = new DatabaseSync(backupPath, { readOnly: true });
  try {
    const check = probe.prepare("PRAGMA integrity_check").get();
    if (Object.values(check)[0] !== "ok") throw new Error("backup failed the integrity check");
    probe.prepare("SELECT COUNT(*) FROM schema_migrations").get();
  } finally {
    probe.close();
  }
  let previous = null;
  if (existsSync(dbPath)) {
    previous = `${dbPath}.pre-restore-${new Date().toISOString().replace(/[:.]/g, "-")}`;
    copyFileSync(dbPath, previous);
  }
  mkdirSync(dirname(dbPath), { recursive: true });
  for (const suffix of ["-wal", "-shm"]) rmSync(`${dbPath}${suffix}`, { force: true });
  copyFileSync(backupPath, dbPath);
  return { restoredFrom: backupPath, previousCopy: previous };
}
