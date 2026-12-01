// Backup and restore of the platform data: the SQLite database (consistent copy through VACUUM INTO), the artifact
// directory, and a manifest of SHA-256 hashes so a backup can be verified before it is trusted. Standard library only
// (node:sqlite is built into Node 22.13+ and 24). Backups contain business and user data: they stay local and are
// git-ignored (backups/, *.db).
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { DatabaseSync } from "node:sqlite";

export const MANIFEST = "manifest.json";

const sha256File = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

function listFiles(dir) {
  const out = [];
  const visit = (d) => {
    for (const name of readdirSync(d)) {
      const full = join(d, name);
      if (statSync(full).isDirectory()) visit(full); else out.push(full);
    }
  };
  if (existsSync(dir)) visit(dir);
  return out.sort();
}

const isEmptyDir = (dir) => !existsSync(dir) || readdirSync(dir).length === 0;
export const timestamp = () => new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");

// Consistent snapshot of a live SQLite database, safe while the server is running.
export function snapshotDatabase(dbPath, destination) {
  mkdirSync(dirname(destination), { recursive: true });
  if (existsSync(destination)) rmSync(destination);
  const db = new DatabaseSync(dbPath);
  try { db.exec(`VACUUM INTO '${destination.replace(/'/g, "''")}'`); } finally { db.close(); }
}

export function integrityCheck(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try { return db.prepare("PRAGMA integrity_check").get().integrity_check; } finally { db.close(); }
}

// Creates <outDir>/<timestamp>/{config.db, artifacts/, manifest.json, ...extra}. Returns { dir, manifest }.
export function createBackup({ dbPath, artifactDir, outDir, extraFiles = [], label }) {
  const dir = join(outDir, label ?? timestamp());
  if (existsSync(dir)) throw new Error(`backup folder already exists: ${dir}`);
  mkdirSync(dir, { recursive: true });
  if (dbPath && existsSync(dbPath)) snapshotDatabase(dbPath, join(dir, "config.db"));
  else if (dbPath) throw new Error(`database not found: ${dbPath}`);
  if (artifactDir && existsSync(artifactDir)) cpSync(artifactDir, join(dir, "artifacts"), { recursive: true });
  else mkdirSync(join(dir, "artifacts"), { recursive: true });
  for (const f of extraFiles) if (existsSync(f)) cpSync(f, join(dir, "extra", f.split(/[\\/]/).pop()));
  const files = listFiles(dir).map((f) => ({ path: relative(dir, f).replace(/\\/g, "/"), sha256: sha256File(f), bytes: statSync(f).size }));
  const manifest = { schema: "asaa.configuration.backup.v1", createdAt: new Date().toISOString(), files };
  writeFileSync(join(dir, MANIFEST), JSON.stringify(manifest, null, 2) + "\n");
  return { dir, manifest };
}

// Returns a list of problems (empty when the backup matches its manifest exactly).
export function verifyBackup(dir) {
  const problems = [];
  const manifestPath = join(dir, MANIFEST);
  if (!existsSync(manifestPath)) return [`missing ${MANIFEST}`];
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const expected = new Map(manifest.files.map((f) => [f.path, f]));
  for (const f of manifest.files) {
    const full = join(dir, f.path);
    if (!existsSync(full)) { problems.push(`missing file ${f.path}`); continue; }
    if (sha256File(full) !== f.sha256) problems.push(`hash mismatch ${f.path}`);
  }
  for (const f of listFiles(dir)) {
    const rel = relative(dir, f).replace(/\\/g, "/");
    if (rel !== MANIFEST && !expected.has(rel)) problems.push(`unexpected file ${rel}`);
  }
  return problems;
}

// Restores a verified backup. A non-empty target is only replaced with force; the previous content is kept aside.
export function restoreBackup({ backupDir, dbPath, artifactDir, force = false }) {
  const problems = verifyBackup(backupDir);
  if (problems.length) throw new Error(`backup failed verification: ${problems.join("; ")}`);
  const stamp = timestamp();
  const aside = [];
  const prepare = (target) => {
    if (existsSync(target) && !(statSync(target).isDirectory() && isEmptyDir(target))) {
      if (!force) throw new Error(`target exists and is not empty (use force to keep it aside and replace): ${target}`);
      renameSync(target, `${target}.pre-restore-${stamp}`);
      aside.push(`${target}.pre-restore-${stamp}`);
    }
  };
  if (dbPath) prepare(dbPath);
  if (artifactDir) prepare(artifactDir);
  if (dbPath && existsSync(join(backupDir, "config.db"))) {
    mkdirSync(dirname(dbPath), { recursive: true });
    cpSync(join(backupDir, "config.db"), dbPath);
    const check = integrityCheck(dbPath);
    if (check !== "ok") throw new Error(`restored database failed integrity_check: ${check}`);
  }
  if (artifactDir) cpSync(join(backupDir, "artifacts"), artifactDir, { recursive: true });
  return { restored: { dbPath, artifactDir }, keptAside: aside };
}
