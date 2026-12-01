// Restore test (CFG-24): proves a backup can be restored and that tampering is detected.
//   node deploy/ops/restore-test.mjs            drill on generated sample data in a temp folder (what CI runs)
//   node deploy/ops/restore-test.mjs --real     drill on the real database and artifacts: back up, restore into a scratch
//                                               folder, compare hashes and run PRAGMA integrity_check. Live data is never changed.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createBackup, integrityCheck, restoreBackup, verifyBackup } from "./backup-lib.mjs";
import { defaults, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const work = mkdtempSync(join(tmpdir(), "config-restore-test-"));
let failures = 0;
const check = (ok, message) => { console.log(`${ok ? "PASS" : "FAIL"}  ${message}`); if (!ok) failures++; };
const hash = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");

try {
  let dbPath, artifactDir;
  if (args.real) {
    dbPath = defaults.db; artifactDir = defaults.artifacts;
  } else {
    dbPath = join(work, "src", "config.db"); artifactDir = join(work, "src", "artifacts");
    mkdirSync(join(work, "src"), { recursive: true }); mkdirSync(join(artifactDir, "pkg"), { recursive: true });
    const db = new DatabaseSync(dbPath);
    db.exec("CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO devices (name) VALUES ('pc-001'), ('pc-002');");
    db.close();
    writeFileSync(join(artifactDir, "pkg", "agent-1.0.0.bin"), Buffer.from("sample artifact bytes"));
  }

  const backup = createBackup({ dbPath, artifactDir, outDir: join(work, "backups") });
  check(verifyBackup(backup.dir).length === 0, "fresh backup verifies against its manifest");

  const targetDb = join(work, "restored", "config.db"), targetArtifacts = join(work, "restored", "artifacts");
  const result = restoreBackup({ backupDir: backup.dir, dbPath: targetDb, artifactDir: targetArtifacts });
  check(result.keptAside.length === 0, "restore into an empty target keeps nothing aside");
  check(integrityCheck(targetDb) === "ok", "restored database passes PRAGMA integrity_check");
  if (!args.real) {
    const db = new DatabaseSync(targetDb, { readOnly: true });
    check(db.prepare("SELECT COUNT(*) AS n FROM devices").get().n === 2, "restored database has the original rows");
    db.close();
    check(hash(join(targetArtifacts, "pkg", "agent-1.0.0.bin")) === hash(join(artifactDir, "pkg", "agent-1.0.0.bin")), "restored artifact is byte-identical");
  }

  let refused = false;
  try { restoreBackup({ backupDir: backup.dir, dbPath: targetDb, artifactDir: targetArtifacts }); } catch { refused = true; }
  check(refused, "restore over existing data is refused without force");
  const forced = restoreBackup({ backupDir: backup.dir, dbPath: targetDb, artifactDir: targetArtifacts, force: true });
  check(forced.keptAside.length === 2, "forced restore keeps the previous data aside");

  appendFileSync(join(backup.dir, "config.db"), "tamper");
  check(verifyBackup(backup.dir).some((p) => p.startsWith("hash mismatch")), "a modified backup is detected");
  let blocked = false;
  try { restoreBackup({ backupDir: backup.dir, dbPath: join(work, "x", "config.db"), artifactDir: join(work, "x", "a") }); } catch { blocked = true; }
  check(blocked, "a tampered backup is not restored");
} finally {
  rmSync(work, { recursive: true, force: true });
}
console.log(failures ? `restore test: ${failures} failure(s)` : "restore test: PASS");
process.exit(failures ? 1 : 0);
