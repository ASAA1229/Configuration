// Operator backups through the API: consistent SQLite snapshots (VACUUM INTO) in the configured backup directory,
// each with a SHA-256 so it can be verified before a restore. Restore stays an offline operator action
// (db:restore with the server stopped); the API never overwrites the live database.
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { backupHealth, readBackupStatus } from "../backup-status.mjs";
import { backupDb } from "../db.mjs";

const NAME = /^configuration-\d{8}T\d{6}Z-[0-9a-f]{8}\.db$/;

export function createBackupService({ db, audit, config, now = () => new Date() }) {
  const stamp = () => now().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return {
    // The scheduled backups (deploy/oracle), not the ones made here through the API.
    health: () => backupHealth(readBackupStatus(config.backupDir), { maxAgeHours: config.backupMaxAgeHours, now: now() }),
    create(actor) {
      mkdirSync(config.backupDir, { recursive: true });
      const file = join(config.backupDir, `configuration-${stamp()}-${randomUUID().slice(0, 8)}.db`);
      backupDb(db, file);
      const sha256 = createHash("sha256").update(readFileSync(file)).digest("hex");
      const bytes = statSync(file).size;
      audit.append({ ...actor, action: "backup.create", targetType: "backup", targetId: basename(file), detail: { bytes, sha256 } });
      return { name: basename(file), bytes, sha256, createdAt: now().toISOString() };
    },
    list() {
      let names = [];
      try { names = readdirSync(config.backupDir).filter((n) => NAME.test(n)).sort().reverse(); } catch { /* no backups yet */ }
      return names.map((name) => { const st = statSync(join(config.backupDir, name)); return { name, bytes: st.size, createdAt: st.mtime.toISOString() }; });
    },
  };
}
