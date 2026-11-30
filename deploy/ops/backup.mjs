// Backs up the platform database and artifacts (CFG-24).
//   node deploy/ops/backup.mjs [--db <file>] [--artifacts <dir>] [--out <dir>] [--keep <n>]
// Works while the server runs (consistent SQLite snapshot). --keep prunes to the newest n backups (default 14).
// The Keycloak side is backed up by identity/scripts/backup-data.ps1 and export-realm.ps1 (deploy/backup.ps1 runs all).
import { existsSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { createBackup, verifyBackup } from "./backup-lib.mjs";
import { defaults, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const out = args.out ?? defaults.backups;
const { dir, manifest } = createBackup({ dbPath: args.db ?? defaults.db, artifactDir: args.artifacts ?? defaults.artifacts, outDir: out });
const problems = verifyBackup(dir);
if (problems.length) { console.error(`backup verification failed: ${problems.join("; ")}`); process.exit(1); }
console.log(`backup written: ${dir} (${manifest.files.length} file(s), verified)`);

const keep = Number(args.keep ?? 14);
if (keep > 0 && existsSync(out)) {
  const all = readdirSync(out).filter((n) => /^\d{8}T\d{6}Z$/.test(n) && statSync(join(out, n)).isDirectory()).sort();
  for (const old of all.slice(0, Math.max(0, all.length - keep))) { rmSync(join(out, old), { recursive: true, force: true }); console.log(`pruned old backup ${old}`); }
}
