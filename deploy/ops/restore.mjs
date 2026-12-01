// Restores a platform backup (CFG-24). STOP THE SERVER FIRST (deploy/provision.ps1 -Action Stop, or docker compose stop).
//   node deploy/ops/restore.mjs <backup-folder> [--db <file>] [--artifacts <dir>] [--force] [--yes]
// The backup is verified against its manifest before anything is touched. Without --force a non-empty target is refused;
// with --force the existing data is kept aside as <name>.pre-restore-<time>. Typed confirmation unless --yes.
import { createInterface } from "node:readline/promises";
import { restoreBackup } from "./backup-lib.mjs";
import { defaults, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const backupDir = args._[0];
if (!backupDir) { console.error("usage: restore.mjs <backup-folder> [--db f] [--artifacts d] [--force] [--yes]"); process.exit(2); }
const dbPath = args.db ?? defaults.db;
const artifactDir = args.artifacts ?? defaults.artifacts;
if (!args.yes) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const typed = await rl.question(`Restore ${backupDir} over ${dbPath} and ${artifactDir}. Type RESTORE to continue: `);
  rl.close();
  if (typed !== "RESTORE") { console.error("Confirmation did not match. Nothing was changed."); process.exit(1); }
}
try {
  const result = restoreBackup({ backupDir, dbPath, artifactDir, force: Boolean(args.force) });
  console.log(`restored. Kept aside: ${result.keptAside.length ? result.keptAside.join(", ") : "nothing"}`);
} catch (e) { console.error(`restore refused: ${e.message}`); process.exit(1); }
