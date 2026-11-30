// Default locations of the local deployment (deploy/local). Overridable through environment variables or flags.
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const LOCAL = join(ROOT, "deploy", "local");
export const DATA = process.env.DATA_DIR ?? join(LOCAL, "data");
export const defaults = {
  db: process.env.DB_PATH ?? join(DATA, "configuration.db"),
  artifacts: process.env.PACKAGE_STORE_DIR ?? join(DATA, "packages"),
  backups: process.env.CONFIG_BACKUP_DIR ?? join(ROOT, "backups", "platform"),
  logs: process.env.CONFIG_LOG_DIR ?? join(LOCAL, "logs"),
};

// Minimal flag parser: --name value, --flag
export function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) out[a.slice(2)] = true; else { out[a.slice(2)] = next; i++; }
    } else out._.push(a);
  }
  return out;
}
