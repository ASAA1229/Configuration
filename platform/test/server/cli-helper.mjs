// Minimal environment for spawning server CLIs against a temporary data directory (TEMPORARY / TEST DATA).
import { join } from "node:path";

export const startServerEnv = (dir) => ({
  PATH: process.env.PATH,
  SystemRoot: process.env.SystemRoot,
  DATA_DIR: dir,
  DB_PATH: join(dir, "cli.db"),
  BACKUP_DIR: join(dir, "backups"),
});
