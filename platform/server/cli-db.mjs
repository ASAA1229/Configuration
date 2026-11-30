// Database commands: migrate | backup [file] | restore <file>. Uses the same environment as the server.

import { join } from "node:path";
import { loadConfig } from "./config.mjs";
import { backupDb, migrate, openDb, restoreDb } from "./db.mjs";

const [cmd, arg] = process.argv.slice(2);
const cfg = loadConfig();

try {
  if (cmd === "migrate") {
    const db = openDb(cfg.dbPath);
    console.log(JSON.stringify(migrate(db)));
    db.close();
  } else if (cmd === "backup") {
    const db = openDb(cfg.dbPath);
    migrate(db);
    const dest = arg ?? join(cfg.backupDir, `configuration-${new Date().toISOString().replace(/[:.]/g, "-")}.db`);
    console.log(JSON.stringify({ backup: backupDb(db, dest) }));
    db.close();
  } else if (cmd === "restore") {
    if (!arg) throw new Error("usage: db:restore <backup-file> (stop the server first)");
    console.log(JSON.stringify(restoreDb(arg, cfg.dbPath)));
  } else {
    throw new Error("usage: cli-db.mjs migrate | backup [file] | restore <file>");
  }
} catch (err) {
  console.error(`db command failed: ${err.message}`);
  process.exitCode = 1;
}
