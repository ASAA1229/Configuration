// Database commands: migrate | backup [file] | restore <file>. Uses the same environment as the server.
// Emergency commands, for somebody with a shell on the server when no administrator can sign in (audited; the server
// may keep running): accounts | break-glass <subject> --reason "<why>" [--minutes n] | break-glass-end <subject> |
// mfa-reset <subject>. See docs/deploy/PRODUCTION_SAFETY.md.

import { existsSync } from "node:fs";
import { join } from "node:path";
import { createAudit } from "./audit.mjs";
import { loadConfig } from "./config.mjs";
import { backupDb, migrate, openDb, restoreDb } from "./db.mjs";
import { createBreakGlass, DEFAULT_MINUTES } from "./services/break-glass.mjs";

const [cmd, arg] = process.argv.slice(2);
const cfg = loadConfig();
const opt = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const emergency = (fn) => {
  if (!existsSync(cfg.dbPath)) throw new Error("no database at DB_PATH: run this where the server runs");
  const db = openDb(cfg.dbPath);
  try { migrate(db); console.log(JSON.stringify(fn(createBreakGlass({ db, audit: createAudit(db) })), null, 2)); } finally { db.close(); }
};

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
  } else if (cmd === "accounts") {
    emergency((b) => b.accounts());
  } else if (cmd === "break-glass") {
    emergency((b) => b.grant(arg, { reason: opt("--reason"), minutes: opt("--minutes") === undefined ? DEFAULT_MINUTES : Number(opt("--minutes")) }));
  } else if (cmd === "break-glass-end") {
    emergency((b) => b.end(arg));
  } else if (cmd === "mfa-reset") {
    emergency((b) => b.resetSecondFactor(arg));
  } else {
    throw new Error("usage: cli-db.mjs migrate | backup [file] | restore <file> | accounts | break-glass <subject> --reason \"<why>\" [--minutes n] | break-glass-end <subject> | mfa-reset <subject>");
  }
} catch (err) {
  console.error(`db command failed: ${err.message}`);
  process.exitCode = 1;
}
