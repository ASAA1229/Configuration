// Migration validation (CFG-24): up from empty, idempotence, stepwise upgrade equals fresh install, checksum drift is
// refused, and "down" (migrations are forward-only by design): restoring the pre-migration backup returns the previous
// schema version with the data intact, and the migration can then be re-applied.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { backupDb, listMigrationFiles, migrate, migrationChecksum, openDb, restoreDb, schemaVersion } from "../../server/db.mjs";

const files = listMigrationFiles();
const work = mkdtempSync(join(tmpdir(), "cfg-migrate-"));
test.after(() => rmSync(work, { recursive: true, force: true }));

const dirUpTo = (n) => {
  const dir = join(work, `m${n}`);
  mkdirSync(dir, { recursive: true });
  for (const f of files.filter((x) => x.version <= n)) writeFileSync(join(dir, f.name), f.sql);
  return dir;
};
const schemaOf = (db) => db.prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name != 'schema_migrations' ORDER BY type, name").all()
  .map((r) => `${r.type}:${r.name}:${(r.sql ?? "").replace(/\s+/g, " ").trim()}`);

test("migration files are numbered contiguously from 001 with unique names", () => {
  assert.ok(files.length >= 2);
  files.forEach((f, i) => assert.equal(f.version, i + 1, f.name));
});

test("up: a fresh database migrates, passes integrity and foreign key checks, and re-running applies nothing", () => {
  const db = openDb(":memory:");
  const first = migrate(db);
  assert.equal(first.applied.length, files.length);
  assert.equal(schemaVersion(db), files.length);
  assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  assert.equal(db.prepare("PRAGMA foreign_key_check").all().length, 0);
  assert.deepEqual(migrate(db).applied, []);
  db.close();
});

test("up: stepwise upgrade (one migration at a time) ends with the same schema as a fresh install", () => {
  const fresh = openDb(":memory:"); migrate(fresh);
  const step = openDb(":memory:");
  for (const f of files) migrate(step, dirUpTo(f.version));
  assert.deepEqual(schemaOf(step), schemaOf(fresh));
  fresh.close(); step.close();
});

test("an applied migration that was edited afterwards is refused", () => {
  const dir = dirUpTo(files.length);
  const db = openDb(":memory:"); migrate(db, dir);
  writeFileSync(join(dir, files[0].name), files[0].sql + "\n-- edited\n");
  assert.throws(() => migrate(db, dir), /modified after it was applied/);
  db.close();
});

test("line endings are not drift: a database migrated from a CRLF checkout starts from LF files, and the reverse", () => {
  const lf = (t) => t.replace(/\r\n/g, "\n");
  const crlf = (t) => lf(t).replace(/\n/g, "\r\n");
  for (const [first, second] of [[crlf, lf], [lf, crlf]]) {
    const a = join(work, `eol-a-${first.name}`); const b = join(work, `eol-b-${first.name}`);
    mkdirSync(a, { recursive: true }); mkdirSync(b, { recursive: true });
    for (const f of files) { writeFileSync(join(a, f.name), first(f.sql)); writeFileSync(join(b, f.name), second(f.sql)); }
    const db = openDb(":memory:");
    migrate(db, a);
    assert.deepEqual(migrate(db, b).applied, [], "nothing re-applied, no drift error");
    const stored = db.prepare("SELECT checksum FROM schema_migrations ORDER BY version").all().map((r) => r.checksum);
    assert.deepEqual(stored, files.map((f) => migrationChecksum(f.sql)), "rows hold the canonical (LF) checksum");
    writeFileSync(join(b, files[0].name), second(files[0].sql) + "-- edited");
    assert.throws(() => migrate(db, b), /modified after it was applied/, "a real edit is still refused");
    db.close();
  }
});

test("007: policies and waiting change requests of a version 6 database are unchanged, and nothing is staged or sent", () => {
  const db = openDb(":memory:"); migrate(db, dirUpTo(6));
  db.exec("INSERT INTO policies(name, version, content, content_hash, created_by, created_at) VALUES ('p', 1, '{}', 'h', 'u', 't'); INSERT INTO policy_heads(name, active_version, updated_at) VALUES ('p', 1, 't'); INSERT INTO policy_change_requests(id, policy_name, kind, content, content_hash, base_version, requested_by, requested_at) VALUES ('r', 'p', 'publish', '{}', 'h', 1, 'u', 't')");
  assert.deepEqual(migrate(db, dirUpTo(7)).applied, ["007_policy_rollouts_webhook.sql"]);
  assert.equal(db.prepare("SELECT active_version AS v FROM policy_heads").get().v, 1);
  assert.deepEqual({ ...db.prepare("SELECT status, rollout FROM policy_change_requests").get() }, { status: "pending", rollout: null });
  for (const t of ["policy_rollouts", "policy_rollout_devices", "webhook_deliveries", "webhook_alerts"]) assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n, 0);
  db.close();
});

test("down: restoring the pre-migration backup returns the previous version with data intact; re-applying works", () => {
  const dbPath = join(work, "live", "configuration.db");
  const previous = dirUpTo(files.length - 1);
  let db = openDb(dbPath); migrate(db, previous);
  db.exec("CREATE TABLE IF NOT EXISTS __probe(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO __probe(v) VALUES ('kept')");
  const snapshot = backupDb(db, join(work, "backup", "before-latest.db"));
  migrate(db);                                   // latest migration applied
  assert.equal(schemaVersion(db), files.length);
  db.close();
  restoreDb(snapshot, dbPath);                   // rollback = restore the snapshot taken before the migration
  db = openDb(dbPath);
  assert.equal(schemaVersion(db), files.length - 1);
  assert.equal(db.prepare("SELECT v FROM __probe").get().v, "kept");
  assert.equal(migrate(db).applied.length, 1);   // can be applied again after the rollback
  assert.equal(schemaVersion(db), files.length);
  db.close();
});
