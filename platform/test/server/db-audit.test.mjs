// Migrations, audit chain, backup/restore. TEMPORARY / TEST DATA only.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, cpSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { all, backupDb, migrate, one, openDb, restoreDb, run, schemaVersion } from "../../server/db.mjs";
import { createAudit } from "../../server/audit.mjs";
import { MIGRATIONS_DIR } from "../../server/config.mjs";

const tmp = () => mkdtempSync(join(tmpdir(), "cfg-db-test-"));
const REQUIRED_TABLES = ["employees", "departments", "assignments", "devices", "enrollment_tokens", "device_nonces", "policies", "policy_assignments", "applications", "app_versions", "packages", "package_assignments", "install_status", "inventory", "compliance", "events", "sessions", "audit"];

test("migrations create every required table and are idempotent", () => {
  const dir = tmp();
  const db = openDb(join(dir, "m.db"));
  const first = migrate(db);
  assert.ok(first.applied.length >= 1);
  const tables = new Set(all(db, "SELECT name FROM sqlite_master WHERE type = 'table'").map((r) => r.name));
  for (const t of REQUIRED_TABLES) assert.ok(tables.has(t), `missing table ${t}`);
  assert.equal(migrate(db).applied.length, 0);
  assert.equal(schemaVersion(db), first.current);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("a migration file changed after it was applied is refused", () => {
  const dir = tmp();
  const mig = join(dir, "migrations");
  cpSync(MIGRATIONS_DIR, mig, { recursive: true });
  const db = openDb(":memory:");
  migrate(db, mig);
  writeFileSync(join(mig, "001_init.sql"), readFileSync(join(mig, "001_init.sql"), "utf8") + "\n-- tampered\n");
  assert.throws(() => migrate(db, mig), /modified after it was applied/);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("a failing migration rolls back completely", () => {
  const dir = tmp();
  writeFileSync(join(dir, "001_a.sql"), "CREATE TABLE a (x INTEGER); INSERT INTO nope VALUES (1);");
  const db = openDb(":memory:");
  assert.throws(() => migrate(db, dir));
  assert.equal(one(db, "SELECT name FROM sqlite_master WHERE name = 'a'"), null);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

function auditedDb() {
  const dir = tmp();
  const path = join(dir, "a.db");
  const db = openDb(path);
  migrate(db);
  const audit = createAudit(db);
  for (let i = 0; i < 5; i++) audit.append({ actorType: "user", actorId: "admin", action: `test.action.${i}`, targetType: "thing", targetId: String(i), detail: { i } });
  return { dir, path, db, audit };
}

test("audit result: only finished work is a success, queued work is waiting, and the filter matches what is shown", () => {
  const { dir, db, audit } = auditedDb();
  const cases = [
    ["identity.logout_user.queued", {}, "waiting"], ["identity.disable_user.done", {}, "success"], ["identity.disable_user.failed", {}, "failure"], ["identity.queue.flush", {}, "success"],
    ["install.status", { status: "installed" }, "success"], ["install.status", { status: "failed" }, "failure"], ["install.status", { status: "downloading" }, "waiting"],
    ["session.revoke_all", { keycloak: "queued" }, "waiting"], ["session.revoke_all", { keycloak: "failed: timeout" }, "failure"], ["session.revoke_all", { keycloak: "logged_out" }, "success"], ["session.revoke_all", { keycloak: "not_linked" }, "success"],
    ["access.deny", {}, "failure"], ["device.auth.nonce_replay", {}, "failure"], ["employee.suspend", {}, "success"],
  ];
  for (const [action, detail] of cases) audit.append({ actorType: "system", action, detail });
  const shown = audit.search({}).items.reverse().slice(5);
  assert.deepEqual(shown.map((r) => [r.action, r.outcome]), cases.map(([a, , o]) => [a, o]));
  for (const outcome of ["success", "failure", "waiting"]) {
    const r = audit.search({ outcome });
    assert.ok(r.total > 0 && r.items.length === r.total && r.items.every((x) => x.outcome === outcome), outcome);
  }
  assert.equal(audit.verify().ok, true);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("audit chain verifies, and each row links to the previous hash", () => {
  const { dir, db, audit } = auditedDb();
  const v = audit.verify();
  assert.equal(v.ok, true);
  assert.equal(v.count, 5);
  const rows = all(db, "SELECT prev_hash, hash FROM audit ORDER BY id");
  assert.equal(rows[0].prev_hash, "0".repeat(64));
  for (let i = 1; i < rows.length; i++) assert.equal(rows[i].prev_hash, rows[i - 1].hash);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("audit rows cannot be updated or deleted through SQL (append-only triggers)", () => {
  const { dir, db } = auditedDb();
  assert.throws(() => run(db, "UPDATE audit SET action = 'x' WHERE id = 1"), /append-only/);
  assert.throws(() => run(db, "DELETE FROM audit WHERE id = 1"), /append-only/);
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("audit tamper detection: modified content, rewritten hash, and a deleted row are all detected", () => {
  for (const tamper of [
    (raw) => raw.exec("UPDATE audit SET actor_id = 'mallory' WHERE id = 3"),
    (raw) => raw.exec("UPDATE audit SET detail = '{\"i\":99}' WHERE id = 2"),
    (raw) => raw.exec("DELETE FROM audit WHERE id = 3"),
    (raw) => raw.exec("DELETE FROM audit WHERE id = 5"), // tail truncation
    (raw) => raw.exec("UPDATE audit SET prev_hash = '" + "f".repeat(64) + "' WHERE id = 4"),
  ]) {
    const { dir, path, db, audit } = auditedDb();
    db.close();
    // An attacker with file access bypasses the triggers by dropping them first.
    const raw = new DatabaseSync(path);
    raw.exec("DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;");
    tamper(raw);
    raw.close();
    const db2 = openDb(path);
    const result = createAudit(db2).verify();
    assert.equal(result.ok, false, "tampering must be detected");
    assert.ok(result.brokenAt >= 0);
    db2.close();
    rmSync(dir, { recursive: true, force: true });
    void audit;
  }
});

test("backup and restore round trip returns the exact data", () => {
  const { dir, path, db } = auditedDb();
  run(db, "INSERT INTO departments(id, name, created_at, updated_at) VALUES ('d1', 'TEST DEPT', 't', 't')");
  const backup = backupDb(db, join(dir, "backups", "b1.db"));
  assert.ok(existsSync(backup));
  assert.throws(() => backupDb(db, backup), /already exists/, "never overwrites an existing backup");
  // Damage the live database after the backup.
  run(db, "DELETE FROM departments");
  run(db, "INSERT INTO departments(id, name, created_at, updated_at) VALUES ('d2', 'POST-BACKUP', 't', 't')");
  db.close();

  const result = restoreDb(backup, path);
  assert.ok(result.previousCopy && existsSync(result.previousCopy), "previous database is preserved");
  const restored = openDb(path);
  assert.deepEqual(all(restored, "SELECT id, name FROM departments").map((r) => ({ ...r })), [{ id: "d1", name: "TEST DEPT" }]);
  assert.equal(createAudit(restored).verify().ok, true, "audit chain survives the round trip");
  assert.equal(one(restored, "SELECT COUNT(*) AS n FROM audit").n, 5);
  restored.close();
  rmSync(dir, { recursive: true, force: true });
});

test("restore refuses a file that is not a valid backup", () => {
  const dir = tmp();
  writeFileSync(join(dir, "bad.db"), "not a database");
  assert.throws(() => restoreDb(join(dir, "bad.db"), join(dir, "live.db")));
  assert.throws(() => restoreDb(join(dir, "missing.db"), join(dir, "live.db")), /not found/);
  rmSync(dir, { recursive: true, force: true });
});
