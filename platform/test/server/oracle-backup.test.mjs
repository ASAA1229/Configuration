// Encrypted backups of the Oracle deployment: seal, copy off the server, restore, restore test, wrong key, damage, and
// the stale-backup warning. TEMPORARY / TEST DATA in temp folders; the "place off the server" is a local HTTP server.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateBackupKey, loadBackupPrivateKey, loadBackupPublicKey, openArchive, sealDirectory } from "../../../deploy/oracle/backup-crypto.mjs";
import { backup, listBackups, markCopied, paths, restore, restoreTest, runBackup } from "../../../deploy/oracle/sqlite-backup.mjs";
import { backupHealth, readBackupStatus, writeBackupStatus } from "../../server/backup-status.mjs";
import { openDb } from "../../server/db.mjs";
import { adminToken, startApp, startFakeKeycloak } from "./helpers.mjs";

const TOOL = fileURLToPath(new URL("../../../deploy/oracle/sqlite-backup.mjs", import.meta.url));
const CRYPTO = fileURLToPath(new URL("../../../deploy/oracle/backup-crypto.mjs", import.meta.url));
const KEY = generateBackupKey();
const PRIVATE = loadBackupPrivateKey(KEY.privateKeyPem);
const MARKER = "marker.person@test.invalid";

let work, data, kc;
// Real server data: a migrated database with audit entries, a signing key and one package file.
before(async () => {
  work = mkdtempSync(join(tmpdir(), "cfg-oracle-enc-"));
  data = join(work, "data");
  kc = await startFakeKeycloak();
  const ctx = await startApp({ keycloak: kc, configOverrides: { dbPath: join(data, "configuration.db"), signingKeyPath: join(data, "keys", "server-signing.pem"), packageStoreDir: join(data, "packages") } });
  const r = await ctx.api("POST", "/admin/employees", { token: adminToken(kc), body: { email: MARKER, displayName: "Marker (TEST DATA)" } });
  assert.equal(r.status, 201);
  await ctx.cleanup();
  mkdirSync(join(data, "packages", "p1"), { recursive: true });
  writeFileSync(join(data, "packages", "p1", "big.bin"), Buffer.alloc(3 * 1024 * 1024 + 17, 7)); // several read blocks
  writeFileSync(join(data, "packages", "p1", "empty.bin"), "");
});
after(async () => { await kc.close(); rmSync(work, { recursive: true, force: true }); });
let n = 0;
const fresh = () => paths({ DATA_DIR: data, BACKUP_DIR: join(work, `backups-${++n}`) });
const sealed = (p) => backup(p, { publicKey: KEY.publicKey });

describe("encrypted backup", () => {
  test("one file that shows nothing of the data or the keys, and no plain copy stays behind", () => {
    const p = fresh();
    mkdirSync(join(p.backups, ".staging-left-by-a-crash"), { recursive: true });
    const r = sealed(p);
    assert.match(r.name, /^\d{8}T\d{6}Z\.cfgbak$/);
    assert.deepEqual(readdirSync(p.backups), [r.name]);
    const raw = readFileSync(r.dir);
    for (const secret of [MARKER, "PRIVATE KEY", "SQLite format 3", "server-signing.pem"]) assert.equal(raw.includes(secret), false, secret);
  });

  test("restore puts database, packages and signing key back over live data, which is kept aside", () => {
    const p = fresh();
    const { name } = sealed(p);
    const live = { ...paths({ DATA_DIR: join(work, "live") }), backups: p.backups };
    mkdirSync(join(work, "live", "keys"), { recursive: true });
    writeFileSync(live.key, "OTHER KEY");
    assert.throws(() => restore(live, name), /encrypted: the backup private key is needed/);
    assert.equal(readFileSync(live.key, "utf8"), "OTHER KEY");
    const r = restore(live, name, { privateKey: PRIVATE });
    assert.ok(r.keptAside.some((f) => f.startsWith(live.key)));
    assert.deepEqual(readFileSync(live.key), readFileSync(p.key));
    assert.deepEqual(readFileSync(join(live.artifacts, "p1", "big.bin")), readFileSync(join(p.artifacts, "p1", "big.bin")));
    assert.equal(readFileSync(join(live.artifacts, "p1", "empty.bin")).length, 0);
    const db = openDb(live.db);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM employees WHERE email = ?").get(MARKER).n, 1);
    db.close();
    assert.deepEqual(listBackups(p.backups), [name]);
    assert.equal(readdirSync(p.backups).length, 1, "the decrypted copy is removed");
  });

  test("wrong key: refused with both key ids, nothing is written and live data stays", () => {
    const p = fresh();
    const { name, dir } = sealed(p);
    const other = generateBackupKey();
    const wrong = loadBackupPrivateKey(other.privateKeyPem);
    const out = join(work, "wrong-out");
    assert.throws(() => openArchive(dir, out, wrong), new RegExp(`wrong key.*${KEY.keyId}.*${other.keyId}`));
    assert.equal(existsSync(out), false);
    const before = readFileSync(p.key);
    assert.throws(() => restore(p, name, { privateKey: wrong }), /wrong key/);
    assert.deepEqual(readFileSync(p.key), before);
    assert.ok(existsSync(p.db));
  });

  test("damage anywhere and a cut file are found, and the half-written output is removed", () => {
    const p = fresh();
    const { dir } = sealed(p);
    const good = readFileSync(dir);
    const out = join(work, "damaged-out");
    const tries = [
      ["header", (b) => { b[b.indexOf("createdAt") + 14] ^= 1; return b; }],
      ["middle", (b) => { b[b.length >> 1] ^= 1; return b; }],
      ["tag", (b) => { b[b.length - 1] ^= 1; return b; }],
      ["cut", (b) => b.subarray(0, b.length - 1000)],
      ["empty", () => Buffer.alloc(0)],
      ["other file", () => Buffer.from("not a backup at all, only text")],
    ];
    for (const [what, change] of tries) {
      const f = join(work, "damaged.cfgbak");
      writeFileSync(f, change(Buffer.from(good)));
      assert.throws(() => openArchive(f, out, PRIVATE), /damaged|cut short|not a Configuration backup/, what);
      assert.equal(existsSync(out), false, what);
    }
  });

  test("a passphrase on the private key is needed to use it", () => {
    const k = generateBackupKey({ passphrase: "TEST passphrase" });
    assert.match(k.privateKeyPem, /ENCRYPTED PRIVATE KEY/);
    assert.throws(() => loadBackupPrivateKey(k.privateKeyPem, "wrong"), /could not be read/);
    assert.equal(loadBackupPrivateKey(k.privateKeyPem, "TEST passphrase").asymmetricKeyType, "x25519");
  });

  test("a private or broken key in BACKUP_PUBLIC_KEY stops the backup without printing it", () => {
    const pasted = KEY.privateKeyPem.replace(/-----[^-]+-----|\s/g, "");
    for (const bad of [pasted, "garbage"]) assert.throws(() => loadBackupPublicKey(bad), (e) => /not a backup public key/.test(e.message) && !e.message.includes(bad));
  });

  test("old backups are pruned across both kinds, plain backups still work", () => {
    const p = fresh();
    for (const d of ["20260101T000000Z", "20260102T000000Z"]) mkdirSync(join(p.backups, d), { recursive: true });
    writeFileSync(join(p.backups, "20260103T000000Z.cfgbak"), "x");
    assert.deepEqual(backup(p, { keep: 2, publicKey: KEY.publicKey }).pruned, ["20260101T000000Z", "20260102T000000Z"]);
    const plain = backup(fresh());
    assert.equal(plain.encrypted, false);
    assert.equal(restoreTest(plain.dir).ok, true);
  });
});

describe("restore test", () => {
  test("restores into a temporary folder, checks database, audit chain and keys, and never touches live data", () => {
    const p = fresh();
    const { dir } = sealed(p);
    const live = readFileSync(p.db);
    const r = restoreTest(dir, { privateKey: PRIVATE });
    assert.equal(r.ok, true);
    assert.ok(r.auditEntries >= 1 && r.schemaVersion >= 6 && r.signingKeys === 1);
    assert.deepEqual(readFileSync(p.db), live);
  });

  test("a backup whose audit log was changed, or without a signing key, fails", () => {
    const broken = join(work, "broken-data");
    cpSync(data, broken, { recursive: true });
    const db = openDb(join(broken, "configuration.db"));
    for (const t of db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit'").all()) db.exec(`DROP TRIGGER ${t.name}`);
    db.exec("UPDATE audit SET actor_id = 'someone-else' WHERE id = 1");
    db.close();
    const p = paths({ DATA_DIR: broken, BACKUP_DIR: join(work, "broken-backups") });
    assert.throws(() => restoreTest(sealed(p).dir, { privateKey: PRIVATE }), /audit log is not intact/);
    rmSync(p.key);
    const p2 = { ...p, backups: join(work, "broken-backups-2"), db: join(data, "configuration.db") };
    assert.throws(() => restoreTest(sealed(p2).dir, { privateKey: PRIVATE }), /no signing key/);
  });

  test("the commands an operator runs: keygen, backup, restore-test with a log, check, restore with the key on standard input", () => {
    const keyFile = join(work, "backup-private.pem");
    const run = (tool, args, { env = {}, input } = {}) => spawnSync(process.execPath, [tool, ...args], { encoding: "utf8", input, env: { ...process.env, NODE_NO_WARNINGS: "1", ...env } });
    const gen = run(CRYPTO, ["keygen", keyFile], { env: { BACKUP_KEY_PASSPHRASE: "TEST pass" } });
    assert.equal(gen.status, 0, gen.stderr);
    assert.ok(!gen.stdout.includes("PRIVATE KEY"));
    assert.equal(run(CRYPTO, ["keygen", keyFile]).status, 1, "never overwrites a key");
    const publicKey = /^BACKUP_PUBLIC_KEY=(\S+)$/m.exec(gen.stdout)[1];
    const cliData = join(work, "cli-data");
    cpSync(data, cliData, { recursive: true });
    const env = { DATA_DIR: cliData, BACKUP_DIR: join(work, "cli-backups"), BACKUP_PUBLIC_KEY: publicKey, BACKUP_KEY_PASSPHRASE: "TEST pass", BACKUP_UPLOAD_URL: "", DB_PATH: "", SIGNING_KEY_PATH: "", PACKAGE_STORE_DIR: "" };
    assert.equal(run(TOOL, ["check"], { env }).status, 1, "no backup yet");
    assert.equal(run(TOOL, ["backup", "--keep", "3"], { env }).status, 0);
    const [name, sha] = run(TOOL, ["latest"], { env }).stdout.trim().split(" ");
    const log = join(work, "drill.log");
    const file = join(work, "cli-backups", name);
    const drill = run(TOOL, ["restore-test", file, "--key-file", keyFile, "--log", log], { env });
    assert.equal(drill.status, 0, drill.stderr);
    assert.equal(run(TOOL, ["restore-test", file, "--log", log], { env }).status, 1, "no key");
    assert.deepEqual(readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l).ok), [true, false]);
    assert.equal(JSON.parse(run(TOOL, ["check"], { env }).stdout).state, "not_copied");
    assert.equal(run(TOOL, ["mark-copied", name, "0".repeat(64)], { env }).status, 1, "a damaged copy is not recorded");
    assert.equal(run(TOOL, ["mark-copied", name, sha], { env }).status, 0);
    assert.equal(run(TOOL, ["check"], { env }).status, 0);
    assert.equal(run(TOOL, ["restore", name, "--yes"], { env }).status, 1);
    const restored = run(TOOL, ["restore", name, "--yes", "--key-stdin"], { env, input: readFileSync(keyFile) });
    assert.equal(restored.status, 0, restored.stderr);
  });
});

describe("copy off the server", () => {
  let server, url, got, status;
  before(async () => {
    server = createServer((req, res) => { const chunks = []; req.on("data", (c) => chunks.push(c)); req.on("end", () => { got.push({ method: req.method, url: req.url, body: Buffer.concat(chunks) }); res.statusCode = status; res.end(); }); });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${server.address().port}/p/SECRET-PART/b/backups/o/`;
  });
  after(() => new Promise((r) => { server.closeAllConnections(); server.close(r); }));

  test("the uploaded copy opens with the private key, and the status says so", async () => {
    got = []; status = 200;
    const p = fresh();
    const r = await runBackup(p, { publicKey: KEY.publicKey, uploadUrl: url });
    assert.deepEqual([got.length, got[0].method, got[0].url], [1, "PUT", `/p/SECRET-PART/b/backups/o/${r.name}`]);
    const copy = join(work, "downloaded.cfgbak");
    writeFileSync(copy, got[0].body);
    assert.equal(restoreTest(copy, { privateKey: PRIVATE }).ok, true);
    assert.equal(backupHealth(readBackupStatus(p.backups), { maxAgeHours: 26 }).state, "ok");
  });

  test("a refused copy fails the run, keeps the local backup, and never shows the secret address", async () => {
    got = []; status = 403;
    const p = fresh();
    await assert.rejects(runBackup(p, { publicKey: KEY.publicKey, uploadUrl: url }), (e) => /HTTP 403/.test(e.message) && !e.message.includes("SECRET-PART"));
    assert.equal(listBackups(p.backups).length, 1);
    assert.ok(!readFileSync(join(p.backups, "status.json"), "utf8").includes("SECRET-PART"));
    assert.equal(backupHealth(readBackupStatus(p.backups), { maxAgeHours: 26 }).state, "not_copied");
  });

  test("a plain backup and an http address off this machine are never sent", async () => {
    got = []; status = 200;
    await assert.rejects(runBackup(fresh(), { uploadUrl: url }), /only an encrypted backup/);
    await assert.rejects(runBackup(fresh(), { publicKey: KEY.publicKey, uploadUrl: "http://backup.invalid/o/" }), /must use https/);
    assert.equal(got.length, 0);
    assert.throws(() => markCopied(fresh(), "20260101T000000Z", "x"), /only an encrypted backup/);
  });
});

describe("backup warning", () => {
  const now = new Date("2026-12-30T12:00:00Z");
  const ago = (h) => new Date(now.getTime() - h * 3600_000).toISOString();
  const good = { lastSuccessAt: ago(2), encrypted: true, offsiteAt: ago(2) };

  test("each problem has its own state", () => {
    const state = (s, maxAgeHours = 26) => backupHealth(s, { maxAgeHours, now }).state;
    assert.equal(state(good), "ok");
    assert.equal(state(null), "missing");
    assert.equal(state({ ...good, lastSuccessAt: ago(27) }), "stale");
    assert.equal(state({ ...good, lastError: "disk full" }), "failed");
    assert.equal(state({ ...good, encrypted: false }), "not_encrypted");
    assert.equal(state({ ...good, offsiteAt: undefined }), "not_copied");
    assert.equal(state({ ...good, offsiteAt: ago(79) }), "not_copied");
    assert.equal(state(null, 0), "not_monitored");
  });

  test("a failed run is recorded and does not erase the time of the last good one", async () => {
    const p = fresh();
    await runBackup(p, { publicKey: KEY.publicKey });
    const okAt = readBackupStatus(p.backups).lastSuccessAt;
    for (const f of listBackups(p.backups)) rmSync(join(p.backups, f)); // the names have one-second steps
    await assert.rejects(runBackup({ ...p, db: join(work, "gone.db") }, { publicKey: KEY.publicKey }), /database not found/);
    const s = readBackupStatus(p.backups);
    assert.equal(s.lastSuccessAt, okAt);
    assert.equal(backupHealth(s, { maxAgeHours: 26 }).state, "failed");
  });

  test("a stale backup shows in /admin/status, Monitoring and the public manifest, and does not take the server down", async () => {
    const ctx = await startApp({ keycloak: kc, configOverrides: { backupMaxAgeHours: 26 } });
    try {
      const token = adminToken(kc);
      const look = async () => ({
        status: (await ctx.api("GET", "/admin/status", { token })).json,
        health: (await ctx.api("GET", "/admin/monitoring/health", { token })).json,
        manifest: await (await fetch(`${ctx.base}/.well-known/asaa-service`)).json(),
        ready: (await ctx.api("GET", "/ready")).status,
      });
      const put = (h) => writeBackupStatus(ctx.app.config.backupDir, { lastSuccessAt: new Date(Date.now() - h * 3600_000).toISOString(), offsiteAt: new Date().toISOString(), encrypted: true, lastError: null });
      put(30);
      const bad = await look();
      assert.deepEqual([bad.status.status, bad.status.backup.state, bad.health.status, bad.manifest.checks.backups, bad.manifest.status, bad.ready], ["degraded", "stale", "degraded", "degraded", "ok", 200]);
      put(1);
      const fine = await look();
      assert.deepEqual([fine.status.status, fine.status.backup.state, fine.health.status, fine.manifest.checks.backups], ["ok", "ok", "ok", "ok"]);
    } finally { await ctx.cleanup(); }
  });
});

describe("operator scripts, with stand-ins for ssh and docker", { skip: process.platform === "win32" && "needs a POSIX shell" }, () => {
  let env, p, bin, calls;
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const script = (name, args, opts = {}) => spawnSync("sh", [join(root, "deploy/oracle", name), ...args], { encoding: "utf8", env, ...opts });
  before(() => {
    p = paths({ DATA_DIR: join(work, "script-data"), BACKUP_DIR: join(work, "script-backups") });
    cpSync(data, join(work, "script-data"), { recursive: true });
    bin = join(work, "bin");
    calls = join(work, "calls.log");
    mkdirSync(bin);
    // ssh -i key host "<command>": run the command here. docker compose <verb> ... configuration <command>: the same.
    writeFileSync(join(bin, "ssh"), '#!/bin/sh\nfor last; do :; done\neval "$last"\n', { mode: 0o755 });
    writeFileSync(join(bin, "docker"), `#!/bin/sh\necho "$2" >> "${calls}"\ncase "$2" in stop|up) exit 0 ;; esac\nwhile [ "$1" != configuration ]; do shift; done\nshift\ncd "${root}"\nif [ "$1" = cat ]; then exec cat "${p.backups}/$(basename "$2")"; fi\nexec "$@"\n`, { mode: 0o755 });
    env = { ...process.env, NODE_NO_WARNINGS: "1", PATH: `${bin}:${process.env.PATH}`, CONFIG_VM: "test@vm.invalid", CONFIG_VM_KEY: "none", CONFIG_VM_DIR: root, DATA_DIR: join(work, "script-data"), BACKUP_DIR: p.backups, BACKUP_PUBLIC_KEY: KEY.publicKey };
  });

  test("backup.sh, then pull-backup.sh brings a checked copy and prunes only old copies", () => {
    assert.equal(script("backup.sh", ["5"]).status, 0);
    const dest = join(work, "pulled copies");
    mkdirSync(dest);
    for (const f of ["20260101T000000Z.cfgbak", "20260102T000000Z.cfgbak", "my-notes.txt"]) writeFileSync(join(dest, f), "old");
    const r = script("pull-backup.sh", [dest, "2"]);
    assert.equal(r.status, 0, r.stderr);
    const [name] = listBackups(p.backups);
    assert.deepEqual(readdirSync(dest).sort(), ["20260102T000000Z.cfgbak", name, "my-notes.txt"]);
    assert.equal(restoreTest(join(dest, name), { privateKey: PRIVATE }).ok, true);
    assert.equal(readBackupStatus(p.backups).offsiteName, name);
    writeFileSync(join(dest, name), "damaged");
    assert.equal(script("pull-backup.sh", [dest, "2"]).status, 1);
    assert.ok(existsSync(join(dest, `${name}.damaged`)));
  });

  test("restore.sh asks first, and the server starts again when the key is wrong", () => {
    const [name] = listBackups(p.backups);
    const keyFile = join(work, "k.pem"), wrongFile = join(work, "w.pem");
    writeFileSync(keyFile, KEY.privateKeyPem);
    writeFileSync(wrongFile, generateBackupKey().privateKeyPem);
    assert.equal(script("restore.sh", [name], { input: "RESTORE\n" }).status, 2, "an encrypted backup needs a key file");
    assert.equal(script("restore.sh", [name, keyFile], { input: "no\n" }).status, 1);
    writeFileSync(calls, "");
    const wrong = script("restore.sh", [name, wrongFile], { input: "RESTORE\n" });
    assert.equal(wrong.status, 1);
    assert.match(wrong.stderr, /wrong key[\s\S]*THE RESTORE FAILED/);
    assert.deepEqual(readFileSync(calls, "utf8").trim().split("\n"), ["stop", "run", "up"]);
    writeFileSync(p.key, "LOST");
    const ok = script("restore.sh", [name, keyFile], { input: "RESTORE\n" });
    assert.equal(ok.status, 0, ok.stderr);
    assert.deepEqual(readFileSync(p.key), readFileSync(join(data, "keys", "server-signing.pem")));
  });
});

test("an archive with a path that leaves the folder is refused", () => {
  // The writer cannot make one, so the check is exercised by naming a file with a colon (Linux only).
  if (process.platform === "win32") return;
  const src = join(work, "evil");
  mkdirSync(src);
  writeFileSync(join(src, "a:b"), "x");
  const f = join(work, "evil.cfgbak");
  sealDirectory(src, f, loadBackupPublicKey(KEY.publicKey));
  assert.throws(() => openArchive(f, join(work, "evil-out"), PRIVATE), /unsafe file name/);
});
