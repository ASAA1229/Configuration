// Account changes for the sign-in service: automatic delivery, order, retries, shutdown, and what survives the deletion
// of an employee. The sign-in service is a local stand-in. TEMPORARY / TEST DATA only.
import test, { after, afterEach, before } from "node:test";
import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { all, one } from "../../server/db.mjs";
import { createLogger } from "../../server/logger.mjs";
import { adminToken, createActiveEmployee, startApp as boot, startFakeKeycloak } from "./helpers.mjs";

const SECRET = "test-only-not-a-real-secret";
const FAST = 25;
let kc;
before(async () => { kc = await startFakeKeycloak(); });
after(async () => { await kc.close(); });
// Every server and gate a test opens is closed after it, also when the test fails.
const opened = [], gates = [];
const startApp = async (o) => { const c = await boot(o); opened.push(c); return c; };
afterEach(async () => { for (const g of gates.splice(0)) g.release(); const list = opened.splice(0).reverse(); for (const c of list) await c.app.close(); for (const c of list) rmSync(c.dir, { recursive: true, force: true }); });

const creds = (extra = {}) => ({ keycloak: { adminClientId: "test-admin-client", adminClientSecret: SECRET }, identityQueueIntervalMs: FAST, ...extra });
const until = async (check, what, ms = 5000) => { const end = Date.now() + ms; for (;;) { const v = await check(); if (v) return v; if (Date.now() > end) assert.fail(`timed out: ${what}`); await new Promise((r) => setTimeout(r, 10)); } };
const post = async (c, path, body) => { const r = await c.api("POST", path, { token: adminToken(kc), body: body ?? {} }); assert.ok(r.status < 300, `${path}: ${r.text}`); return r.json; };
const pending = async (c) => (await c.api("GET", "/admin/identity/actions", { token: adminToken(kc) })).json.items;
const changes = (kcId) => kc.state.admin.filter((c) => c.url.includes(`/users/${kcId}`) && c.method !== "GET").map((c) => (c.method === "PUT" ? (JSON.parse(c.body).enabled ? "on" : "off") : "sign-out"));

// A switchable sign-in service: `fail` decides which calls fail, `hold` keeps matching calls waiting until release().
function gate() {
  const g = { fail: () => false, hold: () => false, waiting: 0, active: 0, peak: 0, tries: 0 };
  let release; let held = new Promise((r) => { release = r; });
  g.release = () => { release(); };
  gates.push(g);
  g.fetchImpl = async (url, init = {}) => {
    const u = String(url), change = u.includes("/users/") && init.method !== "GET";
    if (change) { g.tries++; g.active++; g.peak = Math.max(g.peak, g.active); }
    try {
      if (g.hold(u, init)) { g.waiting++; await held; }
      if (g.fail(u, init)) throw new Error("TEST outage");
      return await fetch(url, init);
    } finally { if (change) g.active--; }
  };
  return g;
}

test("not configured: nothing is sent and no timer runs", async () => {
  const c = await startApp({ keycloak: kc, configOverrides: { identityQueueIntervalMs: FAST } });
  const e = await createActiveEmployee(c, kc, { email: "off@test.invalid", kcId: "kc-off" });
  await post(c, `/admin/employees/${e.id}/suspend`);
  await new Promise((r) => setTimeout(r, FAST * 6));
  assert.equal(c.app.identityQueue.running(), false);
  assert.deepEqual((await pending(c)).map((a) => a.status), ["queued", "queued"]);
});

test("failed changes are retried automatically, in order, and the log carries only counts", async () => {
  const g = gate(), lines = [];
  g.fail = (u, i) => u.includes("/users/kc-auto") && i.method !== "GET";
  const c = await startApp({ keycloak: kc, configOverrides: creds(), deps: { fetchImpl: g.fetchImpl, logger: createLogger({ write: (l) => lines.push(l) }) } });
  const e = await createActiveEmployee(c, kc, { email: "auto@test.invalid", kcId: "kc-auto" });
  await post(c, `/admin/employees/${e.id}/suspend`);
  assert.deepEqual((await pending(c)).map((a) => a.status), ["failed", "failed"]);
  await until(() => g.tries > 4, "retries during the outage");
  assert.equal(all(c.app.db, "SELECT 1 FROM audit WHERE action = 'identity.queue.flush'").length, 0, "a retry that sends nothing does not fill the audit log");
  g.fail = () => false;
  await until(async () => (await pending(c)).length === 0, "delivery after the outage");
  assert.deepEqual(changes("kc-auto"), ["off", "sign-out"]);
  const done = all(c.app.db, "SELECT action, actor_type, target_id FROM audit WHERE action LIKE 'identity.%.done' ORDER BY id");
  assert.deepEqual(done.map((r) => ({ ...r })), ["disable_user", "logout_user"].map((a) => ({ action: `identity.${a}.done`, actor_type: "system", target_id: e.id })));
  const log = lines.filter((l) => l.includes("identity queue"));
  assert.ok(log.length >= 2);
  for (const secret of [SECRET, "kc-auto", "auto@test.invalid", "fake-admin-token", e.id]) assert.ok(!log.join("\n").includes(secret), secret);
});

test("waits longer after each failure and returns to the normal interval after a success", async () => {
  const { createIdentityQueueWorker } = await import("../../server/services/identity-queue.mjs");
  const waits = [], results = [[{ status: "failed" }], [{ status: "failed" }], [{ status: "failed" }], [{ status: "done" }], new Error("TEST"), []];
  let next;
  const w = createIdentityQueueWorker({ configured: true, intervalMs: 100, maxDelayMs: 300, logger: createLogger({ level: "silent" }),
  flush: async () => { const r = results.shift(); if (r instanceof Error) throw r; return r; },
  setTimer: (fn, ms) => { waits.push(ms); next = fn; return {}; }, clearTimer: () => {} });
  w.start(); w.start();
  while (results.length) await next();
  assert.deepEqual(waits, [0, 200, 300, 300, 100, 200, 100]);
  await w.stop();
  await next();
  assert.equal(waits.length, 7, "nothing is scheduled after stop");
});

test("an automatic run, the manual endpoint and an administrator's change never overlap", async () => {
  const g = gate();
  const first = await startApp({ keycloak: kc });
  let c;
  const e = await createActiveEmployee(first, kc, { email: "overlap@test.invalid", kcId: "kc-overlap" });
  await post(first, `/admin/employees/${e.id}/suspend`);
  await first.app.close();
  g.hold = (u, i) => u.includes("/users/kc-overlap") && i.method === "PUT";
  c = await startApp({ keycloak: kc, configOverrides: creds({ dbPath: join(first.dir, "test.db") }), deps: { fetchImpl: g.fetchImpl } });
  await until(() => g.waiting === 1, "the automatic run started");
  const manual = post(c, "/admin/identity/actions/flush"), activate = post(c, `/admin/employees/${e.id}/activate`);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(g.tries, 1, "the others wait");
  g.release();
  await Promise.all([manual, activate]);
  await until(async () => (await pending(c)).length === 0, "everything sent");
  assert.equal(g.peak, 1);
  assert.equal(changes("kc-overlap").filter((x) => x !== "sign-out").at(-1), "on", "the newest decision wins");
  assert.equal(changes("kc-overlap").filter((x) => x === "off").length, 1, "nothing is sent twice");
});

test("a failed 'turn off' is not retried after the account was turned on again", async () => {
  const g = gate();
  g.fail = (u, i) => i.method === "PUT";
  const c = await startApp({ keycloak: kc, configOverrides: creds({ identityQueueIntervalMs: 60_000 }), deps: { fetchImpl: g.fetchImpl } });
  const e = await createActiveEmployee(c, kc, { email: "flip@test.invalid", kcId: "kc-flip" });
  await post(c, `/admin/employees/${e.id}/suspend`);
  g.fail = () => false;
  assert.equal((await post(c, `/admin/employees/${e.id}/activate`)).identityProvider.status, "applied");
  await post(c, "/admin/identity/actions/flush");
  assert.deepEqual(await pending(c), []);
  assert.equal(changes("kc-flip").filter((x) => x !== "sign-out").at(-1), "on", "an active employee is not locked out");
});

test("when the first of two changes to one account fails again, the later one waits for it", async () => {
  const first = await startApp({ keycloak: kc });
  const g = gate();
  let c, puts = 0;
  const e = await createActiveEmployee(first, kc, { email: "order@test.invalid", kcId: "kc-order" });
  for (const verb of ["suspend", "activate"]) await post(first, `/admin/employees/${e.id}/${verb}`);
  await first.app.close();
  g.fail = (u, i) => i.method === "PUT" && ++puts === 1;
  c = await startApp({ keycloak: kc, configOverrides: creds({ dbPath: join(first.dir, "test.db") }), deps: { fetchImpl: g.fetchImpl } });
  await until(async () => (await pending(c)).length === 0, "both sent");
  assert.deepEqual(changes("kc-order").filter((x) => x !== "sign-out"), ["off", "on"]);
});

test("deleting an employee keeps unsent account changes, without personal data, and they are sent later", async () => {
  const admin = adminToken(kc);
  const first = await startApp({ keycloak: kc });
  let c;
  const e = await createActiveEmployee(first, kc, { email: "gone@test.invalid", displayName: "Gone Person (TEST DATA)", kcId: "kc-gone" });
  await post(first, `/admin/employees/${e.id}/offboard`);
  assert.equal((await first.api("DELETE", `/admin/employees/${e.id}`, { token: admin })).status, 204);
  const left = await pending(first);
  assert.deepEqual(left.map((a) => [a.action, a.status, a.employeeId]), [["disable_user", "queued", e.id], ["logout_user", "queued", e.id]]);
  assert.equal((await first.api("GET", "/admin/reports/summary", { token: admin })).json.pendingIdentityActions, 2);
  const kept = JSON.stringify(all(first.app.db, "SELECT * FROM idp_actions_deleted_employees"));
  assert.ok(kept.includes("kc-gone") && !/gone@test|Gone Person/.test(kept));
  await first.app.close();
  c = await startApp({ keycloak: kc, configOverrides: creds({ dbPath: join(first.dir, "test.db") }) });
  await until(async () => (await pending(c)).length === 0, "sent after the deletion");
  assert.deepEqual(changes("kc-gone"), ["off", "sign-out"]);
  assert.equal(one(c.app.db, "SELECT COUNT(*) AS n FROM idp_actions_deleted_employees").n, 0, "the account id is dropped once it is no longer needed");
  assert.equal((await c.api("GET", "/admin/audit/verify", { token: admin })).json.ok, true);
});

test("a person who was deleted, added again and activated is not locked out by the old entry", async () => {
  const admin = adminToken(kc);
  const first = await startApp({ keycloak: kc });
  let c;
  const e = await createActiveEmployee(first, kc, { email: "back@test.invalid", kcId: "kc-back" });
  await post(first, `/admin/employees/${e.id}/deactivate`);
  assert.equal((await first.api("DELETE", `/admin/employees/${e.id}`, { token: admin })).status, 204);
  await createActiveEmployee(first, kc, { email: "back@test.invalid", kcId: "kc-back" });
  await first.app.close();
  c = await startApp({ keycloak: kc, configOverrides: creds({ dbPath: join(first.dir, "test.db") }) });
  await until(async () => (await pending(c)).length === 0, "old entries cleared");
  assert.deepEqual(changes("kc-back"), []);
});

test("closing the server during a run ends cleanly and loses nothing", async (t) => {
  const g = gate(), errors = [];
  const onError = (err) => errors.push(err);
  process.on("unhandledRejection", onError);
  t.after(() => process.off("unhandledRejection", onError));
  const first = await startApp({ keycloak: kc });
  let c, again;
  const e = await createActiveEmployee(first, kc, { email: "stop@test.invalid", kcId: "kc-stop" });
  await post(first, `/admin/employees/${e.id}/suspend`);
  await first.app.close();
  g.hold = (u, i) => u.includes("/users/kc-stop") && i.method === "PUT";
  const dbPath = join(first.dir, "test.db");
  c = await startApp({ keycloak: kc, configOverrides: creds({ dbPath }), deps: { fetchImpl: g.fetchImpl } });
  await until(() => g.waiting === 1, "run in progress");
  const closed = c.app.close();
  g.release();
  await closed;
  const tries = g.tries;
  await new Promise((r) => setTimeout(r, FAST * 4));
  assert.equal(g.tries, tries, "nothing is sent after close");
  assert.equal(tries, 1, "the run stops after the change in progress");
  again = await startApp({ keycloak: kc, configOverrides: { dbPath } });
  assert.deepEqual((await pending(again)).map((a) => a.action), ["logout_user"], "the finished change is recorded, the other one still waits");
  assert.deepEqual(errors, []);
});
