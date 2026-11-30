// TEMPORARY / TEST DATA: synthetic device ids and events.
import test from "node:test";
import assert from "node:assert/strict";
import * as core from "../../core/index.mjs";

const { createRollout, deviceBucket, shouldReceive, offerFor, pause, resume, advance, recordResult, rollback, updateHistory, createAuditLog, verifyAuditChain, makeAuditEntry } = core;
const ids = Array.from({ length: 1000 }, (_, i) => `TEST-DEV-${i}`);
const base = (o = {}) => createRollout({ id: "ro-1", target: "application", packageId: "7zip@25.0", version: "25.0", previousVersion: "24.1", strategy: { type: "percentage", percent: 25 }, ...o });

test("bucketing is stable, in range and roughly uniform", () => {
  for (const id of ids.slice(0, 50)) { const b = deviceBucket("ro-1", id); assert.equal(b, deviceBucket("ro-1", id)); assert.ok(b >= 0 && b < 100); }
  assert.notEqual(deviceBucket("ro-1", "x"), deviceBucket("ro-2", "x"));
  const n = ids.filter((id) => shouldReceive(base(), { id }).eligible).length;
  assert.ok(n > 200 && n < 300, `got ${n}`);
});

test("percentage increases only add devices (monotonic)", () => {
  const r25 = base();
  const r50 = advance(r25, "admin", 50);
  for (const id of ids) if (shouldReceive(r25, { id }).eligible) assert.ok(shouldReceive(r50, { id }).eligible);
  assert.throws(() => advance(r50, "admin", 10));
});

test("rings: pilot then broad then all, explicit ring respected, completion", () => {
  let r = createRollout({ id: "ro-2", target: "agent", packageId: "agent@2", version: "2.0", strategy: { type: "rings" } });
  assert.equal(r.strategy.stage, "pilot");
  assert.equal(shouldReceive(r, { id: "a", ring: "pilot" }).eligible, true);
  assert.equal(shouldReceive(r, { id: "a", ring: "broad" }).eligible, false);
  r = advance(r, "admin");
  assert.equal(shouldReceive(r, { id: "a", ring: "broad" }).eligible, true);
  assert.equal(shouldReceive(r, { id: "a", ring: "all" }).eligible, false);
  r = advance(r, "admin");
  assert.equal(shouldReceive(r, { id: "a", ring: "all" }).eligible, true);
  r = advance(r, "admin");
  assert.equal(r.state, "completed");
  assert.ok(ids.some((id) => shouldReceive({ ...r, state: "active" }, { id }).eligible));
});

test("pause and resume gate offers and are recorded; inputs are not mutated", () => {
  const r = base({ strategy: { type: "percentage", percent: 100 } });
  const p = pause(r, "admin", "investigating");
  assert.equal(r.state, "active");
  assert.equal(shouldReceive(p, { id: "x" }).eligible, false);
  assert.equal(shouldReceive(resume(p, "admin"), { id: "x" }).eligible, true);
  assert.deepEqual(updateHistory(resume(p, "admin")).map((h) => h.type), ["created", "paused", "resumed"]);
  assert.throws(() => advance(p, "admin", 100));
});

test("auto-halt on failure count and on failure rate", () => {
  let r = base({ strategy: { type: "percentage", percent: 100 }, failureThreshold: { maxFailures: 3 } });
  r = recordResult(r, { deviceId: "a", status: "failure" });
  r = recordResult(r, { deviceId: "b", status: "success" });
  r = recordResult(r, { deviceId: "c", status: "failure" });
  assert.equal(r.state, "active");
  r = recordResult(r, { deviceId: "d", status: "failure" });
  assert.equal(r.state, "halted");
  assert.equal(shouldReceive(r, { id: "z" }).eligible, false);
  assert.equal(updateHistory(r).at(-1).type, "auto-halted");
  let q = base({ strategy: { type: "percentage", percent: 100 }, failureThreshold: { maxFailures: 99, maxFailureRate: 0.3, minSamples: 4 } });
  for (const [d, s] of [["a", "failure"], ["b", "failure"], ["c", "success"]]) q = recordResult(q, { deviceId: d, status: s });
  assert.equal(q.state, "active"); // below minSamples
  q = recordResult(q, { deviceId: "d", status: "success" });
  assert.equal(q.state, "halted"); // 50% > 30%
  assert.throws(() => recordResult(q, { deviceId: "e", status: "maybe" }));
});

test("rollback offers the previous version; no previous version is an error", () => {
  const r = rollback(base(), "admin", "bad build");
  assert.equal(r.state, "rolled-back");
  assert.deepEqual(offerFor(r, { id: "x" }), { action: "install", version: "24.1", reason: "rollback" });
  assert.equal(offerFor(base({ strategy: { type: "percentage", percent: 100 } }), { id: "x" }).version, "25.0");
  assert.equal(offerFor(base({ strategy: { type: "percentage", percent: 0 } }), { id: "x" }).action, "none");
  assert.throws(() => rollback(base({ previousVersion: undefined }), "a", "r"));
  assert.equal(updateHistory(r).at(-1).detail.to, "24.1");
});

test("audit chain: valid chain verifies; edit, delete, reorder, insert detected", () => {
  const log = createAuditLog();
  for (let i = 0; i < 5; i++) log.append({ actor: "admin", action: "policy.publish", detail: { n: i } }, new Date("2026-01-01T00:00:00Z"));
  assert.deepEqual(verifyAuditChain(log.entries()), { valid: true, brokenAt: null, reason: null });
  assert.equal(log.head(), log.entries()[4].hash);
  const edit = log.entries(); edit[2].detail = { n: 99 };
  assert.deepEqual([verifyAuditChain(edit).valid, verifyAuditChain(edit).brokenAt], [false, 2]);
  const del = log.entries(); del.splice(1, 1);
  assert.equal(verifyAuditChain(del).valid, false);
  const swap = log.entries(); [swap[1], swap[2]] = [swap[2], swap[1]];
  assert.equal(verifyAuditChain(swap).valid, false);
  const trunc = log.entries().slice(0, 3);
  assert.equal(verifyAuditChain(trunc).valid, true); // truncation of the tail is detectable only against a known head
  const ins = log.entries(); ins.splice(2, 0, makeAuditEntry(ins.slice(0, 2), { actor: "x", action: "y" }));
  assert.equal(verifyAuditChain(ins).valid, false);
  const forged = log.entries(); forged[4] = { ...forged[4], actor: "mallory" };
  assert.equal(verifyAuditChain(forged).reason, "entry content does not match its hash");
  assert.equal(verifyAuditChain([]).valid, true);
});
