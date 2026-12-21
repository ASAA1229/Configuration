// Health monitoring in the web apps: the backend health report as the Monitoring view model, the poller
// (interval, backoff, cleanup, one request at a time) and the API client timeout. TEMPORARY / TEST DATA only.
import test from "node:test";
import assert from "node:assert/strict";
import { healthView } from "../../web/shared/adapt.mjs";
import { pollHealth } from "../../web/shared/poll.mjs";
import { createApi } from "../../web/shared/api.mjs";

const backend = (over = {}) => ({
  status: "ok", startedAt: "2026-12-22T00:00:00Z", uptimeSeconds: 42, checkedAt: "2026-12-22T00:00:42Z",
  database: { ok: true, schemaVersion: 9 }, auditChain: { ok: true },
  readiness: { database: "ok", signingKey: "ok", userAuth: "oidc" }, ...over,
});

test("healthView: healthy only when the server says ok and every component is up", () => {
  const v = healthView(backend());
  assert.equal(v.status, "healthy");
  assert.equal(v.checkedAt, "2026-12-22T00:00:42Z");
  assert.deepEqual(v.components.map((c) => [c.name, c.status]), [["API", "up"], ["Database", "up"], ["Audit chain", "up"], ["Signing key", "up"], ["Identity provider", "up"]]);
  const noKey = healthView(backend({ status: "degraded", readiness: { database: "ok", signingKey: "fail", userAuth: "oidc" } }));
  assert.equal(noKey.status, "degraded");
  assert.equal(noKey.components.find((c) => c.name === "Signing key").status, "down");
  // Even if a server said "ok", a failed component keeps the view degraded.
  assert.equal(healthView(backend({ database: { ok: false } })).status, "degraded");
  // The mock already speaks the view model: passed through.
  const mock = { status: "healthy", components: [{ name: "API", status: "up" }] };
  assert.equal(healthView(mock), mock);
});

function fakeTimers() {
  const q = [];
  return {
    q,
    setTimeout: (fn, ms) => { const t = { fn, ms }; q.push(t); return t; },
    clearTimeout: (t) => { const i = q.indexOf(t); if (i >= 0) q.splice(i, 1); },
    async fire() { const t = q.shift(); assert.ok(t, "a timer is scheduled"); await t.fn(); return t.ms; },
  };
}

test("pollHealth: fixed interval when healthy, doubling backoff capped on errors, reset on success", async () => {
  const timers = fakeTimers();
  let fail = true, calls = 0;
  const seen = [], errors = [];
  const p = pollHealth({ load: async () => { calls++; if (fail) throw new Error("down"); return { ok: calls }; }, onData: (d) => seen.push(d), onError: (e) => errors.push(e), intervalMs: 100, maxMs: 350, timers });
  assert.equal(timers.q.length, 1, "exactly one timer; nothing fires immediately");
  assert.equal(await timers.fire(), 100);
  assert.equal(timers.q[0].ms, 200);
  await timers.fire();
  assert.equal(timers.q[0].ms, 350, "capped at maxMs");
  await timers.fire();
  assert.equal(timers.q[0].ms, 350);
  fail = false;
  await timers.fire();
  assert.equal(timers.q[0].ms, 100, "back to the normal interval after a success");
  assert.equal(errors.length, 3);
  assert.equal(seen.length, 1);
  assert.equal(timers.q.length, 1, "never more than one pending request/timer");
  p.stop();
  assert.equal(timers.q.length, 0, "stop() clears the timer");
});

test("pollHealth: skips requests while hidden and stops for good when the view is gone", async () => {
  const timers = fakeTimers();
  let hidden = true, active = true, calls = 0;
  pollHealth({ load: async () => { calls++; return {}; }, onData: () => {}, onError: () => {}, intervalMs: 50, isHidden: () => hidden, isActive: () => active, timers });
  await timers.fire();
  assert.equal(calls, 0, "no request while the page is hidden");
  hidden = false;
  await timers.fire();
  assert.equal(calls, 1);
  active = false;
  await timers.fire();
  assert.equal(calls, 1);
  assert.equal(timers.q.length, 0, "no timer left after the view left the page");
});

test("api client: timeoutMs aborts a hung request with a timeout error", async () => {
  const hang = (_u, init) => new Promise((_r, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason)));
  const api = createApi({ baseUrl: "/api/v1", fetchImpl: hang, contract: "mock" });
  await assert.rejects(api.request("GET", "/admin/monitoring/health", { timeoutMs: 30 }), (e) => e.code === "timeout" && e.status === 0);
});
