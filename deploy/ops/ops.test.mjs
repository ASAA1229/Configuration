// Tests for the operations tooling (CFG-24): restore drill, log normalisation and filtering, health checks.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { filterRecords, formatRecord, normalizeLine, parseSince } from "./logs-lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));

test("restore drill passes (backup, verify, restore, tamper detection)", () => {
  const r = spawnSync(process.execPath, ["--no-warnings", join(here, "restore-test.mjs")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /restore test: PASS/);
});

test("JSON log lines keep their fields; plain text is wrapped with a guessed level", () => {
  const j = normalizeLine('{"time":"2026-11-29T10:00:00.000Z","level":"warn","msg":"slow","reqId":"a1"}', "config-server");
  assert.equal(j.level, "warn"); assert.equal(j.reqId, "a1"); assert.equal(j.service, "config-server");
  const p = normalizeLine("2026-11-29 10:00:01,500 ERROR [org.keycloak] (main) boom", "asaa-keycloak");
  assert.equal(p.level, "error"); assert.equal(p.time, "2026-11-29T10:00:01.500Z");
  assert.equal(normalizeLine("   ", "x"), null);
});

test("filtering by level, text, service and time", () => {
  const now = Date.now();
  const recs = [
    { time: new Date(now - 7200e3).toISOString(), level: "info", service: "a", msg: "old" },
    { time: new Date(now - 60e3).toISOString(), level: "warn", service: "a", msg: "disk low" },
    { time: new Date(now - 30e3).toISOString(), level: "error", service: "b", msg: "failed login" },
  ];
  assert.equal(filterRecords(recs, { level: "warn" }).length, 2);
  assert.equal(filterRecords(recs, { since: "1h" }).length, 2);
  assert.equal(filterRecords(recs, { grep: "LOGIN" }).length, 1);
  assert.equal(filterRecords(recs, { service: "a", level: "warn" }).length, 1);
  assert.match(formatRecord(recs[1]), /WARN\s+a\s+disk low/);
  assert.throws(() => parseSince("yesterday-ish"));
});

test("monitor reports up for 200 and down for refused connections", async () => {
  const server = createServer((req, res) => { res.statusCode = req.url === "/ok" ? 200 : 503; res.end("x"); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const { checkOnce } = await import("./monitor.mjs");
  const results = await checkOnce([{ name: "ok", url: `http://127.0.0.1:${port}/ok` }, { name: "bad", url: `http://127.0.0.1:${port}/bad` }, { name: "closed", url: "http://127.0.0.1:1/" }]);
  server.close();
  assert.deepEqual(results.map((r) => r.ok), [true, false, false]);
});
