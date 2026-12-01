// Health monitoring (CFG-24): polls the health endpoints and reports up/down with latency.
//   node deploy/ops/monitor.mjs [--once] [--interval 30] [--timeout 5] [--config deploy/ops/endpoints.json]
// Exit code 0 when every endpoint is healthy, 1 when any is down (so Task Scheduler or CI can act on it). Each check is
// appended as a JSON line to deploy/local/logs/monitor.jsonl. Without --once it keeps polling every --interval seconds.
// Endpoints are loopback only by design; the config file lists name, url and the HTTP status expected.
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { defaults, parseArgs } from "./paths.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const args = parseArgs(process.argv.slice(2));
const config = JSON.parse(readFileSync(args.config ?? join(here, "endpoints.json"), "utf8"));
const timeoutMs = Number(args.timeout ?? 5) * 1000;
for (const e of config.endpoints) {
  const host = new URL(e.url).hostname;
  if (!["127.0.0.1", "localhost", "::1", "[::1]"].includes(host)) { console.error(`refusing non-loopback endpoint ${e.name}: ${e.url}`); process.exit(2); }
}

export async function checkOnce(endpoints = config.endpoints) {
  return Promise.all(endpoints.map(async (e) => {
    const started = Date.now();
    try {
      const res = await fetch(e.url, { signal: AbortSignal.timeout(timeoutMs) });
      await res.arrayBuffer();
      const ok = res.status === (e.expectStatus ?? 200);
      return { time: new Date().toISOString(), level: ok ? "info" : "error", service: "monitor", name: e.name, ok, status: res.status, ms: Date.now() - started, msg: `${e.name} ${ok ? "up" : "unexpected status " + res.status}` };
    } catch (err) {
      return { time: new Date().toISOString(), level: "error", service: "monitor", name: e.name, ok: false, status: 0, ms: Date.now() - started, msg: `${e.name} down: ${err.name === "TimeoutError" ? "timeout" : err.cause?.code ?? err.message}` };
    }
  }));
}

if (process.argv[1]?.endsWith("monitor.mjs")) {
  mkdirSync(defaults.logs, { recursive: true });
  const logFile = join(defaults.logs, "monitor.jsonl");
  do {
    const results = await checkOnce();
    for (const r of results) { appendFileSync(logFile, JSON.stringify(r) + "\n"); console.log(`${r.ok ? "UP  " : "DOWN"} ${r.name.padEnd(12)} ${String(r.status).padStart(3)} ${String(r.ms).padStart(5)} ms`); }
    process.exitCode = results.every((r) => r.ok) ? 0 : 1;
    if (!args.once) await new Promise((resolve) => setTimeout(resolve, Number(args.interval ?? 30) * 1000));
  } while (!args.once);
}
