// Central log collection (CFG-24): pulls the container logs of the local stack into one folder as structured JSON lines
// (deploy/local/logs/<service>.jsonl, git-ignored), de-duplicated and rotated by size. No log shipping, no external service.
//   node deploy/ops/collect-logs.mjs [--services config-server,asaa-keycloak] [--since 1h] [--max-mb 20]
// Run it on a schedule (Task Scheduler every 5 minutes) or by hand; view with `node deploy/ops/logview.mjs`.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { normalizeLine } from "./logs-lib.mjs";
import { defaults, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const services = String(args.services ?? "config-server,asaa-keycloak").split(",").map((s) => s.trim()).filter(Boolean);
const maxBytes = Number(args["max-mb"] ?? 20) * 1024 * 1024;
mkdirSync(defaults.logs, { recursive: true });
const cursorFile = join(defaults.logs, ".cursor.json");
const cursor = existsSync(cursorFile) ? JSON.parse(readFileSync(cursorFile, "utf8")) : {};

for (const service of services) {
  if (!/^[a-z0-9][a-z0-9_.-]*$/i.test(service)) { console.error(`skip invalid container name ${service}`); continue; }
  const since = args.since ?? cursor[service] ?? "1h";
  const r = spawnSync("docker", ["logs", "--timestamps", "--since", since, service], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  if (r.status !== 0) { console.log(`${service}: not available (${(r.stderr || "docker error").trim().split("\n")[0]})`); continue; }
  const file = join(defaults.logs, `${service}.jsonl`);
  if (existsSync(file) && statSync(file).size > maxBytes) renameSync(file, join(defaults.logs, `${service}.${Date.now()}.jsonl`));
  let count = 0;
  for (const raw of `${r.stdout}\n${r.stderr}`.split("\n")) {
    const m = /^(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s(.*)$/.exec(raw);
    const rec = normalizeLine(m ? m[2] : raw, service, m ? m[1] : undefined);
    if (!rec) continue;
    if (m) rec.collectedTime = m[1];
    appendFileSync(file, JSON.stringify(rec) + "\n");
    count++;
  }
  cursor[service] = new Date().toISOString();
  console.log(`${service}: ${count} line(s) -> ${file}`);
}
writeFileSync(cursorFile, JSON.stringify(cursor));
