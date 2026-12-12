// Simple log viewer over the collected JSON-lines logs (CFG-24).
//   node deploy/ops/logview.mjs [--service config-server] [--level warn] [--since 2h] [--grep text] [--tail 100] [--json] [--dir <folder>]
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { filterRecords, formatRecord } from "./logs-lib.mjs";
import { defaults, parseArgs } from "./paths.mjs";

const args = parseArgs(process.argv.slice(2));
const dir = args.dir ?? defaults.logs;
if (!existsSync(dir)) { console.error(`no log folder yet: ${dir} (run collect-logs.mjs first)`); process.exit(1); }
const records = [];
for (const name of readdirSync(dir).filter((n) => n.endsWith(".jsonl"))) {
  for (const line of readFileSync(join(dir, name), "utf8").split("\n")) {
    if (!line) continue;
    try { records.push(JSON.parse(line)); } catch { /* skip a torn line */ }
  }
}
records.sort((a, b) => String(a.time).localeCompare(String(b.time)));
const shown = filterRecords(records, { level: args.level, since: args.since, grep: args.grep, service: args.service }).slice(-Number(args.tail ?? 100));
for (const r of shown) console.log(args.json ? JSON.stringify(r) : formatRecord(r));
console.error(`${shown.length} of ${records.length} record(s)`);
