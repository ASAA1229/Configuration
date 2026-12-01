// Structured log helpers: normalise container output to JSON lines and filter them for the viewer.
const LEVELS = { trace: 10, debug: 20, info: 30, warn: 40, warning: 40, error: 50, fatal: 60 };
export const levelNumber = (l) => LEVELS[String(l ?? "info").toLowerCase()] ?? 30;

// Turns one raw log line into { time, level, service, msg, ...fields }. JSON lines keep their fields; plain text
// (for example Keycloak's console output) is wrapped, with the level guessed from the text.
export function normalizeLine(raw, service, fallbackTime = new Date().toISOString()) {
  const line = raw.replace(/\r$/, "");
  if (!line.trim()) return null;
  try {
    const o = JSON.parse(line);
    if (o && typeof o === "object" && !Array.isArray(o)) {
      const level = typeof o.level === "number" ? (o.level >= 50 ? "error" : o.level >= 40 ? "warn" : o.level >= 30 ? "info" : "debug") : String(o.level ?? "info").toLowerCase();
      return { time: o.time ?? o.timestamp ?? o.ts ?? fallbackTime, level, service, msg: o.msg ?? o.message ?? "", ...o, ...{ level, service } };
    }
  } catch { /* plain text */ }
  const ts = /^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?)/.exec(line)?.[1];
  const lvl = /\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|SEVERE)\b/.exec(line)?.[1]?.toLowerCase();
  return { time: ts ? new Date(ts.replace(" ", "T").replace(",", ".") + (ts.endsWith("Z") ? "" : "Z")).toISOString() : fallbackTime, level: lvl === "severe" ? "error" : (lvl ?? "info"), service, msg: line };
}

export function parseSince(text) {
  if (!text) return null;
  const m = /^(\d+)([smhd])$/.exec(text);
  if (m) return Date.now() - Number(m[1]) * { s: 1e3, m: 6e4, h: 3.6e6, d: 8.64e7 }[m[2]];
  const t = Date.parse(text);
  if (Number.isNaN(t)) throw new Error(`bad --since value: ${text} (use 30m, 2h, 1d or an ISO date)`);
  return t;
}

export function filterRecords(records, { level, since, grep, service } = {}) {
  const min = level ? levelNumber(level) : 0;
  const from = parseSince(since);
  const re = grep ? new RegExp(grep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i") : null;
  return records.filter((r) => levelNumber(r.level) >= min && (!from || Date.parse(r.time) >= from) && (!service || r.service === service) && (!re || re.test(JSON.stringify(r))));
}

export const formatRecord = (r) => `${r.time} ${String(r.level).toUpperCase().padEnd(5)} ${String(r.service).padEnd(16)} ${r.msg}`;
