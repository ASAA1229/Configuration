// Outcome of the scheduled backups. deploy/oracle/sqlite-backup.mjs writes <BACKUP_DIR>/status.json after every run;
// the server reads it for /admin/status, the console and the service manifest, so a backup that stops is noticed.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const FILE = "status.json";
const HOUR = 3600_000;
const OFFSITE_FACTOR = 3; // a copy off the server may lag (a laptop that is off for a weekend), but not for long

export function readBackupStatus(dir) {
  try {
    const s = JSON.parse(readFileSync(join(dir, FILE), "utf8"));
    return s && typeof s === "object" && !Array.isArray(s) ? s : null;
  } catch { return null; }
}

// Merges the changed fields, so a failed run keeps the time of the last good one.
export function writeBackupStatus(dir, patch) {
  mkdirSync(dir, { recursive: true });
  const next = { ...readBackupStatus(dir), ...patch, schema: "asaa.configuration.backup-status.v1" };
  const tmp = join(dir, `.${FILE}.tmp`);
  writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n");
  renameSync(tmp, join(dir, FILE));
  return next;
}

const MESSAGES = {
  ok: "The last backup worked, is encrypted and was copied off the server.",
  not_monitored: "Backups are not checked on this server (BACKUP_MAX_AGE_HOURS is not set).",
  missing: "No backup has been recorded on this server.",
  stale: "The last backup is too old. The daily backup has stopped.",
  failed: "The last backup failed.",
  not_encrypted: "Backups are not encrypted (BACKUP_PUBLIC_KEY is not set).",
  not_copied: "No recent copy of a backup has left the server.",
};

export function backupHealth(status, { maxAgeHours, now = new Date() }) {
  const age = (iso) => { const t = Date.parse(iso ?? ""); return Number.isFinite(t) ? (now.getTime() - t) / HOUR : Infinity; };
  const state = !maxAgeHours ? "not_monitored"
    : !status?.lastSuccessAt && !status?.lastError ? "missing"
    : status.lastError ? "failed"
    : age(status.lastSuccessAt) > maxAgeHours ? "stale"
    : status.encrypted !== true ? "not_encrypted"
    : age(status.offsiteAt) > maxAgeHours * OFFSITE_FACTOR ? "not_copied"
    : "ok";
  return { ok: state === "ok" || state === "not_monitored", state, message: MESSAGES[state], lastSuccessAt: status?.lastSuccessAt ?? null, copiedOffServerAt: status?.offsiteAt ?? null, encrypted: status?.encrypted === true, maxAgeHours: maxAgeHours || null };
}
