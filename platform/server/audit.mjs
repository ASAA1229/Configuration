// Append-only, hash-chained audit log. Every row stores prev_hash and hash = sha256(prev_hash + "\n" + canonical row).
// SQLite triggers reject UPDATE and DELETE; verify() detects any modification made around the triggers.

import { all, one, run, tx } from "./db.mjs";
import { canonicalJson, sha256Hex } from "./crypto.mjs";

export const GENESIS_HASH = "0".repeat(64);

const rowPayload = (r) => canonicalJson({ ts: r.ts, actor_type: r.actor_type, actor_id: r.actor_id ?? null, action: r.action, target_type: r.target_type ?? null, target_id: r.target_id ?? null, detail: r.detail, ip: r.ip ?? null, request_id: r.request_id ?? null });
const chainHash = (prev, r) => sha256Hex(`${prev}\n${rowPayload(r)}`);

// The outcome (success, failure or waiting) is derived when the log is read, from the action name and, where one action
// covers several results, from the recorded detail. The chained row itself has no outcome column. "waiting" means the
// change was only queued, or an install was not finished, when the entry was written.
const DETAIL = (key) => `COALESCE(json_extract(detail, '$.${key}'), '')`;
const FAILED = `(${["denied", "deny", "failed", "rejected", "bad_signature", "nonce_replay", "integrity_failure"].map((s) => `action LIKE '%.${s.replaceAll("_", "\\_")}' ESCAPE '\\'`).join(" OR ")} OR (action = 'install.status' AND ${DETAIL("status")} IN ('failed', 'failure', 'error', 'rolled_back')) OR (action = 'session.revoke_all' AND ${DETAIL("keycloak")} LIKE 'failed%'))`;
const WAITING = `(action LIKE '%.queued' OR (action = 'install.status' AND ${DETAIL("status")} NOT IN ('installed', 'success', 'succeeded', 'updated')) OR (action = 'session.revoke_all' AND ${DETAIL("keycloak")} = 'queued'))`;
const OUTCOME = `(CASE WHEN ${FAILED} THEN 'failure' WHEN ${WAITING} THEN 'waiting' ELSE 'success' END)`; // the filter and the shown result use this one expression
// Names are looked up when the log is read; the chained row keeps only ids.
const ACTOR_NAME = "(CASE actor_type WHEN 'device' THEN (SELECT hostname FROM devices WHERE id = audit.actor_id) ELSE (SELECT display_name FROM employees WHERE keycloak_user_id = audit.actor_id) END)";
const TARGET_NAME = `(CASE target_type
  WHEN 'employee' THEN (SELECT display_name FROM employees WHERE id = audit.target_id)
  WHEN 'device' THEN (SELECT hostname FROM devices WHERE id = audit.target_id)
  WHEN 'department' THEN (SELECT name FROM departments WHERE id = audit.target_id)
  WHEN 'application' THEN (SELECT name FROM applications WHERE id = audit.target_id)
  WHEN 'package' THEN (SELECT applications.name || ' ' || app_versions.version FROM packages JOIN app_versions ON app_versions.id = packages.app_version_id JOIN applications ON applications.id = app_versions.application_id WHERE packages.id = audit.target_id)
  END)`;
const ACTOR = `(COALESCE(actor_id, actor_type) || ' ' || COALESCE(${ACTOR_NAME}, ''))`;
const like = (s) => `%${String(s).replace(/[\\%_]/g, "\\$&")}%`;

export function createAudit(db, { now = () => new Date() } = {}) {
  function append({ actorType, actorId = null, action, targetType = null, targetId = null, detail = {}, ip = null, requestId = null }) {
    return tx(db, () => {
      const last = one(db, "SELECT hash FROM audit ORDER BY id DESC LIMIT 1");
      const prev = last?.hash ?? GENESIS_HASH;
      const row = { ts: now().toISOString(), actor_type: actorType, actor_id: actorId, action, target_type: targetType, target_id: targetId === null ? null : String(targetId), detail: canonicalJson(detail ?? {}), ip, request_id: requestId };
      const hash = chainHash(prev, row);
      const res = run(db, "INSERT INTO audit(ts, actor_type, actor_id, action, target_type, target_id, detail, ip, request_id, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        row.ts, row.actor_type, row.actor_id, row.action, row.target_type, row.target_id, row.detail, row.ip, row.request_id, prev, hash);
      // Head anchor: lets verify() notice rows removed from the tail of the chain.
      run(db, "INSERT INTO meta(key, value) VALUES ('audit_head', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", `${res.lastInsertRowid}:${hash}`);
      return { id: Number(res.lastInsertRowid), hash };
    });
  }

  // Walks the whole chain. Returns { ok, count, brokenAt?, reason? }.
  function verify() {
    let prev = GENESIS_HASH;
    let count = 0;
    let expectedId = null;
    for (const r of db.prepare("SELECT * FROM audit ORDER BY id ASC").iterate()) {
      if (expectedId !== null && r.id !== expectedId + 1) return { ok: false, count, brokenAt: r.id, reason: "missing row (sequence gap)" };
      expectedId = r.id;
      if (r.prev_hash !== prev) return { ok: false, count, brokenAt: r.id, reason: "prev_hash does not match the previous row" };
      if (chainHash(prev, r) !== r.hash) return { ok: false, count, brokenAt: r.id, reason: "row content does not match its hash" };
      prev = r.hash;
      count++;
    }
    const anchor = one(db, "SELECT value FROM meta WHERE key = 'audit_head'")?.value;
    if (anchor && anchor !== `${expectedId}:${prev}`) return { ok: false, count, brokenAt: expectedId ?? 0, reason: "chain head does not match the recorded head (rows removed from the end)" };
    return { ok: true, count, head: prev };
  }

  function search({ actor, actorContains, action, actionPrefix, targetType, targetId, outcome, q, qDetail = true, from, to, limit = 100, offset = 0 } = {}) {
    const where = [];
    const params = [];
    if (actor) { where.push("actor_id = ?"); params.push(actor); }
    if (actorContains) { where.push(`(${ACTOR} LIKE ? ESCAPE '\\')`); params.push(like(actorContains)); }
    if (q) { where.push(`(${ACTOR} LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target_type LIKE ? ESCAPE '\\' OR target_id LIKE ? ESCAPE '\\' OR ${TARGET_NAME} LIKE ? ESCAPE '\\'${qDetail ? " OR detail LIKE ? ESCAPE '\\' OR request_id LIKE ? ESCAPE '\\'" : ""})`); params.push(...Array(qDetail ? 7 : 5).fill(like(q))); }
    if (outcome) { where.push(`${OUTCOME} = ?`); params.push(outcome); }
    if (action) { where.push("action = ?"); params.push(action); }
    if (actionPrefix) { where.push("action LIKE ? ESCAPE '\\'"); params.push(`${actionPrefix.replace(/[\\%_]/g, "\\$&")}%`); }
    if (targetType) { where.push("target_type = ?"); params.push(targetType); }
    if (targetId) { where.push("target_id = ?"); params.push(targetId); }
    if (from) { where.push("ts >= ?"); params.push(from); }
    if (to) { where.push("ts <= ?"); params.push(to); }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
    const total = one(db, `SELECT COUNT(*) AS n FROM audit ${clause}`, ...params).n;
    const rows = all(db, `SELECT audit.*, ${ACTOR_NAME} AS actor_name, ${TARGET_NAME} AS target_name, ${OUTCOME} AS outcome FROM audit ${clause} ORDER BY id DESC LIMIT ? OFFSET ?`, ...params, lim, Math.max(Number(offset) || 0, 0));
    return { total, items: rows.map((r) => ({ ...r, detail: JSON.parse(r.detail) })) };
  }

  return { append, verify, search };
}
