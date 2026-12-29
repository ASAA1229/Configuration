// Append-only, hash-chained audit log. Every row stores prev_hash and hash = sha256(prev_hash + "\n" + canonical row).
// SQLite triggers reject UPDATE and DELETE; verify() detects any modification made around the triggers.

import { all, one, run, tx } from "./db.mjs";
import { canonicalJson, sha256Hex } from "./crypto.mjs";

export const GENESIS_HASH = "0".repeat(64);

const rowPayload = (r) => canonicalJson({ ts: r.ts, actor_type: r.actor_type, actor_id: r.actor_id ?? null, action: r.action, target_type: r.target_type ?? null, target_id: r.target_id ?? null, detail: r.detail, ip: r.ip ?? null, request_id: r.request_id ?? null });
const chainHash = (prev, r) => sha256Hex(`${prev}\n${rowPayload(r)}`);

// The outcome is derived from the action name; the chained row itself has no outcome column.
const FAILED = `(${["denied", "failed", "rejected", "bad_signature", "nonce_replay", "integrity_failure"].map((s) => `action LIKE '%.${s.replace("_", "\\_")}' ESCAPE '\\'`).join(" OR ")})`;
const ACTOR_NAME = "(SELECT display_name FROM employees WHERE keycloak_user_id = audit.actor_id)";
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
    if (q) { where.push(`(${ACTOR} LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target_type LIKE ? ESCAPE '\\' OR target_id LIKE ? ESCAPE '\\'${qDetail ? " OR detail LIKE ? ESCAPE '\\' OR request_id LIKE ? ESCAPE '\\'" : ""})`); params.push(...Array(qDetail ? 6 : 4).fill(like(q))); }
    if (outcome) where.push(outcome === "failure" ? FAILED : `NOT ${FAILED}`);
    if (action) { where.push("action = ?"); params.push(action); }
    if (actionPrefix) { where.push("action LIKE ? ESCAPE '\\'"); params.push(`${actionPrefix.replace(/[\\%_]/g, "\\$&")}%`); }
    if (targetType) { where.push("target_type = ?"); params.push(targetType); }
    if (targetId) { where.push("target_id = ?"); params.push(targetId); }
    if (from) { where.push("ts >= ?"); params.push(from); }
    if (to) { where.push("ts <= ?"); params.push(to); }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
    const total = one(db, `SELECT COUNT(*) AS n FROM audit ${clause}`, ...params).n;
    const rows = all(db, `SELECT audit.*, ${ACTOR_NAME} AS actor_name, CASE WHEN ${FAILED} THEN 'failure' ELSE 'success' END AS outcome FROM audit ${clause} ORDER BY id DESC LIMIT ? OFFSET ?`, ...params, lim, Math.max(Number(offset) || 0, 0));
    return { total, items: rows.map((r) => ({ ...r, detail: JSON.parse(r.detail) })) };
  }

  return { append, verify, search };
}
