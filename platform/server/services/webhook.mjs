// One outbound webhook for alerts and for a SIEM feed. Off unless ALERT_WEBHOOK_URL is set.
//
// Each run: (1) collect new audit entries, device events and alerts into signed batches, (2) send the batches that are
// due. Positions in the audit log and the event table are stored in the same transaction as the batch, so nothing is
// skipped and nothing is queued twice. A batch can arrive twice when an answer is lost; its id stays the same.
// Alerts: a device drifted from the policy, a device stopped meeting the requirements, a device meets them again.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, notFound } from "../errors.mjs";
import { createWebhookClient, readWebhookSettings } from "../webhook-client.mjs";

export const WEBHOOK_KINDS = ["audit", "events", "alerts"];
const STATUSES = ["pending", "delivered", "failed"];
const BATCH = 100;            // entries in one message
const MAX_PENDING = 200;      // above this the collector waits; the entries stay in the audit log and event table
const RETRY_BASE_MS = 60_000, RETRY_MAX_MS = 60 * 60_000;
export const MAX_ATTEMPTS = 24; // 1, 2, 4 ... 32 minutes, then hourly: about 18 hours
const KEEP_DELIVERED_MS = 30 * 86_400_000, KEEP_FAILED_MS = 90 * 86_400_000;

export const retryDelayMs = (attempts) => Math.min(RETRY_BASE_MS * 2 ** (attempts - 1), RETRY_MAX_MS);

const LOG = "id, kind, items, status, attempts, next_attempt_at AS nextAttemptAt, last_attempt_at AS lastAttemptAt, last_error AS lastError, created_at AS createdAt, delivered_at AS deliveredAt";

export function createWebhookService({ db, audit, config, logger, nonCompliantDevices, now = () => new Date(), net }) {
  const settings = readWebhookSettings({ url: config.url, secret: config.secret, send: config.send ?? WEBHOOK_KINDS, kinds: WEBHOOK_KINDS });
  const on = settings.state === "on";
  const wants = (kind) => on && (config.send ?? WEBHOOK_KINDS).includes(kind);
  const send = on ? createWebhookClient({ url: settings.url, secret: config.secret, now }, net) : null;
  const ts = (ms = 0) => new Date(now().getTime() + ms).toISOString();

  const mark = (key) => one(db, "SELECT value FROM meta WHERE key = ?", key)?.value;
  const setMark = (key, value) => run(db, "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, String(value));

  function queue(kind, items) {
    const id = randomUUID(), createdAt = ts();
    const body = JSON.stringify({ version: 1, id, kind, source: "asaa-configuration", createdAt, items });
    run(db, "INSERT INTO webhook_deliveries(id, kind, items, body, next_attempt_at, created_at) VALUES (?,?,?,?,?,?)", id, kind, items.length, body, createdAt, createdAt);
    return id;
  }

  // Only what happens from the first start with the webhook on is sent, not the history.
  function begin() {
    if (mark("webhook_audit_id") === undefined) setMark("webhook_audit_id", one(db, "SELECT COALESCE(MAX(id), 0) AS v FROM audit").v);
    if (mark("webhook_event_id") === undefined) setMark("webhook_event_id", one(db, "SELECT COALESCE(MAX(id), 0) AS v FROM events").v);
  }

  const auditItem = (r) => ({ id: r.id, at: r.ts, action: r.action, actorType: r.actor_type, actorId: r.actor_id, targetType: r.target_type, targetId: r.target_id, detail: JSON.parse(r.detail), ip: r.ip, requestId: r.request_id, previousHash: r.prev_hash, hash: r.hash });
  const eventItem = (e) => ({ id: e.id, at: e.occurred_at, receivedAt: e.received_at, deviceId: e.device_id, device: e.hostname, type: e.type, severity: e.severity, data: JSON.parse(e.data) });

  // One step through a table with growing ids. Returns true when there may be more.
  function step(key, sql, each) {
    return tx(db, () => {
      const rows = all(db, sql, Number(mark(key)), BATCH);
      if (rows.length) { each(rows); setMark(key, rows.at(-1).id); }
      return rows.length === BATCH;
    });
  }

  function complianceAlerts() {
    const bad = new Map(nonCompliantDevices().map((d) => [d.id, d]));
    const known = new Map(all(db, "SELECT * FROM webhook_alerts").map((a) => [a.device_id, a]));
    const items = [];
    for (const [id, d] of bad) {
      const reasons = d.failures.map((f) => `${f.id}:${f.reason}`).sort().join(",");
      if (known.get(id)?.reasons === reasons) continue;
      items.push({ type: "compliance.failed", severity: "warning", at: ts(), deviceId: id, device: d.hostname, failures: d.failures, lastReportAt: d.reportedAt });
      run(db, "INSERT INTO webhook_alerts(device_id, reasons, since) VALUES (?,?,?) ON CONFLICT(device_id) DO UPDATE SET reasons = excluded.reasons", id, reasons, ts());
    }
    for (const [id, a] of known) {
      if (bad.has(id)) continue;
      const d = one(db, "SELECT hostname, status FROM devices WHERE id = ?", id);
      items.push({ type: "compliance.resolved", severity: "info", at: ts(), deviceId: id, device: d?.hostname ?? null, since: a.since, reason: d?.status === "approved" ? "compliant" : "device no longer approved" });
      run(db, "DELETE FROM webhook_alerts WHERE device_id = ?", id);
    }
    for (let i = 0; i < items.length; i += BATCH) queue("alerts", items.slice(i, i + BATCH));
  }

  function collect() {
    const room = () => one(db, "SELECT COUNT(*) AS n FROM webhook_deliveries WHERE status = 'pending'").n < MAX_PENDING;
    begin();
    while (room() && step("webhook_audit_id", "SELECT * FROM audit WHERE id > ? ORDER BY id LIMIT ?", (rows) => { if (wants("audit")) queue("audit", rows.map(auditItem)); }));
    while (room() && step("webhook_event_id", "SELECT events.*, (SELECT hostname FROM devices WHERE devices.id = events.device_id) AS hostname FROM events WHERE id > ? ORDER BY id LIMIT ?", (rows) => {
      const items = rows.map(eventItem);
      if (wants("events")) queue("events", items);
      const drift = items.filter((e) => e.type === "registry.drift");
      if (wants("alerts") && drift.length) queue("alerts", drift.map((e) => ({ ...e, type: "drift.detected", eventId: e.id })));
    }));
    if (wants("alerts") && room()) tx(db, complianceAlerts);
    run(db, "DELETE FROM webhook_deliveries WHERE (status = 'delivered' AND created_at < ?) OR (status = 'failed' AND created_at < ?)", ts(-KEEP_DELIVERED_MS), ts(-KEEP_FAILED_MS));
  }

  async function attempt(row) {
    const attempts = row.attempts + 1;
    try {
      await send({ id: row.id, kind: row.kind, body: row.body });
      run(db, "UPDATE webhook_deliveries SET status = 'delivered', body = NULL, attempts = ?, last_attempt_at = ?, last_error = NULL, delivered_at = ? WHERE id = ?", attempts, ts(), ts(), row.id);
      return true;
    } catch (err) {
      const error = err?.code ?? "connection_failed", over = attempts >= MAX_ATTEMPTS || row.kind === "test";
      run(db, "UPDATE webhook_deliveries SET status = ?, attempts = ?, last_attempt_at = ?, last_error = ?, next_attempt_at = ? WHERE id = ?", over ? "failed" : "pending", attempts, ts(), error, ts(retryDelayMs(attempts)), row.id);
      logger.warn("webhook delivery failed", { delivery: row.id, kind: row.kind, attempts, error, givenUp: over });
      return false;
    }
  }

  // Oldest first. A failure ends the run: the receiver is probably down, and the others stay due for the next one.
  async function sendDue({ shouldStop = () => false } = {}) {
    for (;;) {
      if (shouldStop()) return;
      const row = one(db, "SELECT * FROM webhook_deliveries WHERE status = 'pending' AND next_attempt_at <= ? ORDER BY created_at, rowid LIMIT 1", ts());
      if (!row || !(await attempt(row))) return;
    }
  }

  let current = null; // runs never overlap, so a batch is never sent twice at the same time
  const exclusive = (fn) => { const mine = (current ?? Promise.resolve()).then(fn); const settled = mine.catch(() => {}); current = settled; settled.then(() => { if (current === settled) current = null; }); return mine; };
  const runOnce = (o) => (on ? exclusive(async () => { collect(); await sendDue(o); return []; }) : Promise.resolve([])); // failures are logged per delivery

  // ---- for administrators: state and log, without the address, the secret or any content
  function status() {
    const n = Object.fromEntries(all(db, "SELECT status, COUNT(*) AS n FROM webhook_deliveries GROUP BY status").map((r) => [r.status, r.n]));
    const last = one(db, "SELECT last_error AS error, last_attempt_at AS at FROM webhook_deliveries WHERE last_attempt_at IS NOT NULL ORDER BY last_attempt_at DESC, rowid DESC LIMIT 1");
    return { state: settings.state, problem: settings.problem, host: settings.host, sends: on ? WEBHOOK_KINDS.filter(wants) : [], pending: n.pending ?? 0, failed: n.failed ?? 0, delivered: n.delivered ?? 0, lastDeliveredAt: one(db, "SELECT MAX(delivered_at) AS v FROM webhook_deliveries").v, lastError: last?.error ?? null };
  }
  function list({ status: st, limit = 50, offset = 0 } = {}) {
    if (st && !STATUSES.includes(st)) throw new ApiError(400, "VALIDATION_ERROR", `status must be one of ${STATUSES.join(", ")}`);
    const where = st ? "WHERE status = ?" : "", args = st ? [st] : [];
    return { total: one(db, `SELECT COUNT(*) AS n FROM webhook_deliveries ${where}`, ...args).n, items: all(db, `SELECT ${LOG} FROM webhook_deliveries ${where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`, ...args, limit, offset) };
  }
  const get = (id) => { const r = one(db, `SELECT ${LOG} FROM webhook_deliveries WHERE id = ?`, id); if (!r) throw notFound("Webhook delivery"); return r; };
  const requireOn = () => { if (!on) throw conflict(settings.problem ?? "The webhook is off. Set ALERT_WEBHOOK_URL and ALERT_WEBHOOK_SECRET on the server", "WEBHOOK_OFF"); };
  const attemptNow = (id) => exclusive(() => { const row = one(db, "SELECT * FROM webhook_deliveries WHERE id = ? AND status = 'pending'", id); return row && attempt(row); });

  // Sends one test message now and answers how it went.
  async function test(actor) {
    requireOn();
    const id = queue("test", [{ type: "webhook.test", at: ts() }]);
    audit.append({ ...actor, action: "webhook.test", targetType: "webhook", targetId: id });
    await attemptNow(id);
    return get(id);
  }
  // A delivery that was given up is tried again from the start.
  async function retry(id, actor) {
    requireOn();
    const d = get(id);
    if (d.status === "delivered") throw conflict("This delivery already arrived", "WEBHOOK_DELIVERED");
    run(db, "UPDATE webhook_deliveries SET status = 'pending', attempts = 0, next_attempt_at = ? WHERE id = ?", ts(), id);
    audit.append({ ...actor, action: "webhook.retry", targetType: "webhook", targetId: id });
    await attemptNow(id);
    return get(id);
  }

  return { configured: on, settings: { state: settings.state, problem: settings.problem }, begin: () => { if (on) begin(); }, run: runOnce, status, list, test, retry };
}
