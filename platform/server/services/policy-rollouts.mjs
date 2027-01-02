// Staged rollout of a new policy version, with the same state machine as package and agent rollouts (platform/core
// rollout.mjs): rings (pilot, broad, all) or a percentage, pause, resume, advance, roll back, automatic stop.
//
// While a rollout is open the policy's active version stays the previous one. A device gets the new version when the
// rollout reached it, and keeps it while the rollout is paused or stopped. A policy without an open rollout behaves
// exactly as before: the active version goes to every assigned device. Every step raises the policy revision, so the
// agent, which refuses an older revision, also accepts the previous content after a roll back.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { integer, object, oneOf, str } from "../validate.mjs";
import { matches, subjectFor } from "./targeting.mjs";

// The agent reports one of these when it could not use or apply a policy it received.
const AGENT_FAILURES = new Set(["policy.rejected", "registry.rule_rejected", "registry.remediation_failed"]);

export function createPolicyRolloutService({ db, audit, bump, activate, now = () => new Date() }) {
  const ts = () => now().toISOString();
  const openRow = (name) => one(db, "SELECT * FROM policy_rollouts WHERE policy_name = ? AND open = 1", name);
  const given = (rolloutId, deviceId) => one(db, "SELECT * FROM policy_rollout_devices WHERE rollout_id = ? AND device_id = ?", rolloutId, deviceId);
  const reached = (row, device) => Boolean(given(row.id, device.id)) || core.shouldReceive(JSON.parse(row.rollout), device).eligible;

  function assertNone(name) {
    if (openRow(name)) throw conflict("This policy has a rollout in progress. Finish it or roll it back first", "POLICY_ROLLOUT_IN_PROGRESS");
  }

  // Checks a plan { strategy?, failureThreshold? } and returns the new rollout. Default: rings, starting with pilot.
  function plan(body, { id = "plan", name, version = 0, previousVersion = null, by = "system" }) {
    object(body, "rollout");
    const strategy = object(body.strategy ?? { type: "rings" }, "rollout.strategy");
    oneOf(strategy, "type", ["rings", "percentage"]);
    if (strategy.type === "percentage") integer(strategy, "percent", { min: 1, max: 100 });
    const t = body.failureThreshold === undefined ? undefined : object(body.failureThreshold, "rollout.failureThreshold");
    const failureThreshold = t && Object.fromEntries(Object.entries({ maxFailures: integer(t, "maxFailures", { required: false, min: 1 }), minSamples: integer(t, "minSamples", { required: false, min: 1 }), maxFailureRate: t.maxFailureRate }).filter(([, v]) => v !== undefined));
    if (failureThreshold?.maxFailureRate !== undefined && !(failureThreshold.maxFailureRate >= 0 && failureThreshold.maxFailureRate <= 1)) throw new ApiError(422, "INVALID_ROLLOUT", "maxFailureRate must be between 0 and 1");
    try {
      return core.createRollout({ id, target: "policy", packageId: name, version: String(version), previousVersion: previousVersion === null ? undefined : String(previousVersion), strategy, failureThreshold, by, now: now() });
    } catch (err) { throw new ApiError(422, "INVALID_ROLLOUT", err.message); }
  }

  // Called inside the transaction that stores the new version.
  function start(name, { version, previousVersion, body }, actor) {
    const id = randomUUID();
    const r = plan(body, { id, name, version, previousVersion, by: actor.actorId ?? "unknown" });
    run(db, "INSERT INTO policy_rollouts(id, policy_name, version, previous_version, rollout, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)", id, name, version, previousVersion, JSON.stringify(r), actor.actorId ?? "unknown", ts(), ts());
    audit.append({ ...actor, action: "policy_rollout.start", targetType: "policy", targetId: name, detail: { version, previousVersion, strategy: r.strategy } });
  }

  // How far it has come: approved devices the policy is assigned to, by ring.
  function progress(row) {
    const r = JSON.parse(row.rollout);
    const out = { targeted: 0, offered: 0, delivered: 0, withProblems: 0, rings: { pilot: 0, broad: 0, all: 0 } };
    const assigned = all(db, "SELECT target_type, target_id FROM policy_assignments WHERE policy_name = ?", row.policy_name);
    for (const d of all(db, "SELECT id, employee_id, ring FROM devices WHERE status = 'approved'")) {
      const s = subjectFor(db, { deviceId: d.id, employeeId: d.employee_id });
      if (!assigned.some((a) => matches(a, s))) continue;
      const g = given(row.id, d.id);
      out.targeted++;
      out.rings[core.deviceRing(r, d)]++;
      if (g || (row.open && core.shouldReceive(r, d).eligible)) out.offered++;
      if (g) out.delivered++;
      if (g?.outcome === "failure") out.withProblems++;
    }
    return out;
  }
  const view = (row) => ({ policyName: row.policy_name, ...JSON.parse(row.rollout), version: row.version, previousVersion: row.previous_version, open: Boolean(row.open), devices: progress(row), createdBy: row.created_by, createdAt: row.created_at, updatedAt: row.updated_at });

  function get(name) {
    const row = one(db, "SELECT * FROM policy_rollouts WHERE policy_name = ? ORDER BY open DESC, version DESC LIMIT 1", name);
    if (!row) throw notFound("Policy rollout");
    return view(row);
  }
  const list = () => all(db, "SELECT * FROM policy_rollouts ORDER BY created_at DESC, version DESC").map(view);
  // For policy lists and details: { version, state, strategy } of the open rollout, or null.
  function brief(name) {
    const row = openRow(name);
    if (!row) return null;
    const r = JSON.parse(row.rollout);
    return { version: row.version, state: r.state, strategy: r.strategy };
  }

  function save(row, next, { open = true } = {}) {
    run(db, "UPDATE policy_rollouts SET rollout = ?, open = ?, updated_at = ? WHERE id = ?", JSON.stringify(next), open, ts(), row.id);
  }

  function control(name, body, actor) {
    object(body);
    const action = oneOf(body, "action", ["advance", "pause", "resume", "rollback"]);
    const row = openRow(name);
    if (!row) { get(name); throw conflict("This rollout has ended. To undo a finished rollout, roll the policy back to an earlier version", "POLICY_ROLLOUT_ENDED"); }
    const cur = JSON.parse(row.rollout), by = actor.actorId ?? "unknown";
    let next;
    try {
      if (action === "advance") next = cur.strategy.type === "percentage" && cur.strategy.percent >= 100 ? core.completeRollout(cur, by, now()) : core.advance(cur, by, integer(body, "percent", { required: cur.strategy.type === "percentage", min: 1, max: 100 }), now());
      else if (action === "pause") next = core.pause(cur, by, str(body, "reason", { required: false, max: 500 }), now());
      else if (action === "resume") next = core.resume(cur, by, now());
      else next = core.rollback(cur, by, str(body, "reason", { max: 500 }), now());
    } catch (err) {
      if (err instanceof ApiError) throw err;
      throw conflict(err.message, "INVALID_ROLLOUT_ACTION");
    }
    if (next === cur) throw conflict(`Cannot ${action} a ${cur.state} rollout`, "INVALID_ROLLOUT_ACTION");
    const done = next.state === "completed";
    tx(db, () => {
      save(row, next, { open: !done && next.state !== "rolled-back" });
      if (done) activate(name, row.version);
      bump();
      audit.append({ ...actor, action: done ? "policy_rollout.complete" : `policy_rollout.${action}`, targetType: "policy", targetId: name, detail: { version: row.version, state: next.state, strategy: next.strategy, reason: body.reason ?? null } });
    });
    return get(name);
  }

  // The version a device gets instead of the active one, per policy: Map(policy name -> open rollout row).
  const openFor = (device) => new Map(all(db, "SELECT * FROM policy_rollouts WHERE open = 1").filter((row) => reached(row, device)).map((row) => [row.policy_name, row]));

  // The signed bundle that holds the new version is on its way to the device.
  function delivered(row, device) {
    if (given(row.id, device.id)) return;
    const before = one(db, "SELECT overall FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", device.id);
    run(db, "INSERT INTO policy_rollout_devices(rollout_id, device_id, delivered_at, was_compliant) VALUES (?,?,?,?)", row.id, device.id, ts(), before?.overall === "compliant");
  }

  // Results: a device that was compliant and is not any more, or an agent that could not use the policy, is a failure.
  // Enough failures stop the rollout: no further device gets the new version until somebody rolls it back.
  function result(device, outcomeOf) {
    for (const g of all(db, "SELECT g.*, p.policy_name, p.rollout FROM policy_rollout_devices g JOIN policy_rollouts p ON p.id = g.rollout_id WHERE g.device_id = ? AND p.open = 1", device.id)) {
      const hit = outcomeOf(g);
      if (!hit || (hit.outcome === g.outcome && hit.detail === g.detail)) continue;
      const cur = JSON.parse(g.rollout);
      const next = core.recordResult(cur, { deviceId: device.id, status: hit.outcome, detail: hit.detail }, now());
      tx(db, () => {
        run(db, "UPDATE policy_rollout_devices SET outcome = ?, detail = ? WHERE rollout_id = ? AND device_id = ?", hit.outcome, hit.detail, g.rollout_id, device.id);
        save({ id: g.rollout_id }, next);
        if (next.state === "halted" && cur.state !== "halted") { bump(); audit.append({ actorType: "system", action: "policy_rollout.auto_halted", targetType: "policy", targetId: g.policy_name, detail: { version: Number(cur.version), deviceId: device.id } }); }
      });
    }
  }
  const onReport = (device, overall) => overall !== "unknown" && result(device, (g) => (AGENT_FAILURES.has(g.detail) ? null : overall === "non_compliant" && g.was_compliant ? { outcome: "failure", detail: "no longer compliant" } : { outcome: "success", detail: null }));
  const onEvents = (device, events) => { const bad = events.find((e) => AGENT_FAILURES.has(e.type)); if (bad) result(device, () => ({ outcome: "failure", detail: bad.type })); };

  return { assertNone, plan, start, get, list, brief, control, openFor, delivered, onReport, onEvents };
}
