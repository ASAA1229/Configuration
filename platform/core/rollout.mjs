// Controlled updates and rollout (applications and the endpoint agent itself). Pure functions: every transition
// returns a NEW rollout object with a history record appended. Rings (pilot -> broad -> all) or percentage buckets.
import { createHash } from "node:crypto";
import { clone, toDate } from "./util.mjs";

export const RINGS = ["pilot", "broad", "all"];
const AUTO_RING_BOUNDS = { pilot: 5, broad: 30 }; // bucket < 5 -> pilot, < 30 -> broad, otherwise all

/**
 * Deterministic bucket in [0, 100) from rolloutId + deviceId. Stable across calls and processes.
 * @param {string} rolloutId @param {string} deviceId @returns {number}
 */
export function deviceBucket(rolloutId, deviceId) {
  const d = createHash("sha256").update(`${rolloutId}:${deviceId}`).digest();
  return (d.readUInt32BE(0) / 0x100000000) * 100;
}

/** Ring of a device: its explicit `ring` if valid, otherwise derived from the bucket. */
export function deviceRing(rollout, device) {
  if (RINGS.includes(device?.ring)) return device.ring;
  const b = deviceBucket(rollout.id, device.id);
  return b < AUTO_RING_BOUNDS.pilot ? "pilot" : b < AUTO_RING_BOUNDS.broad ? "broad" : "all";
}

const rec = (r, type, by, detail, now) => ({ ...r, history: [...r.history, { at: toDate(now).toISOString(), type, by, detail: detail ?? null }] });

/**
 * Creates a rollout.
 * @param {{id: string, target: "application"|"agent"|"policy", packageId: string, version: string, previousVersion?: string,
 *   strategy: {type: "rings", stage?: string}|{type: "percentage", percent: number},
 *   failureThreshold?: {maxFailures?: number, maxFailureRate?: number, minSamples?: number}, by?: string, now?: Date}} o
 */
export function createRollout(o) {
  if (!["application", "agent", "policy"].includes(o.target)) throw new Error("target must be application, agent or policy");
  if (o.strategy.type === "percentage" && !(o.strategy.percent >= 0 && o.strategy.percent <= 100)) throw new Error("percent must be 0-100");
  if (o.strategy.type === "rings" && o.strategy.stage && !RINGS.includes(o.strategy.stage)) throw new Error("unknown ring");
  const r = {
    id: o.id, target: o.target, packageId: o.packageId, version: o.version, previousVersion: o.previousVersion ?? null,
    strategy: o.strategy.type === "rings" ? { type: "rings", stage: o.strategy.stage ?? "pilot" } : { type: "percentage", percent: o.strategy.percent },
    failureThreshold: { maxFailures: 3, maxFailureRate: 0.2, minSamples: 5, ...(o.failureThreshold ?? {}) },
    state: "active", results: {}, history: [],
  };
  return rec(r, "created", o.by ?? "system", { version: o.version }, o.now);
}

/**
 * Should this device be offered the update now? Never when paused, halted or rolled back.
 * @returns {{eligible: boolean, reason: string, bucket: number}}
 */
export function shouldReceive(rollout, device) {
  const bucket = deviceBucket(rollout.id, device.id);
  if (rollout.state !== "active") return { eligible: false, reason: `rollout ${rollout.state}`, bucket };
  if (rollout.strategy.type === "percentage") return { eligible: bucket < rollout.strategy.percent, reason: bucket < rollout.strategy.percent ? "within percentage" : "outside percentage", bucket };
  const ok = RINGS.indexOf(deviceRing(rollout, device)) <= RINGS.indexOf(rollout.strategy.stage);
  return { eligible: ok, reason: ok ? "ring reached" : "ring not reached", bucket };
}

/**
 * What the agent should install: the new version, the previous version after a rollback, or nothing.
 * @returns {{action: "install"|"none", version?: string, reason: string}}
 */
export function offerFor(rollout, device) {
  if (rollout.state === "rolled-back") return rollout.previousVersion ? { action: "install", version: rollout.previousVersion, reason: "rollback" } : { action: "none", reason: "rolled back, no previous version" };
  const s = shouldReceive(rollout, device);
  return s.eligible ? { action: "install", version: rollout.version, reason: s.reason } : { action: "none", reason: s.reason };
}

export const pause = (r, by, reason, now) => (r.state === "active" ? rec({ ...r, state: "paused" }, "paused", by, { reason }, now) : r);
export const resume = (r, by, now) => (r.state === "paused" ? rec({ ...r, state: "active" }, "resumed", by, null, now) : r);

/** Advances to the next ring (rings) or sets a new percentage. Refused unless active. */
export function advance(r, by, arg, now) {
  if (r.state !== "active") throw new Error(`cannot advance a ${r.state} rollout`);
  if (r.strategy.type === "percentage") {
    if (!(arg >= r.strategy.percent && arg <= 100)) throw new Error("percentage can only increase up to 100");
    return rec({ ...r, strategy: { type: "percentage", percent: arg } }, "advanced", by, { percent: arg }, now);
  }
  const i = RINGS.indexOf(r.strategy.stage);
  if (i >= RINGS.length - 1) return rec({ ...r, state: "completed" }, "completed", by, null, now);
  return rec({ ...r, strategy: { type: "rings", stage: RINGS[i + 1] } }, "advanced", by, { stage: RINGS[i + 1] }, now);
}

/** Ends a rollout that has reached every device. Refused unless active. */
export function completeRollout(r, by, now) {
  if (r.state !== "active") throw new Error(`cannot complete a ${r.state} rollout`);
  return rec({ ...r, state: "completed" }, "completed", by, null, now);
}

/**
 * Records a device result and auto-halts when the failure threshold is crossed.
 * @param {object} r rollout @param {{deviceId: string, status: "success"|"failure", detail?: string}} result
 */
export function recordResult(r, result, now) {
  if (!["success", "failure"].includes(result.status)) throw new Error("status must be success or failure");
  const results = { ...r.results, [result.deviceId]: result.status };
  let next = rec({ ...r, results }, result.status, result.deviceId, { detail: result.detail ?? null }, now);
  if (next.state === "active") {
    const t = next.failureThreshold;
    const vals = Object.values(results);
    const failures = vals.filter((v) => v === "failure").length;
    const rate = failures / vals.length;
    if (failures >= t.maxFailures || (vals.length >= t.minSamples && rate > t.maxFailureRate)) {
      next = rec({ ...next, state: "halted" }, "auto-halted", "system", { failures, samples: vals.length, rate }, now);
    }
  }
  return next;
}

/** Rolls back to the previous version: devices are offered `previousVersion` from now on. */
export function rollback(r, by, reason, now) {
  if (!r.previousVersion) throw new Error("no previous version to roll back to");
  if (r.state === "rolled-back") return r;
  return rec({ ...r, state: "rolled-back" }, "rolled-back", by, { reason, to: r.previousVersion }, now);
}

/** Update history records (copy). */
export const updateHistory = (r) => clone(r.history);
