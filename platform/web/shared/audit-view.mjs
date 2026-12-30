// What the Audit page asks the server for, and how one entry is named on screen and in the download. No DOM.
import { actionLabel, readable } from "./wording.mjs";

const HOUR = 3_600_000;

// The server query for the current search and filters. Exact dates and an exact event code win over the quick choices.
export function auditQuery({ q, filters = {} }, extra = {}, now = Date.now()) {
  return {
    q, outcome: filters.outcome, action: extra.action || filters.category, actor: extra.actor, targetId: extra.targetId,
    from: extra.from ?? (extra.to || !filters.period ? undefined : new Date(now - Number(filters.period) * HOUR).toISOString()), to: extra.to,
  };
}

const ACTOR_TYPES = { system: "The system", anonymous: "Not signed in", device: "A device" };
export function actorName(r, me) {
  if (r.actorName) return r.actorName;
  if (r.actorId && r.actorId === me) return "You";
  return ACTOR_TYPES[r.actorType] && (r.actorType !== "device" || !r.actorId) ? ACTOR_TYPES[r.actorType] : r.actor ?? "Unknown";
}
export const targetName = (r) => (r.targetType ? (r.targetType === "session" ? "Session" : r.targetName ?? r.targetId ?? readable(r.targetType)) : r.target || "—");

export const CSV_COLUMNS = [
  ["Time (UTC)", (r) => r.at], ["Event", (r) => actionLabel(r.action)], ["Result", (r) => readable(r.outcome)], ["Done by", (r) => r.actorName ?? r.actor], ["Done by id", (r) => r.actorId], ["About", targetName], ["About type", (r) => r.targetType], ["About id", (r) => r.targetId],
  ["Details", (r) => r.fields ?? r.detail], ["Event code", (r) => r.action], ["Address", (r) => r.ip], ["Request id", (r) => r.requestId],
];
