// Hash-chained, append-only audit log structure with tamper check. Pure functions over an array of entries.
import { canonicalize, sha256Hex, toDate } from "./util.mjs";

export const GENESIS_HASH = "0".repeat(64);

const entryHash = (e) => sha256Hex(canonicalize({ seq: e.seq, ts: e.ts, actor: e.actor, action: e.action, detail: e.detail, prevHash: e.prevHash }));

/**
 * Creates the next entry for a chain (does not mutate). Each entry commits to the previous entry's hash.
 * @param {Array<object>} entries existing chain
 * @param {{actor: string, action: string, detail?: object}} event
 * @param {Date|string} [now]
 * @returns {{seq:number, ts:string, actor:string, action:string, detail:object, prevHash:string, hash:string}}
 */
export function makeAuditEntry(entries, event, now) {
  const prev = entries[entries.length - 1];
  const e = { seq: entries.length, ts: toDate(now).toISOString(), actor: event.actor, action: event.action, detail: event.detail ?? {}, prevHash: prev ? prev.hash : GENESIS_HASH };
  return { ...e, hash: entryHash(e) };
}

/**
 * Verifies a chain. Detects edited, removed, reordered or inserted entries.
 * @param {Array<object>} entries
 * @returns {{valid: boolean, brokenAt: number|null, reason: string|null}}
 */
export function verifyAuditChain(entries) {
  let prevHash = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.seq !== i) return { valid: false, brokenAt: i, reason: "sequence gap or reorder" };
    if (e.prevHash !== prevHash) return { valid: false, brokenAt: i, reason: "previous hash mismatch" };
    if (entryHash(e) !== e.hash) return { valid: false, brokenAt: i, reason: "entry content does not match its hash" };
    prevHash = e.hash;
  }
  return { valid: true, brokenAt: null, reason: null };
}

/**
 * In-memory append-only log. `entries` returns a copy; there is no update or delete.
 * @returns {{append(event: {actor:string, action:string, detail?:object}, now?: Date): object, entries(): object[], verify(): ReturnType<typeof verifyAuditChain>, head(): string}}
 */
export function createAuditLog(initial = []) {
  const chain = [...initial];
  return {
    append(event, now) { const e = Object.freeze(makeAuditEntry(chain, event, now)); chain.push(e); return e; },
    entries: () => chain.map((e) => ({ ...e })),
    verify: () => verifyAuditChain(chain),
    head: () => (chain.length ? chain[chain.length - 1].hash : GENESIS_HASH),
  };
}
