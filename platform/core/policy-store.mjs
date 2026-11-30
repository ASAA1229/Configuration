// Policy versioning: immutable versions, diff, rollback (rollback creates a NEW version with the old content),
// and signed policy bundles.
import { clone, deepFreeze, hashJson, signJson, verifyJson, toDate } from "./util.mjs";
import { validatePolicy } from "./policy-schemas.mjs";

/**
 * Structural diff between two JSON values. Paths use dot/bracket notation rooted at "$".
 * @param {unknown} a @param {unknown} b @param {string} [path]
 * @returns {Array<{path: string, op: "add"|"remove"|"change", before?: unknown, after?: unknown}>}
 */
export function diffPolicies(a, b, path = "$") {
  const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);
  if (isObj(a) && isObj(b)) {
    const out = [];
    for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      if (!(k in b)) out.push({ path: `${path}.${k}`, op: "remove", before: a[k] });
      else if (!(k in a)) out.push({ path: `${path}.${k}`, op: "add", after: b[k] });
      else out.push(...diffPolicies(a[k], b[k], `${path}.${k}`));
    }
    return out;
  }
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ path, op: "change", before: a, after: b }];
}

/**
 * Creates an in-memory versioned policy store. Versions are deep-frozen and never modified.
 * @returns {{
 *  create(id: string, content: object, meta: {author: string, now?: Date}): object,
 *  publish(id: string, content: object, meta: {author: string, now?: Date}): object,
 *  get(id: string, version?: number): object,
 *  list(id: string): object[],
 *  diff(id: string, fromVersion: number, toVersion: number): object[],
 *  rollback(id: string, toVersion: number, meta: {author: string, reason: string, now?: Date}): object
 * }}
 */
export function createPolicyStore() {
  const policies = new Map();
  const add = (id, content, meta, extra = {}) => {
    const v = validatePolicy(content);
    if (!v.valid) throw new Error(`invalid policy: ${v.errors.map((e) => `${e.path} ${e.message}`).join("; ")}`);
    const versions = policies.get(id) ?? [];
    const rec = deepFreeze({ id, version: versions.length + 1, content: clone(content), contentHash: hashJson(content), author: meta.author, createdAt: toDate(meta.now).toISOString(), ...extra });
    versions.push(rec);
    policies.set(id, versions);
    return rec;
  };
  const get = (id, version) => {
    const vs = policies.get(id);
    if (!vs) throw new Error(`unknown policy ${id}`);
    const rec = version === undefined ? vs[vs.length - 1] : vs[version - 1];
    if (!rec) throw new Error(`unknown version ${version} of ${id}`);
    return rec;
  };
  return {
    create(id, content, meta) { if (policies.has(id)) throw new Error(`policy ${id} exists`); return add(id, content, meta); },
    publish(id, content, meta) { get(id); return add(id, content, meta); },
    get,
    list: (id) => [...(policies.get(id) ?? [])],
    diff: (id, from, to) => diffPolicies(get(id, from).content, get(id, to).content),
    rollback(id, toVersion, meta) {
      if (!meta?.reason?.trim()) throw new Error("rollback needs a reason");
      const target = get(id, toVersion);
      return add(id, target.content, meta, { rollbackOf: toVersion, reason: meta.reason });
    },
  };
}

/**
 * Signs a policy bundle with Ed25519 over canonical JSON (sorted keys, no whitespace).
 * @param {object} bundle @param {string} privateKey PEM @returns {{bundle: object, signature: string, alg: "Ed25519"}}
 */
export function signBundle(bundle, privateKey) {
  return { bundle, signature: signJson(bundle, privateKey), alg: "Ed25519" };
}

/**
 * Verifies a signed bundle with the pinned server public key. Fails closed.
 * @param {{bundle: object, signature: string}} signed @param {string} publicKey PEM @returns {boolean}
 */
export function verifyBundle(signed, publicKey) {
  return Boolean(signed) && verifyJson(signed.bundle, signed.signature, publicKey);
}
