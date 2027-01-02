// Four-eyes policy change control. A change request (create, new version, rollback) is validated when it is filed and
// applied only when a DIFFERENT administrator approves it. Approval goes through the normal versioned path
// (policies.create / publish / rollback), so history, signed bundles and rollback are unchanged. A request is refused
// at approval time if the policy moved on since it was filed (stale) or its stored content no longer matches its hash.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, forbidden, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { object, oneOf, str } from "../validate.mjs";

const KINDS = ["create", "publish", "rollback"];
const STATUSES = ["pending", "approved", "rejected", "withdrawn"];

const toRequest = (r) => r && {
  id: r.id, policyName: r.policy_name, kind: r.kind, status: r.status, document: r.content ? JSON.parse(r.content) : null, contentHash: r.content_hash,
  rollout: r.rollout ? JSON.parse(r.rollout) : null, rollbackTo: r.rollback_to, baseVersion: r.base_version, note: r.note, requestedBy: r.requested_by, requestedAt: r.requested_at,
  decidedBy: r.decided_by, decidedAt: r.decided_at, decisionNote: r.decision_note, resultVersion: r.result_version,
};

export function createPolicyChangeService({ db, audit, policies, rollouts, checkDocument, namePattern, now = () => new Date() }) {
  const ts = () => now().toISOString();
  const activeVersion = (name) => one(db, "SELECT active_version AS v FROM policy_heads WHERE name = ?", name)?.v ?? null;
  const row = (id) => {
    const r = one(db, "SELECT * FROM policy_change_requests WHERE id = ?", id);
    if (!r) throw notFound("Policy change request");
    return r;
  };

  /** File a change request. body: { policyName, kind, document? (create/publish), toVersion? (rollback), rollout? (publish: reach the devices in stages), note? (reason, required for rollback) } */
  function request(body, actor) {
    object(body);
    const kind = oneOf(body, "kind", KINDS);
    const name = str(body, "policyName", { pattern: namePattern });
    const note = str(body, "note", { required: kind === "rollback", max: 500 });
    let content = null, rollbackTo = null, base = activeVersion(name);
    if (kind === "create") {
      if (base !== null) throw conflict("A policy with this name already exists; request a new version instead");
      if (one(db, "SELECT 1 FROM policy_change_requests WHERE policy_name = ? AND kind = 'create' AND status = 'pending'", name)) throw conflict("A create request for this policy is already pending");
    } else if (base === null) throw notFound("Policy");
    else rollouts.assertNone(name);
    const staged = body.rollout ?? null;
    if (staged) {
      if (kind !== "publish") throw new ApiError(422, "INVALID_ROLLOUT", "Only a new version of a policy can be rolled out in stages");
      rollouts.plan(staged, { name });
    }
    if (kind === "rollback") {
      rollbackTo = Number(body.toVersion);
      policies.version(name, rollbackTo); // 404 when the target version does not exist
    } else {
      checkDocument(body.document);
      content = core.canonicalize(body.document);
    }
    const id = randomUUID();
    run(db, "INSERT INTO policy_change_requests(id, policy_name, kind, content, content_hash, rollback_to, base_version, note, requested_by, requested_at, rollout) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      id, name, kind, content, content ? core.sha256Hex(content) : null, rollbackTo, base, note ?? null, actor.actorId ?? "unknown", ts(), staged ? JSON.stringify(staged) : null);
    audit.append({ ...actor, action: "policy.change.request", targetType: "policy", targetId: name, detail: { requestId: id, kind, baseVersion: base, rollbackTo, ...(staged ? { staged: true } : {}) } });
    return get(id);
  }

  /** One request, with the diff of what approving it would change against the policy's current active version. */
  function get(id) {
    const r = toRequest(row(id));
    const current = activeVersion(r.policyName);
    const proposed = r.kind === "rollback" ? policies.version(r.policyName, r.rollbackTo).document : r.document;
    const before = current === null ? {} : policies.version(r.policyName, current).document;
    return { ...r, currentVersion: current, stale: r.status === "pending" && current !== r.baseVersion, changes: core.diffPolicies(before, proposed) };
  }

  function list({ status, policyName } = {}) {
    if (status && !STATUSES.includes(status)) throw new ApiError(400, "VALIDATION_ERROR", `status must be one of ${STATUSES.join(", ")}`);
    const where = [], args = [];
    if (status) { where.push("status = ?"); args.push(status); }
    if (policyName) { where.push("policy_name = ?"); args.push(policyName); }
    return all(db, `SELECT * FROM policy_change_requests ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY requested_at DESC, id`, ...args).map(toRequest);
  }

  function pending(id) {
    const r = row(id);
    if (r.status !== "pending") throw conflict(`Change request is already ${r.status}`, "CHANGE_REQUEST_CLOSED");
    return r;
  }

  function approve(id, body, actor) {
    object(body ?? {});
    const r = pending(id);
    if ((actor.actorId ?? "unknown") === r.requested_by) throw forbidden("A policy change must be approved by a different administrator (four-eyes rule)", "SELF_APPROVAL_FORBIDDEN");
    if (activeVersion(r.policy_name) !== r.base_version) throw conflict(`Policy ${r.policy_name} changed since this request was filed (was version ${r.base_version}, now ${activeVersion(r.policy_name)}); file a new request`, "STALE_CHANGE_REQUEST");
    if (r.content && core.sha256Hex(r.content) !== r.content_hash) throw new ApiError(409, "CHANGE_REQUEST_TAMPERED", "Stored request content does not match its hash; it was not applied");
    const decisionNote = str(body ?? {}, "note", { required: false, max: 500 }) ?? null;
    const provenance = `approved change ${r.id} (requested by ${r.requested_by})`.slice(0, 400);
    const noted = r.note ? `${r.note.slice(0, 500 - provenance.length - 2)}; ${provenance}` : provenance;
    const result = tx(db, () => {
      let v;
      if (r.kind === "create") v = policies.create({ name: r.policy_name, document: JSON.parse(r.content), note: noted }, actor);
      else if (r.kind === "publish") v = policies.publish(r.policy_name, { document: JSON.parse(r.content), note: noted, ...(r.rollout ? { rollout: JSON.parse(r.rollout) } : {}) }, actor);
      else v = policies.rollback(r.policy_name, { toVersion: r.rollback_to, reason: noted }, actor);
      run(db, "UPDATE policy_change_requests SET status = 'approved', decided_by = ?, decided_at = ?, decision_note = ?, result_version = ? WHERE id = ?", actor.actorId ?? "unknown", ts(), decisionNote, v.version, r.id);
      return v;
    });
    audit.append({ ...actor, action: "policy.change.approve", targetType: "policy", targetId: r.policy_name, detail: { requestId: r.id, kind: r.kind, requestedBy: r.requested_by, resultVersion: result.version } });
    return get(id);
  }

  function reject(id, body, actor) {
    object(body);
    const r = pending(id);
    if ((actor.actorId ?? "unknown") === r.requested_by) throw forbidden("Withdraw your own request instead of rejecting it", "SELF_APPROVAL_FORBIDDEN");
    const reason = str(body, "reason", { max: 500 });
    run(db, "UPDATE policy_change_requests SET status = 'rejected', decided_by = ?, decided_at = ?, decision_note = ? WHERE id = ?", actor.actorId ?? "unknown", ts(), reason, r.id);
    audit.append({ ...actor, action: "policy.change.reject", targetType: "policy", targetId: r.policy_name, detail: { requestId: r.id, reason } });
    return get(id);
  }

  function withdraw(id, actor) {
    const r = pending(id);
    if ((actor.actorId ?? "unknown") !== r.requested_by) throw forbidden("Only the requester can withdraw a change request", "NOT_REQUESTER");
    run(db, "UPDATE policy_change_requests SET status = 'withdrawn', decided_by = ?, decided_at = ? WHERE id = ?", actor.actorId ?? "unknown", ts(), r.id);
    audit.append({ ...actor, action: "policy.change.withdraw", targetType: "policy", targetId: r.policy_name, detail: { requestId: r.id } });
    return get(id);
  }

  return { request, get, list, approve, reject, withdraw };
}
