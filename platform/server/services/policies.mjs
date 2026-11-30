// Versioned policies, targeting assignments, rollback, and signed bundle distribution.
// Validation, diffing, effective-policy resolution and signing come from platform/core via core-adapter.mjs.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { matches, subjectFor } from "./targeting.mjs";
import { object, oneOf, str } from "../validate.mjs";

const NAME = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const TARGETS = ["all", "employee", "department", "role", "device"];
const CORE_LEVEL = { all: "organization", employee: "employee", department: "department", role: "role", device: "device" };

const toVersion = (r) => r && { name: r.name, version: r.version, description: r.description, document: JSON.parse(r.content), contentHash: r.content_hash, note: r.note, rolledBackFrom: r.rolled_back_from, createdBy: r.created_by, createdAt: r.created_at };

export function createPolicyService({ db, audit, signingKey, now = () => new Date() }) {
  const ts = () => now().toISOString();

  const revision = () => Number(one(db, "SELECT value FROM meta WHERE key = 'policy_revision'").value);
  const bump = () => run(db, "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'policy_revision'");

  function checkDocument(document) {
    object(document, "document");
    const v = core.validatePolicy(document);
    if (!v.valid) throw new ApiError(422, "INVALID_POLICY", "Policy document failed validation", v.errors);
  }

  function insertVersion(name, document, note, actor, extra = {}) {
    const last = one(db, "SELECT MAX(version) AS v FROM policies WHERE name = ?", name)?.v ?? 0;
    const version = last + 1;
    run(db, "INSERT INTO policies(name, version, description, content, content_hash, note, rolled_back_from, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      name, version, document.description ?? null, core.canonicalize(document), core.sha256Hex(core.canonicalize(document)), note ?? null, extra.rolledBackFrom ?? null, actor.actorId ?? "unknown", ts());
    run(db, "INSERT INTO policy_heads(name, active_version, updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET active_version = excluded.active_version, updated_at = excluded.updated_at", name, version, ts());
    bump();
    return version;
  }

  const policies = {
    list: () => all(db, "SELECT h.name, h.active_version AS activeVersion, h.updated_at AS updatedAt, p.description, (SELECT COUNT(*) FROM policies WHERE name = h.name) AS versions, (SELECT COUNT(*) FROM policy_assignments WHERE policy_name = h.name) AS assignments FROM policy_heads h JOIN policies p ON p.name = h.name AND p.version = h.active_version ORDER BY h.name"),
    get(name) {
      const head = one(db, "SELECT * FROM policy_heads WHERE name = ?", name);
      if (!head) throw notFound("Policy");
      return { name, activeVersion: head.active_version, versions: all(db, "SELECT * FROM policies WHERE name = ? ORDER BY version DESC", name).map(toVersion) };
    },
    version(name, version) {
      const r = one(db, "SELECT * FROM policies WHERE name = ? AND version = ?", name, Number(version));
      if (!r) throw notFound("Policy version");
      return toVersion(r);
    },
    create(body, actor) {
      object(body);
      const name = str(body, "name", { pattern: NAME });
      if (one(db, "SELECT 1 FROM policy_heads WHERE name = ?", name)) throw conflict("A policy with this name already exists; publish a new version instead");
      checkDocument(body.document);
      const version = tx(db, () => insertVersion(name, body.document, str(body, "note", { required: false, max: 500 }), actor));
      audit.append({ ...actor, action: "policy.create", targetType: "policy", targetId: name, detail: { version } });
      return policies.version(name, version);
    },
    publish(name, body, actor) {
      object(body);
      policies.get(name);
      checkDocument(body.document);
      const version = tx(db, () => insertVersion(name, body.document, str(body, "note", { required: false, max: 500 }), actor));
      audit.append({ ...actor, action: "policy.publish", targetType: "policy", targetId: name, detail: { version } });
      return policies.version(name, version);
    },
    diff(name, from, to) {
      return { name, from: Number(from), to: Number(to), changes: core.diffPolicies(policies.version(name, from).document, policies.version(name, to).document) };
    },
    // Rollback never rewrites history: it publishes the target version's content as a new active version.
    rollback(name, body, actor) {
      object(body);
      const toVersionNo = Number(body.toVersion);
      const reason = str(body, "reason", { max: 500 });
      const target = policies.version(name, toVersionNo);
      const version = tx(db, () => insertVersion(name, target.document, reason, actor, { rolledBackFrom: toVersionNo }));
      audit.append({ ...actor, action: "policy.rollback", targetType: "policy", targetId: name, detail: { toVersion: toVersionNo, newVersion: version, reason } });
      return policies.version(name, version);
    },
  };

  const assignments = {
    list: (policyName) => all(db, `SELECT id, policy_name AS policyName, target_type AS targetType, target_id AS targetId, created_by AS createdBy, created_at AS createdAt FROM policy_assignments ${policyName ? "WHERE policy_name = ?" : ""} ORDER BY created_at DESC`, ...(policyName ? [policyName] : [])),
    create(body, actor) {
      object(body);
      const policyName = str(body, "policyName");
      policies.get(policyName);
      const targetType = oneOf(body, "targetType", TARGETS);
      const targetId = targetType === "all" ? "*" : str(body, "targetId", { max: 200 });
      const exists = { employee: "employees", department: "departments", device: "devices" }[targetType];
      if (exists && !one(db, `SELECT 1 FROM ${exists} WHERE id = ?`, targetId)) throw notFound(`Target ${targetType}`);
      if (one(db, "SELECT 1 FROM policy_assignments WHERE policy_name = ? AND target_type = ? AND target_id = ?", policyName, targetType, targetId)) throw conflict("Assignment already exists");
      const id = randomUUID();
      run(db, "INSERT INTO policy_assignments(id, policy_name, target_type, target_id, created_by, created_at) VALUES (?,?,?,?,?,?)", id, policyName, targetType, targetId, actor.actorId ?? "unknown", ts());
      bump();
      audit.append({ ...actor, action: "policy.assign", targetType: "policy", targetId: policyName, detail: { targetType, targetId } });
      return { id, policyName, targetType, targetId };
    },
    remove(id, actor) {
      const r = one(db, "SELECT * FROM policy_assignments WHERE id = ?", id);
      if (!r) throw notFound("Policy assignment");
      run(db, "DELETE FROM policy_assignments WHERE id = ?", id);
      bump();
      audit.append({ ...actor, action: "policy.unassign", targetType: "policy", targetId: r.policy_name, detail: { targetType: r.target_type, targetId: r.target_id } });
    },
  };

  // The signed bundle for one device. Signature: Ed25519 over canonical JSON of every other field.
  function bundleFor(device) {
    const s = subjectFor(db, { deviceId: device.id, employeeId: device.employee_id });
    const rows = all(db, "SELECT a.*, p.version, p.content FROM policy_assignments a JOIN policy_heads h ON h.name = a.policy_name JOIN policies p ON p.name = h.name AND p.version = h.active_version ORDER BY a.id").filter((a) => matches(a, s));
    const byName = new Map();
    for (const r of rows) byName.set(r.policy_name, { name: r.policy_name, version: r.version, document: JSON.parse(r.content) });
    const coreAssignments = rows.map((r) => ({
      id: r.id, policyId: r.policy_name, policyVersion: r.version, policy: JSON.parse(r.content),
      target: r.target_type === "all" ? { level: "organization", id: "*" } : { level: CORE_LEVEL[r.target_type], id: "__matched__" },
    }));
    const eff = core.effectivePolicy({ id: device.id }, { id: s.employeeId ?? undefined, department: "__matched__", role: "__matched__" }, coreAssignments);
    const bundle = {
      version: revision(),
      issuedAt: ts(),
      deviceId: device.id,
      policies: [...byName.values()].map((p) => ({ name: p.name, version: p.version, type: p.document.type, mode: p.document.mode ?? "audit", document: p.document })),
      effective: eff.policy,
      conflicts: eff.conflicts,
      signatureAlg: "Ed25519",
      keyId: signingKey.keyId,
    };
    const signed = core.signBundle(bundle, signingKey.privateKey);
    run(db, "UPDATE devices SET last_sync_at = ?, last_policy_version = ? WHERE id = ?", ts(), bundle.version, device.id);
    return { ...bundle, signature: signed.signature };
  }

  return { policies, assignments, bundleFor, revision };
}
