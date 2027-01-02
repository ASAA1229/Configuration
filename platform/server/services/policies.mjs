// Versioned policies, targeting assignments, rollback, and signed bundle distribution.
// Validation, diffing, effective-policy resolution and signing come from platform/core via core-adapter.mjs.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { intsOnly } from "../crypto.mjs";
import { PLATFORMS, TARGET_NAME, matches, subjectFor } from "./targeting.mjs";
import { object, oneOf, str } from "../validate.mjs";
import { createPolicyChangeService } from "./policy-changes.mjs";
import { createPolicyRolloutService } from "./policy-rollouts.mjs";

const NAME = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const TARGETS = ["all", "employee", "department", "role", "device", "os"];
const targetFor = (r, deviceId, employeeId) => (r.target_type === "all" || r.target_type === "os" ? { level: "organization", id: "*" } : { level: CORE_LEVEL[r.target_type], id: r.target_type === "device" ? deviceId : r.target_type === "employee" ? employeeId : "__matched__" });
// An OS target is organization-wide for precedence purposes; the device match itself happens in targeting.mjs.
const CORE_LEVEL = { os: "organization", all: "organization", employee: "employee", department: "department", role: "role", device: "device" };

// Settings that are stored, versioned and signed but NOT delivered to or enforced on endpoints yet. Reported as
// warnings so an admin is never told a setting is in force when it is not (see docs/CAPABILITY-REGISTER.md).
export function enforcementWarnings(document) {
  const w = [];
  const s = document?.settings ?? {};
  if (document?.type === "update") w.push({ path: "$.type", message: "update policies are stored and versioned but not delivered to endpoints: Windows Update settings are NOT enforced" });
  if (document?.type === "applicationRestrictions" && "approvedChannels" in s) w.push({ path: "$.settings.approvedChannels", message: "approvedChannels is not delivered to the agent and is NOT enforced" });
  if (document?.type === "securityBaseline" && "screenLock" in s) w.push({ path: "$.settings.screenLock", message: "screenLock (boolean) is not delivered to the agent; use screenLockMinutes, which the agent checks" });
  return w;
}

const toVersion = (r) => r && { name: r.name, version: r.version, description: r.description, document: JSON.parse(r.content), contentHash: r.content_hash, note: r.note, rolledBackFrom: r.rolled_back_from, createdBy: r.created_by, createdAt: r.created_at };

export function createPolicyService({ db, audit, signingKey, config = {}, now = () => new Date() }) {
  const ts = () => now().toISOString();

  const revision = () => Number(one(db, "SELECT value FROM meta WHERE key = 'policy_revision'").value);
  const bump = () => run(db, "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'policy_revision'");

  function checkDocument(document) {
    object(document, "document");
    const v = core.validatePolicy(document);
    if (!v.valid) throw new ApiError(422, "INVALID_POLICY", "Policy document failed validation", v.errors);
  }

  const activate = (name, version) => run(db, "INSERT INTO policy_heads(name, active_version, updated_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET active_version = excluded.active_version, updated_at = excluded.updated_at", name, version, ts());
  const rollouts = createPolicyRolloutService({ db, audit, bump, activate, now });

  function insertVersion(name, document, note, actor, extra = {}) {
    const last = one(db, "SELECT MAX(version) AS v FROM policies WHERE name = ?", name)?.v ?? 0;
    const version = last + 1;
    run(db, "INSERT INTO policies(name, version, description, content, content_hash, note, rolled_back_from, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      name, version, document.description ?? null, core.canonicalize(document), core.sha256Hex(core.canonicalize(document)), note ?? null, extra.rolledBackFrom ?? null, actor.actorId ?? "unknown", ts());
    if (!extra.staged) activate(name, version);
    bump();
    return version;
  }

  const policies = {
    list: () => all(db, "SELECT h.name, h.active_version AS activeVersion, h.updated_at AS updatedAt, p.description, (SELECT COUNT(*) FROM policies WHERE name = h.name) AS versions, (SELECT COUNT(*) FROM policy_assignments WHERE policy_name = h.name) AS assignments FROM policy_heads h JOIN policies p ON p.name = h.name AND p.version = h.active_version ORDER BY h.name").map((p) => ({ ...p, rollout: rollouts.brief(p.name) })),
    get(name) {
      const head = one(db, "SELECT * FROM policy_heads WHERE name = ?", name);
      if (!head) throw notFound("Policy");
      return { name, activeVersion: head.active_version, rollout: rollouts.brief(name), versions: all(db, "SELECT * FROM policies WHERE name = ? ORDER BY version DESC", name).map(toVersion) };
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
      if (body.rollout) throw new ApiError(422, "INVALID_ROLLOUT", "A new policy has no earlier version, so it cannot be rolled out in stages. It reaches no device until it is assigned");
      body.document ??= body.content;
      checkDocument(body.document);
      const version = tx(db, () => insertVersion(name, body.document, str(body, "note", { required: false, max: 500 }), actor));
      audit.append({ ...actor, action: "policy.create", targetType: "policy", targetId: name, detail: { version } });
      return { ...policies.version(name, version), warnings: enforcementWarnings(body.document) };
    },
    // With body.rollout ({} for the defaults) the new version reaches the devices in stages instead of all at once.
    publish(name, body, actor) {
      object(body);
      const previousVersion = policies.get(name).activeVersion;
      rollouts.assertNone(name);
      body.document ??= body.content;
      checkDocument(body.document);
      const staged = Boolean(body.rollout);
      const version = tx(db, () => {
        const v = insertVersion(name, body.document, str(body, "note", { required: false, max: 500 }), actor, { staged });
        audit.append({ ...actor, action: "policy.publish", targetType: "policy", targetId: name, detail: { version: v, ...(staged ? { staged } : {}) } });
        if (staged) rollouts.start(name, { version: v, previousVersion, body: body.rollout }, actor);
        return v;
      });
      return { ...policies.version(name, version), warnings: enforcementWarnings(body.document) };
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
      rollouts.assertNone(name);
      const version = tx(db, () => insertVersion(name, target.document, reason, actor, { rolledBackFrom: toVersionNo }));
      audit.append({ ...actor, action: "policy.rollback", targetType: "policy", targetId: name, detail: { toVersion: toVersionNo, newVersion: version, reason } });
      return policies.version(name, version);
    },
  };

  const assignments = {
    list: (policyName) => all(db, `SELECT id, policy_name AS policyName, target_type AS targetType, target_id AS targetId, ${TARGET_NAME}, created_by AS createdBy, created_at AS createdAt FROM policy_assignments ${policyName ? "WHERE policy_name = ?" : ""} ORDER BY created_at DESC`, ...(policyName ? [policyName] : [])),
    create(body, actor) {
      object(body);
      const policyName = str(body, "policyName");
      policies.get(policyName);
      const targetType = oneOf(body, "targetType", TARGETS);
      const targetId = targetType === "all" ? "*" : str(body, "targetId", { max: 200 });
      if (targetType === "os" && !PLATFORMS.includes(targetId)) throw new ApiError(422, "INVALID_TARGET", `os target must be one of ${PLATFORMS.join(", ")}`);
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

  // ---- emergency overrides (signed token; the agent forces audit mode while one is valid)
  const overrides = {
    list: () => all(db, "SELECT id, scope, device_id AS deviceId, expires_at AS expiresAt, created_by AS createdBy, created_at AS createdAt, revoked_at AS revokedAt FROM emergency_overrides ORDER BY created_at DESC"),
    create(body, actor) {
      object(body);
      const scope = oneOf(body, "scope", ["all", "device"]);
      const deviceId = scope === "device" ? str(body, "deviceId") : undefined;
      if (deviceId && !one(db, "SELECT 1 FROM devices WHERE id = ?", deviceId)) throw notFound("Device");
      const minutes = Number.isInteger(body.ttlMinutes) ? body.ttlMinutes : 60;
      let token;
      try {
        token = core.createOverrideToken({ scope, deviceId, reason: str(body, "reason", { max: 500 }), issuedBy: actor.actorId ?? "unknown", ttlMs: minutes * 60_000, now: now() }, signingKey.privateKey);
      } catch (err) {
        if (err instanceof ApiError) throw err;
        throw new ApiError(422, "INVALID_OVERRIDE", err.message);
      }
      run(db, "INSERT INTO emergency_overrides(id, scope, device_id, payload, signature, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)", token.payload.id, scope, deviceId ?? null, JSON.stringify(token.payload), token.signature, token.payload.expiresAt, actor.actorId ?? "unknown", ts());
      bump();
      audit.append({ ...actor, action: "policy.override.create", targetType: "override", targetId: token.payload.id, detail: { scope, deviceId: deviceId ?? null, reason: token.payload.reason, expiresAt: token.payload.expiresAt } });
      return { id: token.payload.id, scope, deviceId: deviceId ?? null, expiresAt: token.payload.expiresAt };
    },
    revoke(id, actor) {
      const r = one(db, "SELECT * FROM emergency_overrides WHERE id = ?", id);
      if (!r) throw notFound("Override");
      run(db, "UPDATE emergency_overrides SET revoked_at = ? WHERE id = ?", ts(), id);
      bump();
      audit.append({ ...actor, action: "policy.override.revoke", targetType: "override", targetId: id });
    },
    activeFor: (deviceId) => one(db, "SELECT * FROM emergency_overrides WHERE revoked_at IS NULL AND expires_at > ? AND (scope = 'all' OR device_id = ?) ORDER BY created_at DESC LIMIT 1", ts(), deviceId),
  };

  // Maps platform/core's effective policy onto the agent's "policies" object.
  function toAgentPolicies(eff, device, config, rows) {
    const E = eff.policy;
    const r = E.applicationRestrictions;
    const apps = { mode: r?.mode === "enforce" ? "enforce" : "audit", blocklist: r?.settings?.blocklist ?? [] };
    if (r?.settings?.allowlist) apps.allowlist = r.settings.allowlist;
    if (r?.settings?.managedOnly) apps.flagUnmanagedInstalls = true;
    const sb = E.securityBaseline?.settings ?? {};
    const compliance = {};
    if ("diskEncryption" in sb) compliance.requireDiskEncryption = sb.diskEncryption;
    if ("defenderRealtime" in sb) compliance.requireDefender = sb.defenderRealtime;
    if ("firewall" in sb) compliance.requireFirewall = sb.firewall;
    if (sb.screenLockMinutes) compliance.maxScreenLockSeconds = sb.screenLockMinutes * 60;
    if (sb.minOsVersion) {
      const parts = String(sb.minOsVersion).split(".");
      const build = Number.parseInt(parts.length >= 3 ? parts[2] : parts[0], 10);
      if (Number.isInteger(build)) compliance.minOsBuild = build;
    }
    if (sb.localAdminRestricted === true) compliance.allowedLocalAdmins = [];
    const ids = { "disk-encryption": "requireDiskEncryption", "defender-realtime": "requireDefender", firewall: "requireFirewall" };
    for (const id of E.complianceRules?.settings?.requiredChecks ?? []) if (ids[id]) compliance[ids[id]] = true;
    const out = { apps, compliance, packages: { uninstallUnassigned: Boolean(config.uninstallUnassigned) }, session: {} };
    // Registry values (Group Policy roots only; see platform/core/registry.mjs). The agent audits drift and only
    // writes when this mode is "enforce" and no emergency override or local recovery is active.
    if (E.registrySettings) out.registry = { mode: E.registrySettings.mode === "enforce" ? "enforce" : "audit", values: E.registrySettings.settings.values ?? [] };
    if (config.portalUrl?.startsWith("https://")) out.session.portalUrl = config.portalUrl;
    const ov = overrides.activeFor(device.id);
    if (ov) out.override = { token: JSON.parse(ov.payload), signature: ov.signature };
    out.meta = { deviceId: device.id, sources: [...new Map(rows.map((x) => [x.policy_name, { name: x.policy_name, version: x.version }])).values()], conflicts: eff.conflicts };
    return intsOnly(out);
  }

  // The signed policy envelope for one device. The signature is Ed25519 over canonical JSON of exactly
  // { version, issuedAt, policies } (what the Windows agent recomputes). Integers only; see intsOnly.
  // Effective (merged) policy for one device and its employee, without signing or recording a sync.
  function effectiveFor(device) {
    const s = subjectFor(db, { deviceId: device.id, employeeId: device.employee_id });
    const rows = all(db, "SELECT a.*, p.version, p.content FROM policy_assignments a JOIN policy_heads h ON h.name = a.policy_name JOIN policies p ON p.name = h.name AND p.version = h.active_version ORDER BY a.id").filter((a) => matches(a, s));
    // A policy with an open rollout: devices the rollout reached get its version instead of the active one.
    const staged = rollouts.openFor(device);
    for (const r of rows) {
      const ro = staged.get(r.policy_name);
      if (ro) Object.assign(r, one(db, "SELECT version, content FROM policies WHERE name = ? AND version = ?", ro.policy_name, ro.version), { rollout: ro });
    }
    const coreAssignments = rows.map((r) => ({
      id: r.id, policyId: r.policy_name, policyVersion: r.version, policy: JSON.parse(r.content),
      target: targetFor(r, device.id, s.employeeId),
    }));
    const eff = core.effectivePolicy({ id: device.id }, { id: s.employeeId ?? undefined, department: "__matched__", role: "__matched__" }, coreAssignments);
    return { eff, rows, subject: s };
  }

  function bundleFor(device, config = {}) {
    const { eff, rows } = effectiveFor(device);
    const payload = { version: revision(), issuedAt: ts(), policies: toAgentPolicies(eff, device, config, rows) };
    const signed = core.signBundle(payload, signingKey.privateKey);
    for (const r of rows) if (r.rollout) rollouts.delivered(r.rollout, device);
    run(db, "UPDATE devices SET last_sync_at = ?, last_policy_version = ? WHERE id = ?", ts(), payload.version, device.id);
    return { ...payload, signature: signed.signature, signatureAlg: "Ed25519", keyId: signingKey.keyId };
  }

  // Validates a policy document without saving it.
  function validateDocument(body) {
    object(body);
    const v = core.validatePolicy(body.document ?? body.content ?? {});
    return { valid: v.valid, errors: v.errors, warnings: v.valid ? enforcementWarnings(body.document ?? body.content) : [] };
  }

  // Conflicts the proposed content would create among everything currently assigned (synthetic subject matching all targets).
  function conflictsFor(name, body) {
    object(body);
    policies.get(name);
    const doc = body.document ?? body.content;
    checkDocument(doc);
    const rows = all(db, "SELECT a.*, p.version, p.content FROM policy_assignments a JOIN policy_heads h ON h.name = a.policy_name JOIN policies p ON p.name = h.name AND p.version = h.active_version ORDER BY a.id");
    const list = rows.map((r) => ({
      id: r.id, policyId: r.policy_name, policyVersion: r.version, policy: r.policy_name === name ? doc : JSON.parse(r.content),
      target: targetFor(r, "preview", "preview"),
    }));
    if (!list.some((x) => x.policyId === name)) list.push({ id: "proposed", policyId: name, policyVersion: 0, policy: doc, target: { level: "organization", id: "*" } });
    return { conflicts: core.effectivePolicy({ id: "preview" }, { id: "preview", department: "__matched__", role: "__matched__" }, list).conflicts };
  }

  // Four-eyes change control (POLICY_APPROVAL_REQUIRED=true routes every create/publish/rollback through it).
  const changes = createPolicyChangeService({ db, audit, policies, rollouts, checkDocument, namePattern: NAME, now });

  return { policies, assignments, overrides, changes, rollouts, approvalRequired: Boolean(config.policyApprovalRequired), bundleFor, effectiveFor, validateDocument, conflictsFor, revision };
}
