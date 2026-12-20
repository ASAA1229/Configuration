// Policy engine: targeting, precedence, conflict detection/resolution, effective policy, compliance and application
// evaluation. Pure functions, no I/O.
//
// Precedence (ascending specificity): organization < department < role < employee < device.
//  - Security-type policies (securityBaseline, applicationRestrictions, applicationAccess, complianceRules) merge
//    MOST RESTRICTIVE WINS regardless of level.
//  - Other types (update) use precedence: the more specific target wins.
//  - An explicit device-level override (assignment.override with an admin reason) replaces the merged value for the
//    fields it sets; an override without a reason is ignored and reported.
//  - registrySettings merges per registry value (hive\path\name): union of values, the most specific target wins
//    for the same value; any contributing policy in "enforce" makes the merged registry policy enforce.
//  - Default mode is audit. Enforcement only when a policy says enforce. A valid emergency override token forces audit.
import { clone, compareVersions } from "./util.mjs";
import { TARGET_LEVELS, validateAssignment } from "./policy-schemas.mjs";
import { verifyOverrideToken } from "./override.mjs";
import { mergeRegistryValues, registryKey } from "./registry.mjs";

export const PRECEDENCE = TARGET_LEVELS;
const SECURITY_TYPES = new Set(["securityBaseline", "applicationRestrictions", "applicationAccess", "complianceRules", "registrySettings"]);
const BOOL_OR = "or";

/** field -> merge strategy for security types. Unknown fields fall back to precedence. */
const STRATEGIES = {
  securityBaseline: { diskEncryption: BOOL_OR, defenderRealtime: BOOL_OR, firewall: BOOL_OR, screenLock: BOOL_OR, localAdminRestricted: BOOL_OR, minOsVersion: "max-version", screenLockMinutes: "min" },
  applicationRestrictions: { allowlist: "intersect", blocklist: "union", approvedChannels: "intersect", managedOnly: BOOL_OR },
  applicationAccess: { defaultAccess: "deny-wins", rules: "rules" },
  complianceRules: { requiredChecks: "union", maxReportAgeHours: "min" },
  registrySettings: { values: "registry" },
};

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const levelIndex = (l) => PRECEDENCE.indexOf(l);

function mergeRules(lists) {
  const byApp = new Map();
  for (const rules of lists) {
    for (const r of rules) {
      const cur = byApp.get(r.app);
      if (!cur) { byApp.set(r.app, clone(r)); continue; }
      cur.deny = Boolean(cur.deny || r.deny) || undefined;
      cur.requireCompliantDevice = Boolean(cur.requireCompliantDevice || r.requireCompliantDevice) || undefined;
      for (const k of ["allowDepartments", "allowRoles", "allowEmployees", "allowDevices"]) {
        if (r[k]) cur[k] = cur[k] ? cur[k].filter((x) => r[k].includes(x)) : [...r[k]];
      }
    }
  }
  return [...byApp.values()].map((r) => JSON.parse(JSON.stringify(r)));
}

// Registry values conflict per value key, not per list: two policies setting different values never conflict.
function registryConflicts(type, field, contribs) {
  const byKey = new Map();
  for (const a of contribs) for (const v of a.policy.settings[field] ?? []) {
    const k = registryKey(v);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push({ assignmentId: a.id, level: a.target.level, value: { type: v.type, data: v.data } });
  }
  const out = [];
  for (const [k, vals] of [...byKey.entries()].sort()) {
    if (vals.length > 1 && !vals.every((x) => same(x.value, vals[0].value))) out.push({ kind: "conflict", type, field: `${field}[${k}]`, values: vals, resolution: "per-value-precedence", winner: clone(vals[vals.length - 1].value) });
  }
  return out;
}

function combine(strategy, values) {
  switch (strategy) {
    case "or": return values.some(Boolean);
    case "max-version": return values.reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));
    case "min": return Math.min(...values);
    case "union": return [...new Set(values.flat())].sort();
    case "intersect": return values.reduce((a, b) => a.filter((x) => b.includes(x))).sort();
    case "deny-wins": return values.includes("deny") ? "deny" : "allow";
    case "rules": return mergeRules(values);
    case "registry": return mergeRegistryValues(values);
    default: return values[values.length - 1]; // precedence: last (most specific) wins
  }
}

/**
 * Returns true if an assignment applies to this device/employee.
 * @param {object} assignment @param {{id: string}} device @param {{id?: string, department?: string, role?: string, organization?: string}} employee
 */
export function matchesTarget(assignment, device, employee) {
  const { level, id } = assignment.target;
  if (id === "*" && level === "organization") return true;
  switch (level) {
    case "organization": return employee?.organization === id;
    case "department": return employee?.department === id;
    case "role": return employee?.role === id;
    case "employee": return employee?.id === id;
    case "device": return device?.id === id;
    default: return false;
  }
}

/**
 * Computes the effective policy for a device and its employee.
 * @param {{id: string}} device
 * @param {{id?: string, department?: string, role?: string, organization?: string}} employee
 * @param {Array<object>} assignments each `{id, policyId?, policyVersion?, policy, target:{level,id}, override?, reason?}`
 * @param {{emergencyOverride?: {token: object, publicKey: string}, now?: Date}} [opts]
 * @returns {{policy: Record<string, {mode: string, settings: object}>, sources: object[], conflicts: object[], emergencyOverride: object|null}}
 */
export function effectivePolicy(device, employee, assignments, opts = {}) {
  const conflicts = [];
  const sources = [];
  const matched = [];
  for (const a of assignments ?? []) {
    const v = validateAssignment(a);
    if (!v.valid) { conflicts.push({ kind: "invalid-assignment", assignmentId: a?.id ?? null, errors: v.errors.map((e) => `${e.path}: ${e.message}`), resolution: "ignored" }); continue; }
    if (matchesTarget(a, device, employee)) matched.push(a);
  }
  // Stable, deterministic order: specificity, then assignment id.
  matched.sort((x, y) => levelIndex(x.target.level) - levelIndex(y.target.level) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));

  const policy = {};
  const byType = new Map();
  for (const a of matched) {
    if (!byType.has(a.policy.type)) byType.set(a.policy.type, []);
    byType.get(a.policy.type).push(a);
  }
  for (const [type, list] of [...byType.entries()].sort()) {
    const normal = list.filter((a) => !a.override);
    const overrides = list.filter((a) => a.override);
    const security = SECURITY_TYPES.has(type);
    const settings = {};
    const fields = [...new Set(normal.flatMap((a) => Object.keys(a.policy.settings)))].sort();
    for (const f of fields) {
      const contribs = normal.filter((a) => f in a.policy.settings);
      const values = contribs.map((a) => a.policy.settings[f]);
      const strategy = security ? STRATEGIES[type]?.[f] ?? "precedence" : "precedence";
      settings[f] = combine(strategy, values);
      if (strategy === "registry") { conflicts.push(...registryConflicts(type, f, contribs)); continue; }
      if (contribs.length > 1 && !values.every((v) => same(v, values[0]))) {
        conflicts.push({ kind: "conflict", type, field: f, values: contribs.map((a) => ({ assignmentId: a.id, level: a.target.level, value: a.policy.settings[f] })), resolution: strategy === "precedence" ? "precedence" : "most-restrictive", winner: clone(settings[f]) });
      }
    }
    let mode = normal.some((a) => a.policy.mode === "enforce") ? "enforce" : "audit";
    if (security === false) mode = normal.length ? normal[normal.length - 1].policy.mode ?? "audit" : "audit";
    for (const o of overrides) {
      if (typeof o.reason !== "string" || !o.reason.trim()) { conflicts.push({ kind: "override-missing-reason", type, assignmentId: o.id, resolution: "ignored" }); continue; }
      for (const [f, v] of Object.entries(o.policy.settings)) {
        conflicts.push({ kind: "override", type, field: f, assignmentId: o.id, reason: o.reason, replaced: clone(settings[f] ?? null), winner: clone(v), resolution: "device-override" });
        settings[f] = clone(v);
      }
      if (o.policy.mode) mode = o.policy.mode;
    }
    policy[type] = { mode, settings };
    for (const a of list) sources.push({ assignmentId: a.id, policyId: a.policyId ?? null, policyVersion: a.policyVersion ?? null, type, level: a.target.level, targetId: a.target.id, override: Boolean(a.override) });
  }

  let emergency = null;
  if (opts.emergencyOverride?.token) {
    const r = verifyOverrideToken(opts.emergencyOverride.token, opts.emergencyOverride.publicKey, { deviceId: device?.id, now: opts.now });
    if (r.valid) {
      emergency = { id: r.payload.id, reason: r.payload.reason, expiresAt: r.payload.expiresAt };
      for (const p of Object.values(policy)) p.mode = "audit";
    } else {
      conflicts.push({ kind: "emergency-override-rejected", reason: r.reason, resolution: "ignored" });
    }
  }
  return { policy, sources, conflicts, emergencyOverride: emergency };
}

const CHECK_KEYS = { diskEncryption: "disk-encryption", defenderRealtime: "defender-realtime", firewall: "firewall", screenLock: "screen-lock", localAdminRestricted: "local-admin" };

/**
 * Evaluates a compliance report against the effective policy.
 * @param {ReturnType<typeof effectivePolicy>} effective
 * @param {{reportedAt?: string, osVersion?: string, checks: Array<{id: string, status: string, detail?: string}>}} report
 * @param {{now?: Date}} [opts]
 * @returns {{compliant: boolean, mode: string, failures: Array<{id: string, reason: string, detail?: string}>, actions: Array<{type: string, enforced: boolean, check?: string}>}}
 */
export function evaluateCompliance(effective, report, opts = {}) {
  const base = effective.policy.securityBaseline;
  const rules = effective.policy.complianceRules;
  const required = new Set(rules?.settings.requiredChecks ?? []);
  if (base) {
    for (const [k, id] of Object.entries(CHECK_KEYS)) if (base.settings[k]) required.add(id);
    if (base.settings.minOsVersion) required.add("os-min-version");
  }
  if (effective.policy.registrySettings) required.add("registry-baseline");
  const byId = new Map((report?.checks ?? []).map((c) => [c.id, c]));
  const failures = [];
  for (const id of [...required].sort()) {
    const c = byId.get(id);
    if (!c) failures.push({ id, reason: "missing" });
    else if (c.status !== "pass") failures.push({ id, reason: c.status === "fail" ? "failed" : "unknown-status", detail: c.detail });
  }
  const minOs = base?.settings.minOsVersion;
  if (minOs && report?.osVersion && compareVersions(report.osVersion, minOs) < 0 && !failures.some((f) => f.id === "os-min-version")) failures.push({ id: "os-min-version", reason: "below-minimum", detail: `${report.osVersion} < ${minOs}` });
  const maxAge = rules?.settings.maxReportAgeHours;
  if (maxAge && report?.reportedAt && (opts.now ?? new Date()).getTime() - Date.parse(report.reportedAt) > maxAge * 3600000) failures.push({ id: "report-age", reason: "stale-report" });
  const enforce = [base, rules, effective.policy.registrySettings].some((p) => p?.mode === "enforce");
  const compliant = failures.length === 0;
  const actions = compliant ? [] : [{ type: "report", enforced: false }, ...failures.map((f) => ({ type: enforce ? "restrict-access" : "log-only", enforced: enforce, check: f.id }))];
  return { compliant, mode: enforce ? "enforce" : "audit", failures, actions };
}

const norm = (s) => String(s ?? "").trim().toLowerCase();
const listHas = (list, app) => list.some((x) => norm(x) === norm(app.name) || (norm(x).startsWith("publisher:") && norm(x).slice(10) === norm(app.publisher)));

/**
 * Evaluates installed applications against application restrictions. Blocklist wins over allowlist.
 * @param {ReturnType<typeof effectivePolicy>} effective
 * @param {Array<{name: string, version?: string, publisher?: string, source?: string}>} inventory
 * @returns {{mode: string, unauthorized: object[], blocked: object[], allowed: object[], actions: object[]}}
 */
export function evaluateApplications(effective, inventory) {
  const r = effective.policy.applicationRestrictions;
  const s = r?.settings ?? {};
  const mode = r?.mode ?? "audit";
  const out = { mode, unauthorized: [], blocked: [], allowed: [], actions: [] };
  for (const app of inventory ?? []) {
    if (s.blocklist && listHas(s.blocklist, app)) { out.blocked.push({ ...app, reason: "blocklisted" }); continue; }
    const reasons = [];
    if (s.allowlist && !listHas(s.allowlist, app)) reasons.push("not-on-allowlist");
    if (s.managedOnly && app.source !== "managed") reasons.push("not-managed");
    if (s.approvedChannels && !s.approvedChannels.includes(app.source)) reasons.push("channel-not-approved");
    if (reasons.length) out.unauthorized.push({ ...app, reasons }); else out.allowed.push(app);
  }
  const act = mode === "enforce" ? "block-or-uninstall" : "log-only";
  for (const a of out.blocked) out.actions.push({ type: act, enforced: mode === "enforce", app: a.name, reason: a.reason });
  for (const a of out.unauthorized) out.actions.push({ type: mode === "enforce" ? "block" : "log-only", enforced: mode === "enforce", app: a.name, reason: a.reasons.join(",") });
  return out;
}

/**
 * Application access control: may this employee/device run or sign in to the app?
 * @param {ReturnType<typeof effectivePolicy>} effective
 * @param {{app: string, employee: object, device: object, deviceCompliant: boolean}} q
 * @returns {{allowed: boolean, enforced: boolean, reasons: string[]}}
 */
export function evaluateAppAccess(effective, q) {
  const a = effective.policy.applicationAccess;
  if (!a) return { allowed: true, enforced: false, reasons: [] };
  const rule = (a.settings.rules ?? []).find((r) => norm(r.app) === norm(q.app));
  const reasons = [];
  if (!rule) { if (a.settings.defaultAccess === "deny") reasons.push("no-rule-default-deny"); }
  else {
    if (rule.deny) reasons.push("denied");
    const dims = [["allowDepartments", q.employee?.department, "department"], ["allowRoles", q.employee?.role, "role"], ["allowEmployees", q.employee?.id, "employee"], ["allowDevices", q.device?.id, "device"]];
    for (const [k, v, label] of dims) if (rule[k] && !rule[k].includes(v)) reasons.push(`${label}-not-allowed`);
    if (rule.requireCompliantDevice && !q.deviceCompliant) reasons.push("device-not-compliant");
  }
  const violates = reasons.length > 0;
  const enforced = a.mode === "enforce";
  return { allowed: !violates || !enforced, enforced: violates && enforced, reasons };
}
