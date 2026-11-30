// TEMPORARY / TEST DATA: all fixtures below are synthetic. Keys are generated at test time.
import test from "node:test";
import assert from "node:assert/strict";
import * as core from "../../core/index.mjs";

const { validatePolicy, validateAssignment, effectivePolicy, evaluateCompliance, evaluateApplications, evaluateAppAccess, createPolicyStore, diffPolicies, createOverrideToken, generateSigningKeyPair, canonicalize, signBundle, verifyBundle, PRECEDENCE } = core;

const device = { id: "dev-1" };
const employee = { id: "emp-1", department: "finance", role: "analyst", organization: "org-1" };
const pol = (type, settings, mode) => ({ type, name: `TEST ${type}`, settings, ...(mode ? { mode } : {}) });
const asg = (id, level, tid, policy, extra = {}) => ({ id, policy, target: { level, id: tid }, ...extra });

test("canonicalize sorts keys and has no whitespace", () => {
  assert.equal(canonicalize({ b: 1, a: [2, { d: 1, c: "x" }] }), '{"a":[2,{"c":"x","d":1}],"b":1}');
});

test("schema validation accepts valid and rejects invalid policies", () => {
  assert.ok(validatePolicy(pol("securityBaseline", { diskEncryption: true, minOsVersion: "10.0.19045" })).valid);
  assert.ok(!validatePolicy(pol("securityBaseline", { diskEncryption: "yes" })).valid);
  assert.ok(!validatePolicy(pol("securityBaseline", { bogus: true })).valid);
  assert.ok(!validatePolicy({ type: "nope", name: "x", settings: {} }).valid);
  assert.ok(!validatePolicy(pol("applicationRestrictions", { allowlist: [] }, "block")).valid);
  assert.ok(validateAssignment(asg("a", "organization", "org-1", pol("update", { ring: "pilot" }))).valid);
  assert.ok(!validateAssignment(asg("a", "weird", "x", pol("update", {}))).valid);
});

test("override validation: device level and reason required", () => {
  const p = pol("securityBaseline", { firewall: false });
  assert.ok(!validateAssignment(asg("o", "device", "dev-1", p, { override: true })).valid);
  assert.ok(!validateAssignment(asg("o", "department", "finance", p, { override: true, reason: "r" })).valid);
  assert.ok(validateAssignment(asg("o", "device", "dev-1", p, { override: true, reason: "legacy scanner" })).valid);
});

test("targeting precedence order and matching", () => {
  assert.deepEqual(PRECEDENCE, ["organization", "department", "role", "employee", "device"]);
  const as = [
    asg("a1", "organization", "org-1", pol("update", { ring: "all", deferDays: 7 })),
    asg("a2", "department", "finance", pol("update", { ring: "broad" })),
    asg("a3", "department", "other", pol("update", { ring: "pilot" })),
    asg("a4", "device", "dev-1", pol("update", { deferDays: 0 })),
  ];
  const e = effectivePolicy(device, employee, as);
  assert.deepEqual(e.policy.update.settings, { deferDays: 0, ring: "broad" });
  assert.deepEqual(e.sources.map((s) => s.assignmentId), ["a1", "a2", "a4"]);
  const c = e.conflicts.find((x) => x.field === "ring");
  assert.equal(c.resolution, "precedence");
  assert.equal(c.winner, "broad");
});

test("security conflicts: most restrictive wins regardless of level", () => {
  const as = [
    asg("org", "organization", "org-1", pol("securityBaseline", { diskEncryption: true, minOsVersion: "10.0.22631", screenLockMinutes: 10 })),
    asg("dep", "department", "finance", pol("securityBaseline", { diskEncryption: false, minOsVersion: "10.0.19045", screenLockMinutes: 5 })),
    asg("rs1", "role", "analyst", pol("applicationRestrictions", { blocklist: ["TorrentX"], allowlist: ["A", "B"], managedOnly: false })),
    asg("rs2", "employee", "emp-1", pol("applicationRestrictions", { blocklist: ["Y"], allowlist: ["B", "C"], managedOnly: true })),
  ];
  const e = effectivePolicy(device, employee, as);
  assert.deepEqual(e.policy.securityBaseline.settings, { diskEncryption: true, minOsVersion: "10.0.22631", screenLockMinutes: 5 });
  assert.deepEqual(e.policy.applicationRestrictions.settings, { allowlist: ["B"], blocklist: ["TorrentX", "Y"], managedOnly: true });
  assert.ok(e.conflicts.every((c) => c.resolution === "most-restrictive"));
  assert.ok(e.conflicts.length >= 4);
});

test("resolution is deterministic regardless of assignment order", () => {
  const as = [
    asg("a", "organization", "org-1", pol("securityBaseline", { screenLockMinutes: 10 })),
    asg("b", "department", "finance", pol("securityBaseline", { screenLockMinutes: 3 })),
    asg("c", "role", "analyst", pol("update", { deferDays: 1 })),
    asg("d", "employee", "emp-1", pol("update", { deferDays: 2 })),
  ];
  const e1 = effectivePolicy(device, employee, as);
  const e2 = effectivePolicy(device, employee, [...as].reverse());
  assert.deepEqual(e1, e2);
});

test("device override needs a reason; without it it is ignored and reported", () => {
  const base = asg("org", "organization", "org-1", pol("securityBaseline", { firewall: true }));
  const good = asg("ov", "device", "dev-1", pol("securityBaseline", { firewall: false }), { override: true, reason: "lab bench" });
  const e = effectivePolicy(device, employee, [base, good]);
  assert.equal(e.policy.securityBaseline.settings.firewall, false);
  const o = e.conflicts.find((c) => c.kind === "override");
  assert.equal(o.reason, "lab bench");
  assert.equal(o.replaced, true);
  const bad = asg("ov2", "device", "dev-1", pol("securityBaseline", { firewall: false }), { override: true });
  const e2 = effectivePolicy(device, employee, [base, bad]);
  assert.equal(e2.policy.securityBaseline.settings.firewall, true);
  assert.equal(e2.conflicts[0].kind, "invalid-assignment");
});

test("effectivePolicy defaults to audit and enforces only when policy says so", () => {
  const e = effectivePolicy(device, employee, [asg("a", "organization", "org-1", pol("securityBaseline", { firewall: true }))]);
  assert.equal(e.policy.securityBaseline.mode, "audit");
  const e2 = effectivePolicy(device, employee, [
    asg("a", "organization", "org-1", pol("securityBaseline", { firewall: true })),
    asg("b", "department", "finance", pol("securityBaseline", { firewall: true }, "enforce")),
  ]);
  assert.equal(e2.policy.securityBaseline.mode, "enforce");
});

const baselineEnforce = (mode) => effectivePolicy(device, employee, [
  asg("a", "organization", "org-1", pol("securityBaseline", { diskEncryption: true, defenderRealtime: true, firewall: true, screenLock: true, localAdminRestricted: true, minOsVersion: "10.0.19045" }, mode)),
]);
const passAll = ["disk-encryption", "defender-realtime", "firewall", "os-min-version", "screen-lock", "local-admin"].map((id) => ({ id, status: "pass", detail: "TEST DATA" }));

test("evaluateCompliance: compliant, failing, missing; audit vs enforce actions", () => {
  assert.deepEqual(evaluateCompliance(baselineEnforce(), { checks: passAll }).failures, []);
  const bad = passAll.filter((c) => c.id !== "screen-lock").map((c) => (c.id === "firewall" ? { ...c, status: "fail" } : c));
  const audit = evaluateCompliance(baselineEnforce(), { checks: bad });
  assert.equal(audit.compliant, false);
  assert.deepEqual(audit.failures.map((f) => [f.id, f.reason]), [["firewall", "failed"], ["screen-lock", "missing"]]);
  assert.equal(audit.mode, "audit");
  assert.ok(audit.actions.every((a) => a.enforced === false));
  const enf = evaluateCompliance(baselineEnforce("enforce"), { checks: bad });
  assert.equal(enf.mode, "enforce");
  assert.ok(enf.actions.some((a) => a.type === "restrict-access" && a.enforced));
});

test("evaluateCompliance: OS version and stale report", () => {
  const r = evaluateCompliance(baselineEnforce(), { osVersion: "10.0.18000", checks: passAll.filter((c) => c.id !== "os-min-version") });
  assert.ok(r.failures.some((f) => f.id === "os-min-version"));
  const e = effectivePolicy(device, employee, [asg("c", "organization", "org-1", pol("complianceRules", { requiredChecks: ["tpm"], maxReportAgeHours: 1 }))]);
  const s = evaluateCompliance(e, { reportedAt: "2026-01-01T00:00:00Z", checks: [{ id: "tpm", status: "pass" }] }, { now: new Date("2026-01-02T00:00:00Z") });
  assert.deepEqual(s.failures.map((f) => f.reason), ["stale-report"]);
});

const inv = [
  { name: "Microsoft Teams", version: "1", publisher: "Microsoft", source: "managed" },
  { name: "TorrentX", version: "1", publisher: "Evil", source: "web" },
  { name: "RandomTool", version: "2", publisher: "Other", source: "winget" },
];
const appPolicy = (mode, s) => effectivePolicy(device, employee, [asg("r", "organization", "org-1", pol("applicationRestrictions", s, mode))]);

test("evaluateApplications: allowlist, blocklist, channels, managed-only", () => {
  const e = appPolicy(undefined, { allowlist: ["Microsoft Teams", "TorrentX"], blocklist: ["TorrentX"], approvedChannels: ["managed"] });
  const r = evaluateApplications(e, inv);
  assert.deepEqual(r.allowed.map((a) => a.name), ["Microsoft Teams"]);
  assert.deepEqual(r.blocked.map((a) => a.name), ["TorrentX"]);
  assert.deepEqual(r.unauthorized[0].reasons, ["not-on-allowlist", "channel-not-approved"]);
  const m = evaluateApplications(appPolicy(undefined, { managedOnly: true }), inv);
  assert.deepEqual(m.unauthorized.map((a) => a.name), ["TorrentX", "RandomTool"]);
});

test("evaluateApplications: audit logs, enforce blocks", () => {
  const a = evaluateApplications(appPolicy(undefined, { blocklist: ["TorrentX"] }), inv);
  assert.equal(a.mode, "audit");
  assert.deepEqual(a.actions, [{ type: "log-only", enforced: false, app: "TorrentX", reason: "blocklisted" }]);
  const e = evaluateApplications(appPolicy("enforce", { blocklist: ["TorrentX"] }), inv);
  assert.equal(e.actions[0].enforced, true);
  assert.equal(evaluateApplications(appPolicy(undefined, { blocklist: ["publisher:evil"] }), inv).blocked.length, 1);
});

test("application access: Teams for department on compliant devices", () => {
  const rule = { app: "Microsoft Teams", allowDepartments: ["finance"], requireCompliantDevice: true };
  const mk = (mode) => effectivePolicy(device, employee, [asg("x", "organization", "org-1", pol("applicationAccess", { rules: [rule] }, mode))]);
  const q = (over) => ({ app: "Microsoft Teams", employee, device, deviceCompliant: true, ...over });
  assert.equal(evaluateAppAccess(mk("enforce"), q()).allowed, true);
  const bad = evaluateAppAccess(mk("enforce"), q({ deviceCompliant: false }));
  assert.deepEqual([bad.allowed, bad.reasons], [false, ["device-not-compliant"]]);
  assert.deepEqual(evaluateAppAccess(mk("enforce"), q({ employee: { ...employee, department: "hr" } })).reasons, ["department-not-allowed"]);
  const audit = evaluateAppAccess(mk(), q({ deviceCompliant: false }));
  assert.equal(audit.allowed, true);
  assert.equal(audit.reasons.length, 1);
});

test("emergency override forces audit; expired or wrong-key token is rejected", () => {
  const keys = generateSigningKeyPair();
  const other = generateSigningKeyPair();
  const now = new Date("2026-03-01T10:00:00Z");
  const as = [asg("a", "organization", "org-1", pol("securityBaseline", { firewall: true }, "enforce"))];
  const token = createOverrideToken({ scope: "all", reason: "bad policy rollout", issuedBy: "admin", ttlMs: 3600000, now }, keys.privateKey);
  const live = effectivePolicy(device, employee, as, { emergencyOverride: { token, publicKey: keys.publicKey }, now: new Date("2026-03-01T10:30:00Z") });
  assert.equal(live.policy.securityBaseline.mode, "audit");
  assert.equal(live.emergencyOverride.reason, "bad policy rollout");
  const expired = effectivePolicy(device, employee, as, { emergencyOverride: { token, publicKey: keys.publicKey }, now: new Date("2026-03-01T11:00:00Z") });
  assert.equal(expired.policy.securityBaseline.mode, "enforce");
  assert.equal(expired.conflicts[0].reason, "expired");
  const wrong = effectivePolicy(device, employee, as, { emergencyOverride: { token, publicKey: other.publicKey }, now });
  assert.equal(wrong.policy.securityBaseline.mode, "enforce");
  const tampered = { ...token, payload: { ...token.payload, expiresAt: "2030-01-01T00:00:00Z" } };
  assert.equal(core.verifyOverrideToken(tampered, keys.publicKey, { now }).valid, false);
  const devTok = createOverrideToken({ scope: "device", deviceId: "dev-2", reason: "r", issuedBy: "a", ttlMs: 1000, now }, keys.privateKey);
  assert.equal(core.verifyOverrideToken(devTok, keys.publicKey, { deviceId: "dev-1", now }).reason, "different device");
  assert.throws(() => createOverrideToken({ scope: "all", reason: "r", issuedBy: "a", ttlMs: 999 * 3600000 }, keys.privateKey));
});

test("policy versions are immutable; diff and rollback create new version", () => {
  const s = createPolicyStore();
  const v1 = s.create("p1", pol("securityBaseline", { firewall: true, screenLockMinutes: 10 }), { author: "admin" });
  const v2 = s.publish("p1", pol("securityBaseline", { firewall: false, minOsVersion: "10.0.1" }), { author: "admin" });
  assert.equal(v2.version, 2);
  assert.throws(() => { "use strict"; v1.content.settings.firewall = false; });
  assert.deepEqual(s.diff("p1", 1, 2).map((d) => [d.path, d.op]), [["$.settings.firewall", "change"], ["$.settings.minOsVersion", "add"], ["$.settings.screenLockMinutes", "remove"]]);
  assert.throws(() => s.rollback("p1", 1, { author: "a", reason: "" }));
  const v3 = s.rollback("p1", 1, { author: "admin", reason: "regression" });
  assert.equal(v3.version, 3);
  assert.deepEqual(v3.content, v1.content);
  assert.equal(v3.contentHash, v1.contentHash);
  assert.equal(v3.rollbackOf, 1);
  assert.equal(s.list("p1").length, 3);
  assert.throws(() => s.publish("p1", { type: "update", name: "x", settings: { ring: "nope" } }, { author: "a" }));
  assert.deepEqual(diffPolicies({ a: 1 }, { a: 1 }), []);
});

test("signed bundle verifies with pinned key and fails when tampered or wrong key", () => {
  const k = generateSigningKeyPair(), o = generateSigningKeyPair();
  const signed = signBundle({ version: 3, assignments: [{ id: "a" }] }, k.privateKey);
  assert.equal(verifyBundle(signed, k.publicKey), true);
  assert.equal(verifyBundle(signed, o.publicKey), false);
  assert.equal(verifyBundle({ ...signed, bundle: { version: 4, assignments: [{ id: "a" }] } }, k.publicKey), false);
  assert.equal(verifyBundle(null, k.publicKey), false);
  // key order in the bundle does not change the signature
  assert.equal(verifyBundle({ ...signed, bundle: { assignments: [{ id: "a" }], version: 3 } }, k.publicKey), true);
});
