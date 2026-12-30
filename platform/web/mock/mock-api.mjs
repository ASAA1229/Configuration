// TEMPORARY / TEST DATA ONLY.
// An in-memory mock of the Configuration API contract v1 so the web front-ends can be developed and tested
// before (and independently of) the real backend. Every record below is fictional. It is only loaded by
// `node platform/web/dev-server.mjs --mock` and by tests; the production backend never imports it.
//
// Assumed shapes where the shared contract names a resource without a schema are documented inline with "ASSUMED".
import { randomUUID, createHash, randomBytes } from "node:crypto";

export const TEST_DATA_NOTICE = "TEMPORARY / TEST DATA: mock API, all records are fictional.";

class HttpError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}
export const MOCK_TOTP_CODE = "123456"; // TEMPORARY / TEST DATA
const bad = (m, code = "invalid_request") => new HttpError(422, code, m);
const notFound = (what) => new HttpError(404, "not_found", `${what} not found.`);
const conflict = (code, m) => new HttpError(409, code, m);

export function createMockApi({ now = () => Date.now(), autoEnrollMs = 0 } = {}) {
  const iso = (offsetMs = 0) => new Date(now() + offsetMs).toISOString();
  const MIN = 60_000, HOUR = 3_600_000, DAY = 86_400_000;
  let seq = 1000;
  const nid = (p) => `${p}-${++seq}`;

  const departments = [
    { id: "d-eng", name: "Engineering" }, { id: "d-fin", name: "Finance" },
    { id: "d-ops", name: "Operations" }, { id: "d-ppl", name: "People" },
  ];
  const deptName = (id) => departments.find((d) => d.id === id)?.name ?? "—";

  const employees = [
    ["e-1001", "Alex Admin", "alex.admin@example.test", "d-ops", "Platform administrator", "active"],
    ["e-1002", "Hana Helpdesk", "hana.helpdesk@example.test", "d-ops", "Service desk analyst", "active"],
    ["e-1003", "Mei Tanaka", "mei.tanaka@example.test", "d-eng", "Software engineer", "active"],
    ["e-1004", "Ravi Menon", "ravi.employee@example.test", "d-fin", "Financial analyst", "active"],
    ["e-1005", "Sofia Duarte", "sofia.duarte@example.test", "d-eng", "Site reliability engineer", "active"],
    ["e-1006", "Tom Okafor", "tom.okafor@example.test", "d-ppl", "People partner", "suspended"],
    ["e-1007", "Lena Fischer", "lena.fischer@example.test", "d-fin", "Accountant", "created"],
    ["e-1008", "Omar Haddad", "omar.haddad@example.test", "d-ops", "Field technician", "deactivated"],
  ].map(([id, name, email, departmentId, title, status]) => ({ id, name, email, departmentId, title, status, createdAt: iso(-90 * DAY) }));
  const empView = (e) => ({ ...e, displayName: e.name, department: deptName(e.departmentId), deviceCount: devices.filter((d) => d.ownerId === e.id).length });

  const devices = [
    ["dv-2001", "AD-LAPTOP-01", "e-1001", "windows", "11 23H2", "approved", "compliant", []],
    ["dv-2002", "HD-LAPTOP-02", "e-1002", "windows", "11 23H2", "approved", "compliant", []],
    ["dv-2003", "ENG-MBP-03", "e-1003", "macos", "14.5", "approved", "non_compliant", [{ code: "disk_encryption_off", message: "Disk encryption is not enabled." }]],
    ["dv-2004", "FIN-LAPTOP-04", "e-1004", "windows", "10 22H2", "approved", "non_compliant", [{ code: "os_outdated", message: "Operating system is out of date." }, { code: "screen_lock_missing", message: "Screen lock is not set." }]],
    ["dv-2005", "ENG-LINUX-05", "e-1005", "linux", "Ubuntu 24.04", "approved", "compliant", []],
    ["dv-2006", "PPL-LAPTOP-06", "e-1006", "windows", "11 23H2", "suspended", "unknown", []],
    ["dv-2007", "FIN-LAPTOP-07", "e-1004", "macos", "13.6", "pending", "unknown", []],
    ["dv-2008", "OPS-TABLET-08", "e-1008", "windows", "10 21H2", "revoked", "non_compliant", [{ code: "agent_unreachable", message: "The device agent has not checked in." }]],
  ].map(([id, name, ownerId, os, osVersion, status, compliance, complianceIssues], i) => ({
    id, name, ownerId, os, osVersion, status, compliance, complianceIssues,
    lastCheckInAt: status === "approved" ? iso(-(i + 1) * 7 * MIN) : status === "pending" ? null : iso(-9 * DAY),
    enrolledAt: iso(-40 * DAY), flagged: status === "suspended" || status === "revoked", flagReason: status === "suspended" ? "Owner suspended" : status === "revoked" ? "Revoked by administrator" : null,
  }));
  const devView = (d) => ({ ...d, ownerName: employees.find((e) => e.id === d.ownerId)?.name ?? "—" });

  const apps = [
    ["a-lumen", "Lumen Notes", "Lumen Labs", "Productivity", "Notes and checklists for teams.", "published", ["windows", "macos", "linux"], ["1.4.0", "1.5.2"]],
    ["a-pixel", "Pixel Forge", "Forge Works", "Design", "Image editing and asset export.", "published", ["windows", "macos"], ["3.1.0", "3.2.0"]],
    ["a-ledger", "Ledger Desk", "Ledger Co", "Finance", "Accounting workbench.", "published", ["windows"], ["8.0.1", "8.1.0"]],
    ["a-shell", "SecureShell Lite", "Shell Group", "Developer tools", "Terminal and key management.", "published", ["macos", "linux", "windows"], ["2.9.0"]],
    ["a-orbit", "Orbit Chat", "Orbit Systems", "Communication", "Team messaging.", "deprecated", ["windows", "macos", "linux"], ["6.0.0"]],
    ["a-lens", "DataLens", "Lens Analytics", "Analytics", "Dashboards and reports.", "draft", ["windows", "macos"], ["0.9.0"]],
  ].map(([id, name, vendor, category, description, lifecycle, platforms, vers]) => ({
    id, name, vendor, category, description, lifecycle, platforms,
    versions: vers.map((v, i) => ({ id: `${id}-v${v}`, version: v, status: "published", packageId: null, releasedAt: iso(-(vers.length - i) * 30 * DAY), platforms })),
    availability: { all: id !== "a-ledger" && id !== "a-pixel", departments: id === "a-ledger" ? ["d-fin"] : id === "a-pixel" ? ["d-eng", "d-ppl"] : [], platforms },
  }));
  const findApp = (id) => apps.find((a) => a.id === id) ?? (() => { throw notFound("Application"); })();

  const packages = [];
  function addPackage({ name, applicationId, version, fileName, sizeBytes, sha256, signatureStatus, signer }) {
    const p = { id: nid("pk"), name, applicationId, applicationName: findApp(applicationId).name, version, fileName, sizeBytes, sha256, signatureStatus, signer: signer ?? null, uploadedAt: iso(), contentReceived: signatureStatus !== "pending", installStatus: { pending: 0, installed: 0, failed: 0 }, assignments: [] };
    packages.push(p); return p;
  }
  addPackage({ name: "Lumen Notes 1.5.2", applicationId: "a-lumen", version: "1.5.2", fileName: "lumen-notes-1.5.2.signed.msi", sizeBytes: 48_300_000, sha256: "a".repeat(64), signatureStatus: "verified", signer: "Lumen Labs (test CA)" });
  addPackage({ name: "Ledger Desk 8.1.0", applicationId: "a-ledger", version: "8.1.0", fileName: "ledger-desk-8.1.0.signed.msi", sizeBytes: 91_200_000, sha256: "b".repeat(64), signatureStatus: "verified", signer: "Ledger Co (test CA)" });
  addPackage({ name: "DataLens 0.9.0", applicationId: "a-lens", version: "0.9.0", fileName: "datalens-0.9.0.unsigned.pkg", sizeBytes: 22_100_000, sha256: "c".repeat(64), signatureStatus: "unsigned" });

  const rollouts = [];
  function startRollout(pkg, target) {
    const total = devices.filter((d) => d.status === "approved" && matchesTarget(d, target)).length;
    const r = { id: nid("ro"), name: `${pkg.name} to ${target.label ?? target.type}`, packageId: pkg.id, applicationName: pkg.applicationName, version: pkg.version, status: total === 0 ? "completed" : "running", total, succeeded: 0, failed: 0, pending: total, startedAt: iso(), target };
    rollouts.push(r); pkg.installStatus = { pending: total, installed: 0, failed: 0 };
    return r;
  }
  function matchesTarget(d, t) {
    if (!t || t.type === "all") return true;
    if (t.type === "employee") return d.ownerId === t.id;
    if (t.type === "department") return employees.find((e) => e.id === d.ownerId)?.departmentId === t.id;
    if (t.type === "os") return d.os === t.id;
    return false;
  }
  function advance(r, pkgOf) {
    if (r.status !== "running") return;
    const step = Math.min(r.pending, 1);
    r.pending -= step;
    if (r.total >= 3 && r.failed === 0 && r.succeeded === 2) r.failed += step; else r.succeeded += step;
    if (r.pending === 0) r.status = "completed";
    const pkg = pkgOf(r); if (pkg) pkg.installStatus = { pending: r.pending, installed: r.succeeded, failed: r.failed };
  }

  const policies = [];
  function addPolicy(name, description, content, assignments = []) {
    const p = { id: nid("pol"), name, description, activeVersionId: null, versions: [], assignments };
    policies.push(p); newVersion(p, content, "Initial version", "system");
    return p;
  }
  function newVersion(p, content, note, by) {
    const v = { id: nid("pv"), number: p.versions.length + 1, createdAt: iso(), createdBy: by, note: note ?? "", content: structuredClone(content) };
    p.versions.push(v); p.activeVersionId = v.id; return v;
  }
  addPolicy("Baseline security", "Required on every managed device.", { diskEncryption: true, screenLockMinutes: 10, firewall: true }, [{ type: "all", id: "*", label: "All devices" }]);
  addPolicy("Finance workstation", "Stricter lock for finance.", { diskEncryption: true, screenLockMinutes: 5, usbStorage: "blocked" }, [{ type: "department", id: "d-fin", label: "Finance" }]);
  addPolicy("Developer tools", "Relaxed lock for engineers.", { screenLockMinutes: 20, usbStorage: "allowed" }, [{ type: "department", id: "d-eng", label: "Engineering" }]);

  const KNOWN = { diskEncryption: "boolean", screenLockMinutes: "number", firewall: "boolean", usbStorage: "string", minOsVersion: "string" };
  function validate(content) {
    const errors = [], warnings = [];
    if (!content || typeof content !== "object" || Array.isArray(content)) return { valid: false, errors: [{ path: "$", message: "Policy content must be a JSON object." }], warnings };
    for (const [k, v] of Object.entries(content)) {
      if (!(k in KNOWN)) warnings.push({ path: k, message: `Unknown setting "${k}" will be ignored by agents.` });
      else if (typeof v !== KNOWN[k]) errors.push({ path: k, message: `"${k}" must be a ${KNOWN[k]}.` });
    }
    if (typeof content.screenLockMinutes === "number" && (content.screenLockMinutes < 1 || content.screenLockMinutes > 60)) errors.push({ path: "screenLockMinutes", message: "Must be between 1 and 60." });
    if (typeof content.usbStorage === "string" && !["allowed", "blocked", "read_only"].includes(content.usbStorage)) errors.push({ path: "usbStorage", message: "Must be allowed, blocked or read_only." });
    return { valid: errors.length === 0, errors, warnings };
  }
  const flat = (o, pre = "") => Object.entries(o ?? {}).flatMap(([k, v]) => (v && typeof v === "object" && !Array.isArray(v) ? flat(v, `${pre}${k}.`) : [[`${pre}${k}`, v]]));
  function diff(a, b) {
    const A = new Map(flat(a)), B = new Map(flat(b)), out = [];
    for (const [k, v] of B) { if (!A.has(k)) out.push({ path: k, type: "added", after: v }); else if (JSON.stringify(A.get(k)) !== JSON.stringify(v)) out.push({ path: k, type: "changed", before: A.get(k), after: v }); }
    for (const [k, v] of A) if (!B.has(k)) out.push({ path: k, type: "removed", before: v });
    return out;
  }
  const overlap = (a, b) => a.type === "all" || b.type === "all" || (a.type === b.type && a.id === b.id);
  function conflictsFor(p, content) {
    const out = [];
    for (const other of policies) {
      if (other.id === p.id) continue;
      const shared = p.assignments.some((x) => other.assignments.some((y) => overlap(x, y)));
      if (!shared) continue;
      const oc = other.versions.find((v) => v.id === other.activeVersionId)?.content ?? {};
      for (const [k, v] of Object.entries(content ?? {})) if (k in oc && JSON.stringify(oc[k]) !== JSON.stringify(v)) out.push({ policyId: other.id, policyName: other.name, path: k, severity: "medium", message: `"${k}" is ${JSON.stringify(v)} here but ${JSON.stringify(oc[k])} in "${other.name}" for overlapping targets.` });
    }
    return out;
  }

  const audit = [];
  const secEvents = [
    { id: "se-1", at: iso(-3 * HOUR), severity: "high", type: "device_non_compliant", deviceId: "dv-2004", message: "FIN-LAPTOP-04 failed disk and screen-lock checks." },
    { id: "se-2", at: iso(-5 * HOUR), severity: "medium", type: "enrollment_token_expired", deviceId: null, message: "An enrollment token expired unused." },
    { id: "se-3", at: iso(-1 * DAY), severity: "low", type: "sign_in_mfa_failed", deviceId: null, message: "A sign-in failed the one-time code check." },
  ];
  const activity = [];
  function log(actor, action, target, outcome = "success", detail = "") {
    audit.unshift({ id: nid("au"), at: iso(), actor: actor?.name ?? "system", action, target, outcome, detail, requestId: randomUUID() });
  }
  log({ name: "Alex Admin" }, "policy.version.create", "Baseline security", "success", "Seed record");
  log({ name: "Hana Helpdesk" }, "device.approve", "dv-2002", "success", "Seed record");
  log({ name: "Alex Admin" }, "employee.suspend", "e-1006", "success", "Seed record");

  const tokens = []; // enrollment tokens (hashes only kept)
  const installs = new Map(); // `${deviceId}|${appId}` -> versionId
  installs.set("dv-2004|a-ledger", "a-ledger-v8.0.1");
  const requests = [];
  const sha = (s) => createHash("sha256").update(s).digest("hex");

  // ---------- helpers ----------
  function page(items, query, searchFields = [], filters = []) {
    let list = items;
    const q = String(query.q ?? "").toLowerCase();
    if (q) list = list.filter((x) => searchFields.some((f) => String(x[f] ?? "").toLowerCase().includes(q)));
    for (const f of filters) if (query[f]) list = list.filter((x) => String(x[f]) === String(query[f]));
    const pageSize = Math.min(100, Math.max(1, Number(query.pageSize) || 20));
    const p = Math.max(1, Number(query.page) || 1);
    return { items: list.slice((p - 1) * pageSize, p * pageSize), total: list.length, page: p, pageSize };
  }
  const requireRole = (roles, ...allowed) => { if (!allowed.some((r) => roles.includes(r))) throw new HttpError(403, "forbidden", "Your role does not allow that action."); };
  const ADMIN = "config-admin", HELP = "config-helpdesk", EMP = "employee";
  const pkgOf = (r) => packages.find((p) => p.id === r.packageId);

  function maybeAutoEnroll() {
    if (!autoEnrollMs) return;
    for (const t of tokens) {
      if (!t.consumed && Date.parse(t.expiresAt) > now() && now() - t.issuedAt >= autoEnrollMs) {
        t.consumed = true;
        const e = employees.find((x) => x.id === t.employeeId);
        devices.push({ id: nid("dv"), name: `${e.name.split(" ")[0].toUpperCase()}-LAPTOP-NEW`, ownerId: e.id, os: "windows", osVersion: "11 23H2", status: "pending", compliance: "unknown", complianceIssues: [], lastCheckInAt: null, enrolledAt: iso(), flagged: false, flagReason: null });
        log({ name: "device agent" }, "device.enroll", e.id, "success", "Pending approval");
      }
    }
  }

  function setOwnerDevices(ownerId, status, reason) {
    let n = 0;
    for (const d of devices.filter((x) => x.ownerId === ownerId && x.status !== "rejected" && x.status !== "revoked")) { d.status = status; d.flagged = true; d.flagReason = reason; n++; }
    return n;
  }

  // ---------- routes ----------
  const routes = [];
  const route = (method, pattern, handler) => routes.push({ method, re: new RegExp(`^${pattern.replace(/:(\w+)/g, "(?<$1>[^/]+)")}$`), handler });

  // MFA (TEMPORARY / TEST DATA: the accepted code is always MOCK_TOTP_CODE; the real server verifies RFC 6238 codes)
  const mfa = new Map();
  const sessionsRevoked = new Map();
  const mfaView = (id) => { const f = mfa.get(id); return { enrolled: f?.status === "active", pending: f?.status === "pending", recoveryCodesRemaining: f?.status === "active" ? f.codes.length : 0 }; };
  const newCodes = () => Array.from({ length: 10 }, () => { const t = randomBytes(5).toString("hex").toUpperCase().slice(0, 10); return `${t.slice(0, 5)}-${t.slice(5)}`; });
  route("GET", "/me/mfa", ({ claims, roles }) => { requireRole(roles, EMP, ADMIN, HELP); return mfaView(meEmployee(claims).id); });
  route("POST", "/me/mfa/enroll", ({ claims, roles }) => {
    requireRole(roles, EMP, ADMIN, HELP); const e = meEmployee(claims);
    if (mfa.get(e.id)?.status === "active") throw conflict("mfa_already_enrolled", "MFA is already enrolled; ask an administrator to reset it.");
    const secret = "JBSWY3DPEHPK3PXP"; mfa.set(e.id, { status: "pending", secret, codes: [] });
    return { status: 201, body: { secret, otpauthUri: `otpauth://totp/ASAA%20Configuration:${encodeURIComponent(e.email)}?secret=${secret}&issuer=ASAA%20Configuration&algorithm=SHA1&digits=6&period=30`, algorithm: "SHA1", digits: 6, period: 30 } };
  });
  const badCode = () => new HttpError(401, "mfa_invalid_code", "The code is invalid or expired");
  route("POST", "/me/mfa/confirm", ({ claims, body, roles }) => {
    requireRole(roles, EMP, ADMIN, HELP); const e = meEmployee(claims); const f = mfa.get(e.id);
    if (!f || f.status !== "pending") throw conflict("mfa_not_pending", "No pending MFA enrollment.");
    if (body.code !== MOCK_TOTP_CODE) throw badCode();
    f.status = "active"; f.codes = newCodes(); return { enrolled: true, recoveryCodes: [...f.codes] };
  });
  route("POST", "/me/mfa/verify", ({ claims, body, roles }) => {
    requireRole(roles, EMP, ADMIN, HELP); const f = mfa.get(meEmployee(claims).id);
    if (f?.status !== "active") throw conflict("mfa_not_enrolled", "MFA is not enrolled.");
    if (body.code !== MOCK_TOTP_CODE) throw badCode(); return { verified: true };
  });
  route("POST", "/me/mfa/recover", ({ claims, body, roles }) => {
    requireRole(roles, EMP, ADMIN, HELP); const e = meEmployee(claims); const f = mfa.get(e.id);
    if (f?.status !== "active") throw conflict("mfa_not_enrolled", "MFA is not enrolled.");
    const code = String(body.recoveryCode ?? "").toUpperCase();
    if (!f.codes.includes(code)) throw badCode();
    mfa.delete(e.id); return { verified: true, reenrollRequired: true };
  });

  // Employees
  route("GET", "/admin/employees", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page(employees.map(empView), query, ["name", "email", "title", "department"], ["status", "departmentId"]); });
  route("POST", "/admin/employees", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN);
    body = { ...body, name: body.name ?? body.displayName }; // backend contract field is displayName
    if (!body.name?.trim() || !/^[^@\s]+@[^@\s]+$/.test(body.email ?? "")) throw bad("Name and a valid email are required.");
    if (employees.some((e) => e.email.toLowerCase() === body.email.toLowerCase())) throw conflict("duplicate_email", "An employee with that email already exists.");
    const e = { id: nid("e"), name: body.name.trim(), email: body.email.trim(), departmentId: body.departmentId || departments[0].id, title: body.title ?? "", status: "created", createdAt: iso() };
    employees.push(e); log(actor, "employee.create", e.id); return { status: 201, body: empView(e) };
  });
  route("GET", "/admin/employees/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee"); return { ...empView(e), devices: devices.filter((d) => d.ownerId === e.id).map(devView), assignments: assignmentsOf(e.id) }; });
  route("POST", "/admin/employees/:id/onboard", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
    if (e.status !== "created") throw conflict("invalid_lifecycle_transition", `Only created employees can be onboarded (status: ${e.status}).`);
    e.status = "active"; log(actor, "employee.onboard", e.id);
    return { employee: empView(e), enrollmentToken: { token: `TEST-${randomBytes(8).toString("hex")}`, expiresAt: new Date(Date.now() + 3600_000).toISOString() }, mfaEnrollmentRequired: true };
  });
  route("POST", "/admin/employees/:id/offboard", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
    e.status = "deactivated"; const n = setOwnerDevices(e.id, "revoked", "Owner offboarded"); mfa.delete(e.id); sessionsRevoked.set(e.id, (sessionsRevoked.get(e.id) ?? 0) + 1);
    log(actor, "employee.offboard", e.id, "success", body.reason ?? ""); return { employee: empView(e), devicesRevoked: n, sessions: { revoked: 1 } };
  });
  route("POST", "/admin/employees/:id/mfa/reset", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
    const had = mfa.has(e.id); mfa.delete(e.id); log(actor, "mfa.reset", e.id); return { reset: true, hadFactor: had };
  });
  route("GET", "/admin/employees/:id/mfa", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); if (!employees.some((x) => x.id === params.id)) throw notFound("Employee"); return mfaView(params.id); });
  route("POST", "/admin/employees/:id/sessions/revoke", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); if (!employees.some((x) => x.id === params.id)) throw notFound("Employee");
    sessionsRevoked.set(params.id, (sessionsRevoked.get(params.id) ?? 0) + 1); log(actor, "session.revoke_all", params.id); return { revoked: 1, keycloak: "not_linked" };
  });
  for (const m of ["PUT", "PATCH"]) route(m, "/admin/employees/:id", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); body = { ...body, name: body.name ?? body.displayName }; const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
    if (!body.name?.trim()) throw bad("Name is required.");
    Object.assign(e, { name: body.name.trim(), email: body.email ?? e.email, title: body.title ?? e.title, departmentId: body.departmentId ?? e.departmentId });
    log(actor, "employee.update", e.id); return empView(e);
  });
  route("DELETE", "/admin/employees/:id", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); const i = employees.findIndex((x) => x.id === params.id); if (i < 0) throw notFound("Employee");
    if (devices.some((d) => d.ownerId === params.id && d.status === "approved")) throw conflict("has_active_devices", "Deactivate the employee first so their approved devices are revoked.");
    employees.splice(i, 1); log(actor, "employee.delete", params.id); return { status: 204 };
  });
  for (const [verb, allowed, status] of [["activate", [ADMIN], "active"], ["suspend", [ADMIN], "suspended"], ["deactivate", [ADMIN], "deactivated"]]) {
    route("POST", `/admin/employees/:id/${verb}`, ({ params, roles, actor }) => {
      requireRole(roles, ...allowed); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
      if (e.status === status) throw conflict("already_in_state", `Employee is already ${status}.`);
      e.status = status; let flagged = 0;
      if (verb === "suspend") flagged = setOwnerDevices(e.id, "suspended", "Owner suspended");
      if (verb === "deactivate") flagged = setOwnerDevices(e.id, "revoked", "Owner deactivated");
      log(actor, `employee.${verb}`, e.id, "success", `${flagged} device(s) flagged`);
      return { employee: empView(e), accessRevoked: verb !== "activate", devicesFlagged: flagged };
    });
  }
  route("GET", "/admin/departments", ({ roles }) => { requireRole(roles, ADMIN, HELP); return { items: departments.map((d) => ({ ...d, employeeCount: employees.filter((e) => e.departmentId === d.id).length })), total: departments.length }; });
  route("POST", "/admin/departments", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN); if (!body.name?.trim()) throw bad("Department name is required.");
    const d = { id: nid("d"), name: body.name.trim() }; departments.push(d); log(actor, "department.create", d.id); return { status: 201, body: d };
  });
  // ASSUMED: assignments are policy/application targets for an employee; managed here as { type: "application"|"policy", id }.
  const employeeAssignments = new Map();
  function assignmentsOf(empId) { return employeeAssignments.get(empId) ?? []; }
  route("GET", "/admin/employees/:id/assignments", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); return { items: assignmentsOf(params.id) }; });
  route("POST", "/admin/employees/:id/assignments", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const e = employees.find((x) => x.id === params.id); if (!e) throw notFound("Employee");
    const item = body.type === "application" ? apps.find((a) => a.id === body.id) : body.type === "policy" ? policies.find((p) => p.id === body.id) : null;
    if (!item) throw bad("Choose an application or a policy to assign.");
    const list = assignmentsOf(e.id); if (list.some((a) => a.type === body.type && a.id === body.id)) throw conflict("already_assigned", "Already assigned.");
    list.push({ type: body.type, id: body.id, name: item.name }); employeeAssignments.set(e.id, list); log(actor, "assignment.create", `${e.id}:${body.id}`); return { status: 201, body: { items: list } };
  });
  route("DELETE", "/admin/employees/:id/assignments/:aid", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); employeeAssignments.set(params.id, assignmentsOf(params.id).filter((a) => a.id !== params.aid)); log(actor, "assignment.delete", `${params.id}:${params.aid}`); return { status: 204 };
  });

  // Devices
  route("GET", "/admin/devices", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); maybeAutoEnroll(); return page(devices.map(devView), query, ["name", "ownerName", "os", "osVersion"], ["status", "compliance", "os"]); });
  route("GET", "/admin/devices/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); const d = devices.find((x) => x.id === params.id); if (!d) throw notFound("Device"); return devView(d); });
  for (const [verb, allowed, to, from] of [["approve", [ADMIN], "approved", ["pending", "suspended"]], ["reject", [ADMIN], "rejected", ["pending"]], ["revoke", [ADMIN], "revoked", ["approved", "suspended"]], ["suspend", [ADMIN, HELP], "suspended", ["approved"]]]) {
    route("POST", `/admin/devices/:id/${verb}`, ({ params, roles, actor }) => {
      requireRole(roles, ...allowed); const d = devices.find((x) => x.id === params.id); if (!d) throw notFound("Device");
      if (!from.includes(d.status)) throw conflict("invalid_transition", `A ${d.status} device cannot be ${verb}d.`);
      const owner = employees.find((e) => e.id === d.ownerId);
      if (verb === "approve" && ["suspended", "deactivated"].includes(owner?.status)) throw conflict("owner_not_active", "The device owner is suspended or deactivated. Activate the employee first.");
      if (verb === "approve" && owner?.status === "created") owner.status = "active"; // first approved device completes onboarding
      d.status = to; d.flagged = to === "suspended" || to === "revoked"; d.flagReason = d.flagged ? `${verb}d by administrator` : null;
      if (to === "approved") d.lastCheckInAt = iso();
      log(actor, `device.${verb}`, d.id); return devView(d);
    });
  }

  // Enrollment tokens
  route("POST", "/admin/enrollment-tokens", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN); const e = employees.find((x) => x.id === body.employeeId); if (!e) throw bad("Choose an employee.");
    const mins = Number(body.expiresInMinutes); if (!Number.isInteger(mins) || mins < 5 || mins > 10080) throw bad("Expiry must be between 5 minutes and 7 days.");
    if (e.status === "suspended" || e.status === "deactivated") throw conflict("employee_not_active", "Activate the employee before issuing an enrollment token.");
    const token = `TEST-ENR-${randomBytes(9).toString("base64url")}`;
    const rec = { id: nid("tk"), employeeId: e.id, hash: sha(token), issuedAt: now(), expiresAt: iso(mins * MIN), consumed: false }; tokens.push(rec);
    log(actor, "enrollment.token.issue", e.id, "success", `expires in ${mins} min`);
    return { status: 201, body: { id: rec.id, employeeId: e.id, token, expiresAt: rec.expiresAt } }; // the token is returned exactly once
  });

  // Applications
  route("GET", "/admin/applications", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page(apps, query, ["name", "vendor", "category"], ["lifecycle", "category"]); });
  route("POST", "/admin/applications", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN); if (!body.name?.trim()) throw bad("Application name is required.");
    const a = { id: nid("a"), name: body.name.trim(), vendor: body.vendor ?? "", category: body.category || "General", description: body.description ?? "", lifecycle: "draft", platforms: ["windows", "macos", "linux"], versions: [], availability: { all: false, departments: [], platforms: ["windows", "macos", "linux"] } };
    apps.push(a); log(actor, "application.create", a.id); return { status: 201, body: a };
  });
  route("GET", "/admin/applications/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); return findApp(params.id); });
  route("PUT", "/admin/applications/:id", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const a = findApp(params.id);
    if (!body.name?.trim()) throw bad("Application name is required.");
    Object.assign(a, { name: body.name.trim(), vendor: body.vendor ?? a.vendor, category: body.category ?? a.category, description: body.description ?? a.description });
    log(actor, "application.update", a.id); return a;
  });
  route("DELETE", "/admin/applications/:id", ({ params, roles, actor }) => {
    requireRole(roles, ADMIN); const a = findApp(params.id); if (a.lifecycle === "published") throw conflict("still_published", "Retire the application before deleting it.");
    apps.splice(apps.indexOf(a), 1); log(actor, "application.delete", a.id); return { status: 204 };
  });
  route("POST", "/admin/applications/:id/versions", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const a = findApp(params.id);
    if (!/^\d+(\.\d+){1,3}$/.test(body.version ?? "")) throw bad("Version must look like 1.2.3.");
    if (a.versions.some((v) => v.version === body.version)) throw conflict("duplicate_version", "That version already exists.");
    const v = { id: `${a.id}-v${body.version}`, version: body.version, status: "draft", packageId: body.packageId ?? null, releasedAt: iso(), platforms: a.platforms };
    a.versions.push(v); log(actor, "application.version.create", v.id); return { status: 201, body: v };
  });
  route("POST", "/admin/applications/:id/lifecycle", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const a = findApp(params.id);
    const ok = { draft: ["published", "retired"], published: ["deprecated", "retired"], deprecated: ["published", "retired"], retired: [] };
    if (!ok[a.lifecycle]?.includes(body.lifecycle)) throw conflict("invalid_transition", `Cannot move from ${a.lifecycle} to ${body.lifecycle}.`);
    if (body.lifecycle === "published" && !a.versions.length) throw conflict("no_versions", "Add at least one version before publishing.");
    a.lifecycle = body.lifecycle; for (const v of a.versions) if (body.lifecycle === "published" && v.status === "draft") v.status = "published";
    log(actor, "application.lifecycle", `${a.id}:${body.lifecycle}`); return a;
  });
  route("PUT", "/admin/applications/:id/availability", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const a = findApp(params.id);
    a.availability = { all: Boolean(body.all), departments: Array.isArray(body.departments) ? body.departments : [], platforms: Array.isArray(body.platforms) && body.platforms.length ? body.platforms : a.availability.platforms };
    log(actor, "application.availability", a.id); return a;
  });

  // Packages. ASSUMED: POST metadata, then PUT /packages/:id/content with the raw file; the server verifies size, hash and signature.
  route("GET", "/admin/packages", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page([...packages].reverse(), query, ["name", "fileName", "applicationName"], ["signatureStatus"]); });
  route("GET", "/admin/packages/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); const p = packages.find((x) => x.id === params.id); if (!p) throw notFound("Package"); return p; });
  route("POST", "/admin/packages", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN); findApp(body.applicationId);
    if (!body.fileName || !/^[a-f0-9]{64}$/.test(body.sha256 ?? "") || !(body.sizeBytes > 0)) throw bad("File name, size and a SHA-256 hash are required.");
    if (!/^\d+(\.\d+){1,3}$/.test(body.version ?? "")) throw bad("Version must look like 1.2.3.");
    const p = addPackage({ name: `${findApp(body.applicationId).name} ${body.version}`, applicationId: body.applicationId, version: body.version, fileName: body.fileName, sizeBytes: body.sizeBytes, sha256: body.sha256, signatureStatus: "pending" });
    log(actor, "package.create", p.id); return { status: 201, body: p };
  });
  route("PUT", "/admin/packages/:id/content", ({ params, raw, roles, actor }) => {
    requireRole(roles, ADMIN); const p = packages.find((x) => x.id === params.id); if (!p) throw notFound("Package");
    const buf = raw ?? Buffer.alloc(0);
    if (sha(buf) !== p.sha256 || buf.length !== p.sizeBytes) { p.signatureStatus = "invalid"; p.signer = null; log(actor, "package.verify", p.id, "failure", "Hash or size mismatch"); return p; }
    p.contentReceived = true;
    p.signatureStatus = /unsigned/i.test(p.fileName) ? "unsigned" : /tampered|invalid/i.test(p.fileName) ? "invalid" : "verified";
    p.signer = p.signatureStatus === "verified" ? "Test signer (mock CA)" : null; // TEST DATA
    log(actor, "package.verify", p.id, p.signatureStatus === "verified" ? "success" : "failure", p.signatureStatus); return p;
  });
  route("POST", "/admin/packages/:id/revoke", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const p = packages.find((x) => x.id === params.id); if (!p) throw notFound("Package");
    if (p.revokedAt) throw conflict("package_already_revoked", "This package is already revoked.");
    if (!body.reason?.trim()) throw bad("A reason is required.");
    p.revokedAt = iso(); p.revokedReason = body.reason.trim(); p.signatureStatus = "revoked";
    log(actor, "package.revoke", p.id, "success", p.revokedReason); return p;
  });
  route("POST", "/admin/packages/:id/assign", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const p = packages.find((x) => x.id === params.id); if (!p) throw notFound("Package");
    if (p.revokedAt) throw conflict("package_revoked", "A revoked package cannot be assigned.");
    if (p.signatureStatus !== "verified") throw conflict("package_not_verified", "Only packages with a verified signature can be assigned.");
    const t = body.target; if (!t || !["all", "department", "employee", "os"].includes(t.type)) throw bad("Choose who should receive this package.");
    const label = t.type === "all" ? "All devices" : t.type === "department" ? deptName(t.id) : t.type === "os" ? t.id : employees.find((e) => e.id === t.id)?.name ?? t.id;
    const target = { type: t.type, id: t.id ?? "*", label }; p.assignments.push(target);
    const r = startRollout(p, target); log(actor, "package.assign", `${p.id}:${label}`);
    activity.unshift({ id: nid("ac"), at: iso(), kind: "rollout_started", message: `${p.name} rolling out to ${label}`, status: "running" });
    return { package: p, rollout: r };
  });

  // Policies
  route("GET", "/admin/policies", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page(policies.map((p) => ({ ...p, versions: p.versions.map(({ content, ...v }) => v), versionCount: p.versions.length })), query, ["name", "description"]); });
  route("POST", "/admin/policies/validate", ({ body, roles }) => { requireRole(roles, ADMIN, HELP); return validate(body.content); });
  route("POST", "/admin/policies", ({ body, roles, actor }) => {
    requireRole(roles, ADMIN); if (!body.name?.trim()) throw bad("Policy name is required.");
    const v = validate(body.content ?? {}); if (!v.valid) throw bad(v.errors.map((e) => e.message).join(" "), "policy_invalid");
    const p = addPolicy(body.name.trim(), body.description ?? "", body.content ?? {}); log(actor, "policy.create", p.id); return { status: 201, body: p };
  });
  const findPolicy = (id) => policies.find((p) => p.id === id) ?? (() => { throw notFound("Policy"); })();
  route("GET", "/admin/policies/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); return findPolicy(params.id); });
  route("GET", "/admin/policies/:id/diff", ({ params, query, roles }) => {
    requireRole(roles, ADMIN, HELP); const p = findPolicy(params.id);
    const a = p.versions.find((v) => v.id === query.from), b = p.versions.find((v) => v.id === query.to); if (!a || !b) throw notFound("Version");
    return { from: a.id, to: b.id, changes: diff(a.content, b.content) };
  });
  route("POST", "/admin/policies/:id/conflicts", ({ params, body, roles }) => { requireRole(roles, ADMIN, HELP); const p = findPolicy(params.id); return { conflicts: conflictsFor(p, body.content) }; });
  route("POST", "/admin/policies/:id/versions", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const p = findPolicy(params.id); const v = validate(body.content);
    if (!v.valid) throw bad(v.errors.map((e) => `${e.path}: ${e.message}`).join(" "), "policy_invalid");
    const ver = newVersion(p, body.content, body.note, actor?.name ?? "unknown"); log(actor, "policy.version.create", `${p.id}:v${ver.number}`); return { status: 201, body: ver };
  });
  route("POST", "/admin/policies/:id/assign", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const p = findPolicy(params.id); const t = body.target;
    if (!t || !["all", "department", "employee", "os"].includes(t.type)) throw bad("Choose a target.");
    if (body.versionId && !p.versions.some((v) => v.id === body.versionId)) throw notFound("Version");
    const label = t.type === "all" ? "All devices" : t.type === "department" ? deptName(t.id) : t.type === "os" ? t.id : employees.find((e) => e.id === t.id)?.name ?? t.id;
    if (!p.assignments.some((a) => a.type === t.type && a.id === (t.id ?? "*"))) p.assignments.push({ type: t.type, id: t.id ?? "*", label });
    log(actor, "policy.assign", `${p.id}:${label}`); return p;
  });
  route("POST", "/admin/policies/:id/rollback", ({ params, body, roles, actor }) => {
    requireRole(roles, ADMIN); const p = findPolicy(params.id); const target = p.versions.find((v) => v.id === body.versionId);
    if (!target) throw notFound("Version"); if (target.id === p.activeVersionId) throw conflict("already_active", "That version is already active.");
    const ver = newVersion(p, target.content, `Rollback to v${target.number}`, actor?.name ?? "unknown"); log(actor, "policy.rollback", `${p.id}:v${target.number}`); return { status: 201, body: ver };
  });

  // Rollouts
  route("GET", "/admin/rollouts", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); rollouts.forEach((r) => advance(r, pkgOf)); return page([...rollouts].reverse(), query, ["name", "applicationName"], ["status"]); });
  route("GET", "/admin/rollouts/:id", ({ params, roles }) => { requireRole(roles, ADMIN, HELP); const r = rollouts.find((x) => x.id === params.id); if (!r) throw notFound("Rollout"); advance(r, pkgOf); return r; });
  for (const [verb, from, to] of [["pause", ["running"], "paused"], ["resume", ["paused"], "running"], ["rollback", ["running", "paused", "completed"], "rolled_back"]]) {
    route("POST", `/admin/rollouts/:id/${verb}`, ({ params, roles, actor }) => {
      requireRole(roles, ADMIN); const r = rollouts.find((x) => x.id === params.id); if (!r) throw notFound("Rollout");
      if (!from.includes(r.status)) throw conflict("invalid_transition", `A ${r.status} rollout cannot be ${verb === "rollback" ? "rolled back" : verb + "d"}.`);
      r.status = to; if (to === "rolled_back") { r.pending = 0; } log(actor, `rollout.${verb}`, r.id);
      activity.unshift({ id: nid("ac"), at: iso(), kind: `rollout_${verb}`, message: `${r.name}: ${verb}`, status: to }); return r;
    });
  }

  // Monitoring. ASSUMED sub-paths: health, connectivity, compliance, security-events, activity.
  route("GET", "/admin/monitoring/health", ({ roles }) => { requireRole(roles, ADMIN, HELP); return { status: "healthy", checkedAt: iso(), components: [{ name: "API", status: "up", detail: "Mock API" }, { name: "Database", status: "up", detail: "In-memory" }, { name: "Identity provider", status: "up", detail: "Mock OIDC" }, { name: "Package store", status: "degraded", detail: "Test data" }] }; });
  route("GET", "/admin/monitoring/connectivity", ({ roles }) => {
    requireRole(roles, ADMIN, HELP); const act = devices.filter((d) => d.status === "approved");
    const age = (d) => (d.lastCheckInAt ? now() - Date.parse(d.lastCheckInAt) : Infinity);
    return { total: act.length, online: act.filter((d) => age(d) < 15 * MIN).length, stale: act.filter((d) => age(d) >= 15 * MIN && age(d) < DAY).length, offline: act.filter((d) => age(d) >= DAY).length };
  });
  route("GET", "/admin/monitoring/compliance", ({ roles }) => {
    requireRole(roles, ADMIN, HELP); const c = (s) => devices.filter((d) => d.compliance === s).length; const issues = {};
    for (const d of devices) for (const i of d.complianceIssues) issues[i.message] = (issues[i.message] ?? 0) + 1;
    return { total: devices.length, compliant: c("compliant"), nonCompliant: c("non_compliant"), unknown: c("unknown"), topIssues: Object.entries(issues).map(([message, count]) => ({ message, count })).sort((a, b) => b.count - a.count) };
  });
  route("GET", "/admin/reports/non-compliant", ({ roles }) => { requireRole(roles, ADMIN, HELP); return { items: devices.filter((d) => d.status === "approved" && d.compliance !== "compliant").map((d) => ({ id: d.id, hostname: d.name, employeeId: d.ownerId, reportedAt: d.lastCheckInAt, failures: d.complianceIssues.length ? d.complianceIssues.map((i) => ({ id: i.code, reason: "failed", detail: i.message })) : [{ id: "report", reason: "no-report" }], failedChecks: [] })) }; });
  route("GET", "/admin/monitoring/security-events", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page(secEvents, query, ["message", "type"], ["severity"]); });
  route("GET", "/admin/monitoring/activity", ({ query, roles }) => { requireRole(roles, ADMIN, HELP); return page([...activity, ...requests.map((r) => ({ id: r.id, at: r.requestedAt, kind: `install_${r.status}`, message: `${r.applicationName} ${r.version} (${r.action})`, status: r.status }))].sort((a, b) => b.at.localeCompare(a.at)), query, ["message", "kind"], ["status"]); });

  // Audit
  route("GET", "/admin/audit", ({ query, roles }) => {
    requireRole(roles, ADMIN); let list = audit;
    if (query.actor) list = list.filter((a) => a.actor.toLowerCase().includes(query.actor.toLowerCase()));
    if (query.action) list = list.filter((a) => a.action.startsWith(query.action));
    if (query.outcome) list = list.filter((a) => a.outcome === query.outcome);
    if (query.from) list = list.filter((a) => a.at >= query.from);
    if (query.to) list = list.filter((a) => a.at <= query.to);
    return page(list, query, ["actor", "action", "target", "detail"]);
  });

  // Portal
  const meEmployee = (claims) => employees.find((e) => e.id === claims.sub) ?? (() => { throw notFound("Your employee record"); })();
  const myDevices = (e) => devices.filter((d) => d.ownerId === e.id);
  const HINTS = {
    disk_encryption_off: "Turn on disk encryption (BitLocker on Windows, FileVault on Mac) and restart. This usually takes a few minutes.",
    os_outdated: "Install the latest operating system updates, restart, and check again.",
    screen_lock_missing: "Set your screen to lock after 10 minutes or less in your system settings.",
    agent_unreachable: "Connect to the internet or company VPN and keep your device on for a few minutes.",
  };
  route("GET", "/portal/me", ({ claims, roles }) => {
    requireRole(roles, EMP); const e = meEmployee(claims);
    return { employee: { id: e.id, name: e.name, email: e.email, department: deptName(e.departmentId), title: e.title, status: e.status }, devices: myDevices(e).map((d) => ({ id: d.id, name: d.name, os: d.os, osVersion: d.osVersion, status: d.status, compliance: d.compliance, lastCheckInAt: d.lastCheckInAt, complianceIssues: d.complianceIssues.map((i) => ({ ...i, hint: HINTS[i.code] ?? null })) })) };
  });
  route("GET", "/portal/catalog", ({ claims, roles }) => {
    requireRole(roles, EMP); const e = meEmployee(claims); const dev = myDevices(e).find((d) => d.status === "approved");
    const items = apps.filter((a) => ["published", "deprecated"].includes(a.lifecycle) && (a.availability.all || a.availability.departments.includes(e.departmentId))).map((a) => {
      const installedVersionId = dev ? installs.get(`${dev.id}|${a.id}`) ?? null : null;
      const versions = a.versions.filter((v) => v.status === "published").map((v) => { const ok = Boolean(dev) && v.platforms.includes(dev.os); return { id: v.id, version: v.version, releasedAt: v.releasedAt, compatible: ok, reason: ok ? null : dev ? `Not available for ${dev.os}.` : "You need an approved device." }; });
      const latest = versions.filter((v) => v.compatible).at(-1) ?? versions.at(-1) ?? null;
      const pending = requests.find((r) => r.applicationId === a.id && r.deviceId === dev?.id && ["requested", "in_progress"].includes(r.status));
      return { id: a.id, name: a.name, vendor: a.vendor, category: a.category, description: a.description, deprecated: a.lifecycle === "deprecated", versions, latestVersionId: latest?.id ?? null, installedVersionId, compatible: versions.some((v) => v.compatible), pendingRequestId: pending?.id ?? null };
    });
    return { device: dev ? { id: dev.id, name: dev.name, os: dev.os } : null, items };
  });
  route("POST", "/portal/install-requests", ({ body, claims, roles }) => {
    requireRole(roles, EMP); const e = meEmployee(claims); if (e.status !== "active") throw new HttpError(403, "employee_not_active", "Your account is not active.");
    const dev = myDevices(e).find((d) => d.status === "approved"); if (!dev) throw conflict("no_approved_device", "You need an approved device before installing software.");
    const a = apps.find((x) => x.id === body.applicationId); const v = a?.versions.find((x) => x.id === body.versionId); if (!a || !v) throw notFound("Application version");
    if (!v.platforms.includes(dev.os)) throw conflict("incompatible", `${a.name} ${v.version} is not available for ${dev.os}.`);
    if (!(a.availability.all || a.availability.departments.includes(e.departmentId))) throw new HttpError(403, "not_available", "That application is not available to you.");
    if (requests.some((r) => r.applicationId === a.id && r.deviceId === dev.id && ["requested", "in_progress"].includes(r.status))) throw conflict("already_requested", "An install for this app is already in progress.");
    const installed = installs.get(`${dev.id}|${a.id}`);
    const r = { id: nid("ir"), applicationId: a.id, applicationName: a.name, versionId: v.id, version: v.version, deviceId: dev.id, deviceName: dev.name, action: installed ? "update" : "install", status: "requested", requestedAt: iso(), completedAt: null, message: "Waiting for your device to pick this up." };
    requests.push(r); return { status: 201, body: r };
  });
  route("GET", "/portal/history", ({ claims, roles }) => {
    requireRole(roles, EMP); const e = meEmployee(claims); const mine = requests.filter((r) => myDevices(e).some((d) => d.id === r.deviceId));
    for (const r of mine) {
      const age = now() - Date.parse(r.requestedAt);
      if (r.status === "requested" && age > 4000) { r.status = "in_progress"; r.message = "Your device is installing this."; }
      if (r.status === "in_progress" && age > 8000) {
        const bad = /0\.9/.test(r.version); r.status = bad ? "failed" : "succeeded"; r.completedAt = iso(); r.message = bad ? "The installer reported an error. Contact the service desk." : "Installed.";
        if (!bad) installs.set(`${r.deviceId}|${r.applicationId}`, r.versionId);
      }
    }
    return { items: [...mine].reverse(), total: mine.length };
  });

  function handle({ method, path, query = {}, body = {}, raw, claims }) {
    const roles = [...(claims?.realm_access?.roles ?? [])];
    const requestId = randomUUID();
    try {
      if (!claims) throw new HttpError(401, "unauthenticated", "Sign in to continue.");
      for (const r of routes) {
        if (r.method !== method) continue;
        const m = r.re.exec(path); if (!m) continue;
        const actor = { name: claims.name ?? claims.preferred_username ?? claims.sub };
        const out = r.handler({ params: m.groups ?? {}, query, body: body ?? {}, raw, claims, roles, actor });
        if (out && typeof out === "object" && "status" in out && ("body" in out || out.status === 204)) return { status: out.status, body: out.body ?? null, requestId };
        return { status: 200, body: out, requestId };
      }
      throw notFound("Endpoint");
    } catch (e) {
      if (e instanceof HttpError) return { status: e.status, body: { error: { code: e.code, message: e.message, requestId } }, requestId };
      return { status: 500, body: { error: { code: "internal_error", message: "Unexpected mock error.", requestId } }, requestId };
    }
  }

  return { handle, state: { employees, devices, apps, packages, policies, rollouts, audit, requests } };
}
