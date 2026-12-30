// Runs the web API client (the exact createApi + contract adapter the admin and portal use) against the REAL backend,
// not the mock. Identity is a local fake issuer (TEMPORARY / TEST DATA). Guards the mock-vs-backend drift:
// employee statuses are created/active/suspended/deactivated on both sides, and the UI's filter options match.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createApi } from "../../web/shared/api.mjs";
import { createMockApi } from "../../web/mock/mock-api.mjs";
import { adminToken, approvedDevice, startApp, startFakeKeycloak } from "../server/helpers.mjs";

let kc, ctx, api;
before(async () => {
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc });
  const token = adminToken(kc);
  api = createApi({ baseUrl: `${ctx.base}/api/v1`, getToken: () => token });
});
after(async () => { await ctx.cleanup(); await kc.close(); });

const STATUSES = ["active", "created", "suspended", "deactivated"];

test("employee status vocabulary is identical in the backend, the mock and the admin filter", async () => {
  const src = readFileSync(new URL("../../web/admin/views/employees.mjs", import.meta.url), "utf8");
  const opts = /name: "status", label: "Status", options: (\[[^\]]*\])/.exec(src)[1];
  assert.deepEqual(JSON.parse(opts).sort(), [...STATUSES].sort());
  const mock = createMockApi({ autoEnrollMs: 0 });
  const claims = { sub: "e-1001", realm_access: { roles: ["config-admin"] } };
  const seen = new Set(mock.handle({ method: "GET", path: "/admin/employees", query: { pageSize: 100 }, body: {}, claims }).body.items.map((e) => e.status));
  for (const s of seen) assert.ok(STATUSES.includes(s), `mock status ${s}`);
  assert.ok(seen.has("created") && seen.has("deactivated"));
});

test("employee lifecycle through the web client against the real backend", async () => {
  // the admin form sends { name, email, departmentId, title }; the adapter maps it to the contract
  const created = await api.post("/admin/employees", { name: "Web Real (TEST DATA)", email: "web.real@test.invalid", title: "ignored" });
  assert.equal(created.status, "created");
  assert.equal(created.name, "Web Real (TEST DATA)", "view model alias of displayName");
  assert.equal(created.displayName, "Web Real (TEST DATA)");
  const filtered = await api.list("/admin/employees", { status: "created" });
  assert.ok(filtered.items.some((e) => e.id === created.id));
  const edited = await api.put(`/admin/employees/${created.id}`, { name: "Web Real Edited (TEST DATA)", email: "web.real@test.invalid" });
  assert.equal(edited.name, "Web Real Edited (TEST DATA)");
  const onboarded = await api.post(`/admin/employees/${created.id}/onboard`);
  assert.equal(onboarded.employee.status, "active");
  assert.ok(onboarded.enrollmentToken.token);
  assert.equal((await api.post(`/admin/employees/${created.id}/suspend`)).employee.status, "suspended");
  assert.equal((await api.post(`/admin/employees/${created.id}/activate`)).employee.status, "active");
  const off = await api.post(`/admin/employees/${created.id}/offboard`, { reason: "TEST" });
  assert.equal(off.employee.status, "deactivated");
  assert.equal((await api.list("/admin/employees", { status: "deactivated" })).items.some((e) => e.id === created.id), true);
  await api.del(`/admin/employees/${created.id}`);
  await assert.rejects(api.get(`/admin/employees/${created.id}`), (e) => e.status === 404);
});

test("devices through the web client: pending filter, view-model aliases and approve action", async () => {
  const emp = await api.post("/admin/employees", { name: "Dev Owner (TEST DATA)", email: "dev.owner@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const d = await approvedDeviceRaw(emp.id);
  const pending = await api.list("/admin/devices", { status: "pending" });
  const row = pending.items.find((x) => x.id === d.id);
  assert.ok(row, "pending devices are listed under the UI status 'pending'");
  assert.equal(row.status, "pending");
  assert.equal(row.name, "TEST-LAPTOP-1");
  assert.ok(row.os);
  await api.post(`/admin/devices/${d.id}/approve`);
  const detail = await api.get(`/admin/devices/${d.id}`);
  assert.equal(detail.status, "approved");
  assert.equal(typeof detail.compliance, "string");
  assert.ok(Array.isArray(detail.complianceIssues));
});

// enrolls without approving (the helper approves, so enrol through the token endpoint directly)
async function approvedDeviceRaw(employeeId) {
  const { enrollDevice } = await import("../server/helpers.mjs");
  return enrollDevice(ctx, kc, employeeId, { serial: "WEB-REAL-1" });
}
void approvedDevice;

// ---------------------------------------------------------------------------------------------------------------
// Contract drift areas: departments, applications, packages, policies (by name), rollouts (agent releases), assignments.
// Each test sends exactly what the admin views send and reads exactly the fields the views read.
import { createHash } from "node:crypto";

const sha = (b) => createHash("sha256").update(b).digest("hex");
const missing = (o, keys) => keys.filter((k) => !(k in o));
const must = (o, keys, what) => assert.deepEqual(missing(o, keys), [], `${what} is missing view fields`);

test("departments: employee rows carry the department name; detail has devices and assignments", async () => {
  const dep = await api.post("/admin/departments", { name: "Engineering (TEST DATA)" });
  const emp = await api.post("/admin/employees", { name: "Row Dept (TEST DATA)", email: "row.dept@test.invalid", departmentId: dep.id });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const rows = await api.list("/admin/employees", { departmentId: dep.id });
  const row = rows.items.find((e) => e.id === emp.id);
  assert.equal(row.department, "Engineering (TEST DATA)");
  must(row, ["id", "name", "email", "department", "status"], "employee row");
  const d = await enrollRaw(emp.id, "DEPT-1");
  const detail = await api.get(`/admin/employees/${emp.id}`);
  assert.equal(detail.department, "Engineering (TEST DATA)");
  assert.ok(Array.isArray(detail.assignments));
  assert.equal(detail.devices[0].id, d.id);
  must(detail.devices[0], ["name", "os", "status", "lastCheckInAt"], "employee device");
});

test("applications: vendor/publisher, versions, derived lifecycle; unsupported lifecycle and availability say so", async () => {
  const a = await api.post("/admin/applications", { name: "App Drift (TEST DATA)", vendor: "TEST Vendor", category: "Tools", description: "d" });
  assert.equal(a.vendor, "TEST Vendor");
  assert.equal(a.lifecycle, "draft", "the console creates drafts");
  must(a, ["id", "name", "vendor", "category", "lifecycle", "versions", "availability"], "application");
  const edited = await api.put(`/admin/applications/${a.id}`, { name: "App Drift 2 (TEST DATA)", vendor: "TEST Vendor 2" });
  assert.equal(edited.vendor, "TEST Vendor 2");
  await api.post(`/admin/applications/${a.id}/versions`, { version: "1.2.3" });
  const detail = await api.get(`/admin/applications/${a.id}`);
  assert.equal(detail.lifecycle, "draft", "a version does not publish by itself");
  assert.equal(detail.versions[0].version, "1.2.3");
  must(detail.versions[0], ["status", "releasedAt", "packageId"], "application version");
  const pub = await api.post(`/admin/applications/${a.id}/lifecycle`, { lifecycle: "published" });
  assert.equal(pub.lifecycle, "published");
  await assert.rejects(api.post(`/admin/applications/${a.id}/lifecycle`, { lifecycle: "draft" }), (e) => e.status === 409);
  const dep = await api.post("/admin/departments", { name: "Avail (TEST DATA)" });
  const av = await api.put(`/admin/applications/${a.id}/availability`, { all: false, departments: [dep.id], platforms: ["windows"] });
  assert.deepEqual(av.availability, { all: false, departments: [dep.id], platforms: ["windows"] });
  assert.deepEqual((await api.get(`/admin/applications/${a.id}`)).availability.platforms, ["windows"]);
  await api.del(`/admin/applications/${a.id}`);
  await assert.rejects(api.get(`/admin/applications/${a.id}`), (e) => e.status === 404);
});

test("applications: delete is refused while a package is assigned", async () => {
  const a = await api.post("/admin/applications", { name: "App Assigned (TEST DATA)" });
  const bytes = Buffer.from("TEMPORARY / TEST DATA assigned app");
  const rec = await api.post("/admin/packages", { applicationId: a.id, version: "1.0.0", fileName: "z.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\\SOFTWARE\\TEST\\Z" });
  await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "all", id: "*" } });
  await assert.rejects(api.del(`/admin/applications/${a.id}`), (e) => e.status === 409 && e.code === "application_assigned");
});

test("packages: upload flow as the view does it, signature status, assignment labels, revoke", async () => {
  const dep = await api.post("/admin/departments", { name: "Pkg Dept (TEST DATA)" });
  const app = await api.post("/admin/applications", { name: "Pkg App (TEST DATA)", vendor: "V" });
  const bytes = Buffer.from("TEMPORARY / TEST DATA package bytes");
  const rec = await api.post("/admin/packages", { applicationId: app.id, version: "2.0.0", fileName: "pkg-app.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "{12345678-1234-1234-1234-123456789ABC}" });
  assert.equal(rec.signatureStatus, "pending");
  assert.equal(rec.fileName, "pkg-app.msi");
  const done = await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  assert.equal(done.signatureStatus, "verified");
  must(done, ["id", "name", "fileName", "sizeBytes", "sha256", "signatureStatus", "installStatus", "assignments"], "package");
  assert.equal(done.sizeBytes, bytes.length);
  assert.ok((await api.list("/admin/packages", { signatureStatus: "verified" })).items.some((p) => p.id === rec.id));
  const res = await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "department", id: dep.id } });
  assert.ok(res.rollout, "assign answers a rollout summary");
  const detail = await api.get(`/admin/packages/${rec.id}`);
  assert.equal(detail.assignments[0].label, "Pkg Dept (TEST DATA)");
  const byOs = await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "os", id: "windows" } });
  assert.ok(byOs.rollout, "assignment by operating system is accepted");
  assert.ok((await api.get(`/admin/packages/${rec.id}`)).assignments.some((a) => a.type === "os" && a.label === "os: windows"));
  assert.equal(typeof (await api.get(`/admin/packages/${rec.id}`)).installStatus.pending, "number");
  assert.equal((await api.post(`/admin/packages/${rec.id}/revoke`, { reason: "TEST" })).signatureStatus, "revoked");
  // a missing detection rule is the backend's 422 with details, not a silent default
  await assert.rejects(api.post("/admin/packages", { applicationId: app.id, version: "2.0.1", fileName: "x.msi", sizeBytes: 1, sha256: sha("x") }), (e) => e.status === 422);
});

test("policies: addressed by name; versions are numbers; content/document, diff, rollback and assignments map", async () => {
  const doc = (extra = {}) => ({ type: "securityBaseline", name: "Drift baseline", mode: "enforce", settings: { firewall: true, ...extra } });
  const valid = await api.post("/admin/policies/validate", { content: doc() });
  assert.equal(valid.valid, true);
  await api.post("/admin/policies", { name: "drift-policy", description: "TEST DATA", content: doc() });
  const v2 = await api.post("/admin/policies/drift-policy/versions", { content: doc({ screenLock: true }), note: "second" });
  assert.equal(v2.number, 2);
  assert.ok(Array.isArray((await api.post("/admin/policies/drift-policy/conflicts", { content: doc() })).conflicts));
  const list = await api.list("/admin/policies");
  const row = list.items.find((p) => p.id === "drift-policy");
  assert.equal(row.versionCount, 2);
  assert.ok(Array.isArray(row.assignments));
  const detail = await api.get("/admin/policies/drift-policy");
  must(detail, ["id", "name", "activeVersionId", "versions", "assignments"], "policy");
  assert.equal(detail.activeVersionId, "2");
  must(detail.versions[0], ["id", "number", "content", "createdAt", "createdBy", "note"], "policy version");
  assert.equal(detail.versions.find((v) => v.id === "2").content.settings.screenLock, true);
  const diff = await api.get("/admin/policies/drift-policy/diff", { from: "1", to: "2" });
  assert.equal(diff.changes.find((c) => c.path === "$.settings.screenLock").type, "added");
  const rolled = await api.post("/admin/policies/drift-policy/rollback", { versionId: "1" });
  assert.equal(rolled.number, 3);
  const dep = await api.post("/admin/departments", { name: "Pol Dept (TEST DATA)" });
  const after = await api.post("/admin/policies/drift-policy/assign", { versionId: "3", target: { type: "department", id: dep.id } });
  assert.equal(after.assignments[0].label, "Pol Dept (TEST DATA)");
  assert.equal((await api.list("/admin/policies")).items.find((p) => p.id === "drift-policy").assignments.length, 1);
  const byOs = await api.post("/admin/policies/drift-policy/assign", { target: { type: "os", id: "windows" } });
  assert.ok(byOs.assignments.some((a) => a.type === "os" && a.targetId === "windows"));
});

test("rollouts are agent releases: rows, progress fields, pause, resume, rollback", async () => {
  const token = adminToken(kc);
  await ctx.api("POST", "/admin/agent-releases", { token, body: { version: "8.0.0", file: "agent-8.msi", installerType: "msi", sha256: sha("b"), size: 1 } });
  const created = await ctx.api("POST", "/admin/agent-releases", { token, body: { version: "9.0.0", file: "agent-9.msi", installerType: "msi", sha256: sha("a"), size: 1, strategy: { type: "rings" }, previousVersion: "8.0.0" } });
  assert.equal(created.status, 201, created.text);
  const list = await api.list("/admin/rollouts");
  const row = list.items.find((r) => r.id === "9.0.0");
  must(row, ["id", "name", "applicationName", "version", "status", "startedAt", "total", "succeeded", "failed", "pending"], "rollout row");
  assert.equal(row.status, "running");
  assert.equal((await api.post("/admin/rollouts/9.0.0/pause")).status, "paused");
  assert.ok((await api.list("/admin/rollouts", { status: "paused" })).items.some((r) => r.id === "9.0.0"));
  assert.equal((await api.list("/admin/rollouts", { status: "running" })).items.some((r) => r.id === "9.0.0"), false);
  assert.equal((await api.post("/admin/rollouts/9.0.0/resume")).status, "running");
  assert.equal((await api.post("/admin/rollouts/9.0.0/rollback")).status, "rolled_back");
  assert.equal((await api.get("/admin/rollouts/9.0.0")).version, "9.0.0");
});

test("employee assignments: policy and application assignments map to the assignment routes and back", async () => {
  const emp = await api.post("/admin/employees", { name: "Assignee (TEST DATA)", email: "assignee@test.invalid" });
  await api.post("/admin/policies", { name: "assign-policy", content: { type: "securityBaseline", name: "A", mode: "enforce", settings: { firewall: true } } });
  const app = await api.post("/admin/applications", { name: "Assign App (TEST DATA)" });
  await assert.rejects(api.post(`/admin/employees/${emp.id}/assignments`, { type: "application", id: app.id }), (e) => e.code === "no_verified_package");
  const bytes = Buffer.from("TEMPORARY / TEST DATA assign app");
  const rec = await api.post("/admin/packages", { applicationId: app.id, version: "1.0.0", fileName: "a.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\\SOFTWARE\\TEST\\Assign" });
  await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  await api.post(`/admin/employees/${emp.id}/assignments`, { type: "policy", id: "assign-policy" });
  const both = await api.post(`/admin/employees/${emp.id}/assignments`, { type: "application", id: app.id });
  assert.deepEqual(both.items.map((a) => a.type).sort(), ["application", "policy"]);
  must(both.items[0], ["id", "type", "name"], "assignment");
  assert.equal((await api.get("/admin/policies/assign-policy")).assignments[0].label, "employee: Assignee (TEST DATA)", "a name, not an id");
  assert.equal((await api.get(`/admin/employees/${emp.id}`)).assignments.length, 2);
  for (const a of both.items) await api.del(`/admin/employees/${emp.id}/assignments/${a.id}`);
  assert.equal((await api.get(`/admin/employees/${emp.id}/assignments`)).items.length, 0);
});

async function enrollRaw(employeeId, serial) {
  const { enrollDevice } = await import("../server/helpers.mjs");
  return enrollDevice(ctx, kc, employeeId, { serial });
}

test("package rollouts: rows with install progress from agent reports, pause, resume, rollback through the rollout routes", async () => {
  const { agentCall } = await import("../server/helpers.mjs");
  const emp = await api.post("/admin/employees", { name: "Roll Owner (TEST DATA)", email: "roll.owner@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const dev = await enrollRaw(emp.id, "ROLL-1");
  await api.post(`/admin/devices/${dev.id}/approve`);
  const app = await api.post("/admin/applications", { name: "Roll App (TEST DATA)" });
  const bytes = Buffer.from("TEMPORARY / TEST DATA roll app");
  const rec = await api.post("/admin/packages", { applicationId: app.id, version: "3.0.0", fileName: "roll.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\SOFTWARE\TEST\Roll" });
  await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  await api.post(`/admin/applications/${app.id}/lifecycle`, { lifecycle: "published" }); // drafts are never offered to devices
  await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "os", id: "windows" } });
  const started = await api.post(`/admin/packages/${rec.id}/rollout`, { strategy: { type: "percentage", percent: 100 } });
  assert.equal(started.state, "active");
  const rep = await agentCall(ctx, dev, "POST", "/agent/install-status", { packageId: rec.id, version: "3.0.0", status: "installed" });
  assert.equal(rep.status, 202, JSON.stringify(rep.json));
  const rows = await api.list("/admin/rollouts");
  const row = rows.items.find((r) => r.id === `pkg:${rec.id}`);
  must(row, ["id", "name", "applicationName", "version", "status", "startedAt", "total", "succeeded", "failed", "pending"], "package rollout row");
  assert.equal(row.status, "running");
  assert.equal(row.name, "Roll App (TEST DATA) 3.0.0");
  assert.ok(row.succeeded >= 1 && row.total >= row.succeeded);
  assert.equal((await api.post(`/admin/rollouts/pkg:${rec.id}/pause`)).status, "paused");
  assert.ok((await api.list("/admin/rollouts", { status: "paused" })).items.some((r) => r.id === `pkg:${rec.id}`));
  assert.equal((await api.post(`/admin/rollouts/pkg:${rec.id}/resume`)).status, "running");
  assert.equal((await api.get(`/admin/rollouts/pkg:${rec.id}`)).version, "3.0.0");
  assert.equal((await api.post(`/admin/rollouts/pkg:${rec.id}/rollback`)).status, "rolled_back");
  // package list shows the install summary in the view's installStatus shape
  const p = (await api.list("/admin/packages")).items.find((x) => x.id === rec.id);
  assert.ok(p.installStatus.installed >= 1);
});

test("monitoring health through the web client against the real backend: view model with components", async () => {
  const d = await api.get("/admin/monitoring/health");
  assert.equal(d.status, "healthy");
  assert.ok(Array.isArray(d.components) && d.components.length >= 4);
  for (const name of ["API", "Database", "Audit chain", "Signing key"]) assert.equal(d.components.find((c) => c.name === name)?.status, "up", name);
  assert.ok(!Number.isNaN(Date.parse(d.checkedAt)));
});

// ---------------------------------------------------------------------------------------------------------------
// Acceptance pass 2026-12-29: pages that only worked against the mock.
import { can } from "../../web/shared/roles.mjs";
import { routes } from "../../server/routes.mjs";
import { describeError } from "../../web/shared/api.mjs";
import { agentCall } from "../server/helpers.mjs";
import { auditQuery, CSV_COLUMNS } from "../../web/shared/audit-view.mjs";
import { collectPages, toCsv } from "../../web/shared/csv.mjs";
import { failureText } from "../../web/shared/wording.mjs";

const apiFor = (token, base = ctx.base) => createApi({ baseUrl: `${base}/api/v1`, getToken: () => token });

test("portal: catalog cards, device choice, install request and history against the real backend", async () => {
  const emp = await api.post("/admin/employees", { name: "Portal User (TEST DATA)", email: "portal.user@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const good = await enrollRaw(emp.id, "PORTAL-1"), bad = await enrollRaw(emp.id, "PORTAL-2");
  await enrollRaw(emp.id, "PORTAL-3"); // stays pending
  for (const d of [good, bad]) await api.post(`/admin/devices/${d.id}/approve`);
  await agentCall(ctx, bad, "POST", "/agent/report", { inventory: {}, compliance: { checks: [{ id: "disk-encryption", status: "fail", detail: "Off" }] } });
  const app = await api.post("/admin/applications", { name: "Portal App (TEST DATA)", vendor: "TEST Vendor", category: "Tools", description: "about" });
  const ids = {};
  for (const version of ["1.10.0", "1.9.0"]) {
    const bytes = Buffer.from(`TEMPORARY / TEST DATA portal ${version}`);
    const rec = await api.post("/admin/packages", { applicationId: app.id, version, fileName: "p.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\\SOFTWARE\\TEST\\Portal" });
    await api.upload(`/admin/packages/${rec.id}/content`, bytes);
    await ctx.api("POST", `/admin/packages/${rec.id}/assignments`, { token: adminToken(kc), body: { targetType: "employee", targetId: emp.id } });
    ids[version] = rec.id;
  }
  await api.post(`/admin/applications/${app.id}/lifecycle`, { lifecycle: "published" });

  const portal = apiFor(kc.mint({ sub: "kc-portal-user", roles: ["employee"], email: "portal.user@test.invalid" }));
  const card = async (deviceId) => { const c = await portal.get("/portal/catalog", { deviceId }); return { c, a: c.items.find((i) => i.id === app.id) }; };
  let { c, a } = await card(good.id);
  must(a, ["id", "name", "vendor", "category", "description", "deprecated", "versions", "latestVersionId", "installedVersionId", "compatible", "pendingRequestId"], "catalog card");
  assert.deepEqual([a.vendor, a.category, a.description], ["TEST Vendor", "Tools", "about"]);
  assert.deepEqual(a.versions.map((v) => v.version), ["1.9.0", "1.10.0"], "oldest to newest");
  assert.equal(a.latestVersionId, ids["1.10.0"]);
  assert.equal(c.devices.length, 2, "only approved devices can be chosen");
  assert.equal(c.device.id, good.id);
  const blocked = await card(bad.id);
  assert.match(blocked.a.blockedReason, /not compliant/);
  assert.match(blocked.c.notice, /not compliant/);

  await portal.post("/portal/install-requests", { packageId: a.latestVersionId, deviceId: c.device.id });
  assert.ok((await card(good.id)).a.pendingRequestId, "the request shows as pending");
  const row = async () => (await portal.get("/portal/history")).items[0];
  must(await row(), ["id", "applicationName", "version", "action", "deviceName", "requestedAt", "status", "message"], "history row");
  assert.equal((await row()).status, "requested");
  await agentCall(ctx, good, "POST", "/agent/install-status", { packageId: ids["1.10.0"], version: "1.10.0", status: "installed" });
  assert.equal((await row()).status, "succeeded");
  ({ a } = await card(good.id));
  assert.equal(a.installedVersionId, ids["1.10.0"]);
  assert.equal(a.pendingRequestId, null);

  const me = await portal.get("/portal/me");
  assert.ok(me.devices.some((d) => d.status === "pending"), "pending_approval is shown as pending");
  assert.equal(me.devices.find((d) => d.id === bad.id).complianceIssues[0].code, "disk-encryption", "the code selects the fix-it hint");
});

test("audit, security events and activity rows carry what the views show, and their filters work", async () => {
  const rows = await api.list("/admin/audit", { pageSize: 5 });
  must(rows.items[0], ["at", "actor", "action", "target", "outcome", "detail", "requestId"], "audit row");
  assert.equal(typeof rows.items[0].detail, "string", "an object here broke the Audit page");
  assert.ok(!Number.isNaN(Date.parse(rows.items[0].at)));
  await ctx.api("GET", "/admin/employees", { token: kc.mint({ sub: "nosy", roles: ["employee"] }) }); // auth.denied
  const failures = await api.list("/admin/audit", { outcome: "failure", pageSize: 100 });
  assert.ok(failures.items.some((r) => r.action === "auth.denied") && failures.items.every((r) => r.outcome === "failure"));
  assert.ok((await api.list("/admin/audit", { outcome: "success", pageSize: 100 })).items.every((r) => r.outcome === "success"));
  const byActor = await api.list("/admin/audit", { actor: "NOS", action: "auth." });
  assert.ok(byActor.total >= 1 && byActor.items.every((r) => r.actor.includes("nosy") && r.action.startsWith("auth.")));
  assert.equal((await api.list("/admin/audit", { q: "no-such-text-%" })).total, 0, "wildcards are literal");

  const emp = await api.post("/admin/employees", { name: "Event Owner (TEST DATA)", email: "event.owner@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const d = await enrollRaw(emp.id, "EVENT-1");
  await api.post(`/admin/devices/${d.id}/approve`);
  await agentCall(ctx, d, "POST", "/agent/events", { events: [{ type: "tamper.service", severity: "critical", occurredAt: new Date().toISOString(), data: { reason: "stopped" } }] });
  const ev = (await api.list("/admin/monitoring/security-events", { severity: "critical" })).items[0];
  assert.match(ev.message, /TEST-LAPTOP-1 · reason: stopped/);
  assert.ok(ev.at);
  const act = await api.list("/admin/monitoring/activity", { q: "device.approve" });
  assert.ok(act.items.length && act.items.every((x) => x.kind === "device.approve" && x.status === "success"));
  assert.equal((await api.list("/admin/monitoring/activity", { q: "pending_approval" })).total, 0, "the helpdesk feed does not search audit details");
});

test("device, application and package filters are applied; rows carry owner, counts and assignments", async () => {
  const emp = await api.post("/admin/employees", { name: "Filter Owner (TEST DATA)", email: "filter.owner@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const d = await enrollRaw(emp.id, "FILTER-1");
  await api.post(`/admin/devices/${d.id}/approve`);
  const has = async (query) => (await api.list("/admin/devices", { pageSize: 100, ...query })).items.some((x) => x.id === d.id);
  assert.equal(await has({ compliance: "unknown" }), true);
  await agentCall(ctx, d, "POST", "/agent/report", { inventory: {}, compliance: { checks: [{ id: "firewall", status: "fail" }] } });
  assert.equal(await has({ compliance: "non_compliant" }), true);
  assert.equal(await has({ compliance: "compliant" }), false);
  assert.equal(await has({ os: "windows" }), true);
  assert.equal(await has({ os: "macos" }), false);
  await assert.rejects(api.list("/admin/devices", { os: "beos" }), (e) => e.status === 400);
  assert.equal((await api.list("/admin/devices", { q: "Filter Owner" })).items[0].ownerName, "Filter Owner (TEST DATA)");
  assert.equal((await api.get(`/admin/devices/${d.id}`)).ownerName, "Filter Owner (TEST DATA)");
  assert.equal((await api.list("/admin/employees", { q: "filter.owner" })).items[0].deviceCount, 1);

  const app = await api.post("/admin/applications", { name: "Filter App (TEST DATA)" });
  assert.equal((await api.put(`/admin/applications/${app.id}`, { name: "Filter App renamed (TEST DATA)" })).name, "Filter App renamed (TEST DATA)");
  assert.ok((await api.list("/admin/applications", { lifecycle: "draft", pageSize: 100 })).items.every((x) => x.lifecycle === "draft"));
  assert.ok(!(await api.list("/admin/applications", { lifecycle: "published", pageSize: 100 })).items.some((x) => x.id === app.id));
  const bytes = Buffer.from("TEMPORARY / TEST DATA filter app");
  const rec = await api.post("/admin/packages", { applicationId: app.id, version: "1.0.0", fileName: "f.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\\SOFTWARE\\TEST\\F" });
  await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "all", id: "*" } });
  const listed = async (signatureStatus) => (await api.list("/admin/packages", { signatureStatus, pageSize: 100 })).items.find((x) => x.id === rec.id);
  assert.equal((await listed("verified")).assignments[0].label, "All devices");
  assert.equal(await listed("revoked"), undefined);
  await api.post(`/admin/packages/${rec.id}/rollout`, { strategy: { type: "percentage", percent: 10 } });
  assert.equal((await api.post(`/admin/rollouts/pkg:${rec.id}/advance`, { percent: 40 })).percent, 40);
  await api.post(`/admin/packages/${rec.id}/revoke`, { reason: "TEST" });
  assert.ok(await listed("revoked"));
  assert.equal(await listed("verified"), undefined);
});

test("four-eyes: a gated policy change comes back as a pending request, and a description is kept", async () => {
  const gated = await startApp({ keycloak: kc, configOverrides: { policyApprovalRequired: true } });
  try {
    const one = apiFor(adminToken(kc), gated.base), two = apiFor(kc.mint({ sub: "second-admin", roles: ["config-admin"], azp: "config-admin" }), gated.base);
    const content = { type: "securityBaseline", name: "G", mode: "audit", settings: { firewall: true, screenLockMinutes: 10 } }; // the console's sample
    const r = await one.post("/admin/policies", { name: "gated-ui", description: "why it exists", content });
    assert.equal(r.kind, "create");
    assert.equal(r.status, "pending");
    const open = await two.get("/admin/policy-changes", { status: "pending" });
    assert.equal(open.approvalRequired, true);
    await two.post(`/admin/policy-changes/${open.items[0].id}/approve`, {});
    assert.equal((await one.get("/admin/policies/gated-ui")).description, "why it exists");
  } finally { await gated.cleanup(); }
});

test("a rejected document says which field is wrong; a wrong authenticator code does not end the session", async () => {
  await assert.rejects(api.post("/admin/policies", { name: "bad-doc", content: { x: 1 } }), (e) => /validation: \$\.type: /.test(describeError(e)));
  let signedOut = 0;
  const fake = (code) => createApi({ getToken: () => "t", onUnauthorized: () => signedOut++, fetchImpl: async () => new Response(JSON.stringify({ error: { code, message: "m", requestId: "r" } }), { status: 401 }) });
  await assert.rejects(fake("mfa_invalid_code").post("/me/mfa/verify", { code: "000001" }));
  assert.equal(signedOut, 0);
  await assert.rejects(fake("unauthenticated").get("/me"));
  assert.equal(signedOut, 1);
});

test("the console offers a role only what the server allows it", () => {
  const server = { "audit.view": ["GET", "/admin/audit"], "employee.create": ["POST", "/admin/employees"], "employee.suspend": ["POST", "/admin/employees/{id}/suspend"], "employee.activate": ["POST", "/admin/employees/{id}/activate"], "device.approve": ["POST", "/admin/devices/{id}/approve"], "device.suspend": ["POST", "/admin/devices/{id}/suspend"], "device.reject": ["POST", "/admin/devices/{id}/reject"], "device.revoke": ["POST", "/admin/devices/{id}/revoke"], "policy.write": ["POST", "/admin/policies"], "package.assign": ["POST", "/admin/packages/{id}/assign"], "rollout.control": ["POST", "/admin/packages/{id}/rollout/control"], "department.manage": ["DELETE", "/admin/departments/{id}"] };
  for (const [action, [method, path]] of Object.entries(server)) for (const role of ["config-admin", "config-helpdesk"]) {
    assert.equal(can([role], action), routes.find((r) => r.method === method && r.path === path).roles.includes(role), `${role} ${action}`);
  }
});

test("audit entries name people, devices and packages; a failed install is a failure; one item's history can be opened", async () => {
  const emp = await api.post("/admin/employees", { name: "Named Person (TEST DATA)", email: "named@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const d = await enrollRaw(emp.id, "NAMED-1");
  await api.post(`/admin/devices/${d.id}/approve`);
  const about = async (targetId, extra = {}) => (await api.list("/admin/audit", { targetId, pageSize: 100, ...extra })).items;
  const history = await about(emp.id);
  assert.ok(history.length >= 2 && history.every((r) => r.targetId === emp.id && r.targetName === "Named Person (TEST DATA)"));
  assert.equal((await about(d.id))[0].targetName, "TEST-LAPTOP-1");
  assert.ok((await api.list("/admin/audit", { q: "Named Person" })).total >= 2, "search finds events about a person by name");

  const app = await api.post("/admin/applications", { name: "Named App (TEST DATA)" });
  const bytes = Buffer.from("TEMPORARY / TEST DATA named app");
  const rec = await api.post("/admin/packages", { applicationId: app.id, version: "1.0.0", fileName: "n.msi", sizeBytes: bytes.length, sha256: sha(bytes), detectionKey: "HKLM\\SOFTWARE\\TEST\\N" });
  await api.upload(`/admin/packages/${rec.id}/content`, bytes);
  await api.post(`/admin/applications/${app.id}/lifecycle`, { lifecycle: "published" });
  await api.post(`/admin/packages/${rec.id}/assign`, { target: { type: "all", id: "*" } });
  for (const [status, outcome] of [["failed", "failure"], ["installed", "success"]]) {
    assert.equal((await agentCall(ctx, d, "POST", "/agent/install-status", { packageId: rec.id, version: "1.0.0", status })).status, 202);
    const [row] = await about(rec.id, { action: "install.status", outcome });
    assert.deepEqual([row.outcome, row.fields.status, row.actorName, row.targetName], [outcome, status, "TEST-LAPTOP-1", "Named App (TEST DATA) 1.0.0"]);
  }
  const act = (await api.list("/admin/monitoring/activity", { q: "Named App" })).items[0];
  assert.equal(act.targetName, "Named App (TEST DATA) 1.0.0");
  assert.equal((await ctx.api("GET", "/admin/audit/verify", { token: adminToken(kc) })).json.ok, true, "looking up names does not touch the chain");
});

test("a change that is only queued is Waiting: in the list, the filter, one person's history, Monitoring and the CSV", async () => {
  const emp = await api.post("/admin/employees", { name: "Queued Person (TEST DATA)", email: "queued@test.invalid", keycloakUserId: "kc-queued-test" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  await api.post(`/admin/employees/${emp.id}/suspend`);
  const list = async (extra = {}) => (await api.list("/admin/audit", { targetId: emp.id, pageSize: 100, ...extra })).items;
  const all = await list(), queued = all.filter((r) => r.action.endsWith(".queued"));
  assert.ok(queued.length >= 2 && queued.every((r) => r.outcome === "waiting"), JSON.stringify(all.map((r) => [r.action, r.outcome])));
  assert.equal(all.find((r) => r.action === "employee.suspend").outcome, "success");
  assert.deepEqual((await list({ outcome: "waiting" })).map((r) => r.id), queued.map((r) => r.id));
  assert.ok(!(await list({ outcome: "success" })).some((r) => r.action.endsWith(".queued")));
  const totals = await Promise.all([undefined, "success", "failure", "waiting"].map(async (outcome) => (await api.list("/admin/audit", { outcome, to: all[0].at, pageSize: 1 })).total));
  assert.equal(totals[0], totals[1] + totals[2] + totals[3], "every event has exactly one result");
  const act = (await api.list("/admin/monitoring/activity", { q: "Queued Person", pageSize: 100 })).items.filter((r) => r.kind.endsWith(".queued"));
  assert.ok(act.length >= 2 && act.every((r) => r.status === "waiting"));
  assert.ok(toCsv(CSV_COLUMNS, queued).split("\r\n").slice(1, -1).every((l) => l.includes(",Waiting,")));
  assert.equal((await api.post(`/admin/employees/${emp.id}/sessions/revoke`)).keycloak, "queued");
  assert.equal((await list({ action: "session.revoke_all" }))[0].outcome, "waiting", "signed out here, but not yet at the sign-in service");
  assert.equal((await ctx.api("GET", "/admin/audit/verify", { token: adminToken(kc) })).json.ok, true);
});

test("audit filters and download read every page of the real log", async () => {
  const query = auditQuery({ q: "", filters: { category: "employee.", outcome: "success", period: "24" } }, {});
  const total = (await api.list("/admin/audit", { ...query, pageSize: 1 })).total;
  const all = await collectPages((p) => api.list("/admin/audit", { ...query, ...p }), { pageSize: 3 });
  assert.equal(all.items.length, total);
  assert.ok(total > 3 && new Set(all.items.map((r) => r.id)).size === total && all.items.every((r) => r.action.startsWith("employee.")));
  assert.equal(toCsv(CSV_COLUMNS, all.items).trimEnd().split("\r\n").length, total + 1);
  assert.equal((await api.list("/admin/audit", auditQuery({ q: "", filters: { period: "24" } }, { from: "2099-01-01T00:00:00.000Z" }))).total, 0, "exact dates replace the period");
});

test("devices that need attention: the report carries what the Monitoring page shows", async () => {
  const emp = await api.post("/admin/employees", { name: "Report Owner (TEST DATA)", email: "report.owner@test.invalid" });
  await api.post(`/admin/employees/${emp.id}/activate`);
  const d = await enrollRaw(emp.id, "REPORT-1");
  await api.post(`/admin/devices/${d.id}/approve`);
  const row = async () => (await api.get("/admin/reports/non-compliant")).items.find((x) => x.id === d.id);
  assert.deepEqual((await row()).failures.map(failureText), ["No report has been received from this device"]);
  await agentCall(ctx, d, "POST", "/agent/report", { inventory: {}, compliance: { checks: [{ id: "firewall", status: "pass" }] } });
  const after = await row();
  assert.ok(!after || after.failures.every((f) => f.reason !== "no-report"));
});
