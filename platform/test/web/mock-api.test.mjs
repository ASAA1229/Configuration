// Contract-shape and workflow tests for the TEMPORARY / TEST DATA mock API.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createMockApi, TEST_DATA_NOTICE } from "../../web/mock/mock-api.mjs";

const claimsFor = (sub, roles) => ({ sub, name: sub, realm_access: { roles } });
const ADMIN = claimsFor("e-1001", ["config-admin"]);
const HELP = claimsFor("e-1002", ["config-helpdesk"]);
const EMP = claimsFor("e-1004", ["employee"]);

function setup(opts) {
  const api = createMockApi({ autoEnrollMs: 0, ...opts });
  const call = (claims, method, path, body, query) => api.handle({ method, path, query: query ?? {}, body: body ?? {}, claims });
  const ok = (claims, method, path, body, query, status = 200) => { const r = call(claims, method, path, body, query); assert.equal(r.status, status, `${method} ${path}: ${JSON.stringify(r.body)}`); return r.body; };
  return { api, call, ok };
}
const isErr = (r, status, code) => { assert.equal(r.status, status); assert.equal(r.body.error.code, code); assert.equal(typeof r.body.error.message, "string"); assert.match(r.body.error.requestId, /\S/); };

test("labelled as test data", () => assert.match(TEST_DATA_NOTICE, /TEMPORARY \/ TEST DATA/));

test("errors use the { error: { code, message, requestId } } envelope", () => {
  const { call } = setup();
  isErr(call(null, "GET", "/admin/employees"), 401, "unauthenticated");
  isErr(call(EMP, "GET", "/admin/employees"), 403, "forbidden");
  isErr(call(ADMIN, "GET", "/admin/nothing"), 404, "not_found");
  isErr(call(ADMIN, "POST", "/admin/employees", { name: "" }), 422, "invalid_request");
});

test("list endpoints return { items, total, page, pageSize } with search and filters", () => {
  const { ok } = setup();
  const all = ok(ADMIN, "GET", "/admin/employees");
  assert.ok(Array.isArray(all.items) && all.total >= 8 && all.page === 1 && all.pageSize === 20);
  for (const k of ["id", "name", "email", "department", "status", "deviceCount"]) assert.ok(k in all.items[0], k);
  assert.equal(ok(ADMIN, "GET", "/admin/employees", {}, { q: "mei" }).total, 1);
  assert.ok(ok(ADMIN, "GET", "/admin/employees", {}, { status: "suspended" }).items.every((e) => e.status === "suspended"));
  assert.equal(ok(ADMIN, "GET", "/admin/employees", {}, { pageSize: 3, page: 2 }).items.length, 3);
});

test("device, application, package, policy, rollout, monitoring and audit shapes", () => {
  const { ok } = setup();
  const d = ok(ADMIN, "GET", "/admin/devices").items[0];
  for (const k of ["id", "name", "ownerName", "os", "osVersion", "status", "compliance", "complianceIssues", "lastCheckInAt"]) assert.ok(k in d, `device.${k}`);
  const a = ok(ADMIN, "GET", "/admin/applications").items[0];
  for (const k of ["id", "name", "lifecycle", "versions", "availability"]) assert.ok(k in a, `app.${k}`);
  const pk = ok(ADMIN, "GET", "/admin/packages").items[0];
  for (const k of ["id", "signatureStatus", "installStatus", "sha256", "sizeBytes"]) assert.ok(k in pk, `package.${k}`);
  const pol = ok(ADMIN, "GET", "/admin/policies").items[0];
  for (const k of ["id", "name", "activeVersionId", "versions", "assignments"]) assert.ok(k in pol, `policy.${k}`);
  assert.ok("content" in ok(ADMIN, "GET", `/admin/policies/${pol.id}`).versions[0]);
  assert.deepEqual(Object.keys(ok(ADMIN, "GET", "/admin/monitoring/compliance")).sort(), ["compliant", "nonCompliant", "topIssues", "total", "unknown"]);
  assert.deepEqual(Object.keys(ok(ADMIN, "GET", "/admin/monitoring/connectivity")).sort(), ["offline", "online", "stale", "total"]);
  assert.ok(Array.isArray(ok(ADMIN, "GET", "/admin/monitoring/health").components));
  assert.ok(ok(ADMIN, "GET", "/admin/monitoring/security-events").items.length);
  const au = ok(ADMIN, "GET", "/admin/audit").items[0];
  for (const k of ["id", "at", "actor", "action", "target", "outcome", "requestId"]) assert.ok(k in au, `audit.${k}`);
});

test("workflow: onboard employee, issue token (shown once), device registers, admin approves", () => {
  let t = 1_700_000_000_000;
  const { ok, call, api } = setup({ now: () => t, autoEnrollMs: 5000 });
  const emp = ok(ADMIN, "POST", "/admin/employees", { name: "Nia Test", email: "nia@example.test", departmentId: "d-eng" }, undefined, 201);
  assert.equal(emp.status, "created");
  const tok = ok(ADMIN, "POST", "/admin/enrollment-tokens", { employeeId: emp.id, expiresInMinutes: 60 }, undefined, 201);
  assert.match(tok.token, /^TEST-ENR-/);
  assert.equal(tok.employeeId, emp.id);
  assert.ok(Date.parse(tok.expiresAt) > t);
  assert.ok(!JSON.stringify(ok(ADMIN, "GET", "/admin/audit")).includes(tok.token), "token must not appear in the audit log");
  assert.equal(ok(ADMIN, "GET", "/admin/devices", {}, { status: "pending", q: "NIA" }).total, 0, "not enrolled yet");
  t += 6000;
  const pending = ok(HELP, "GET", "/admin/devices", {}, { status: "pending", q: "NIA" });
  assert.equal(pending.total, 1);
  // A suspended owner blocks approval; an created owner becomes active with their first approved device.
  isErr(call(ADMIN, "POST", "/admin/devices/dv-2006/approve"), 409, "owner_not_active");
  assert.equal(ok(ADMIN, "POST", `/admin/devices/${pending.items[0].id}/approve`).status, "approved");
  assert.equal(ok(ADMIN, "GET", `/admin/employees/${emp.id}`).status, "active");
  assert.ok(api.state.audit.some((a) => a.action === "device.approve"));
});

test("workflow: suspending an employee revokes access and flags their devices", () => {
  const { ok, call } = setup();
  const before = ok(ADMIN, "GET", "/admin/employees/e-1003");
  assert.ok(before.devices.some((d) => d.status === "approved"));
  const r = ok(ADMIN, "POST", "/admin/employees/e-1003/suspend");
  assert.equal(r.employee.status, "suspended");
  assert.equal(r.accessRevoked, true);
  assert.ok(r.devicesFlagged >= 1);
  const after = ok(ADMIN, "GET", "/admin/employees/e-1003");
  assert.ok(after.devices.every((d) => d.status === "suspended" && d.flagged === true));
  isErr(call(ADMIN, "POST", "/admin/enrollment-tokens", { employeeId: "e-1003", expiresInMinutes: 30 }), 409, "employee_not_active");
  isErr(call(ADMIN, "POST", "/admin/employees/e-1003/suspend"), 409, "already_in_state");
});

test("role enforcement: helpdesk limited, employee blocked, admin full (backend, not UI)", () => {
  const { call } = setup();
  for (const p of ["/admin/devices/dv-2003/revoke", "/admin/devices/dv-2003/approve", "/admin/employees/e-1005/suspend"]) isErr(call(HELP, "POST", p), 403, "forbidden");
  isErr(call(HELP, "GET", "/admin/audit"), 403, "forbidden");
  isErr(call(HELP, "POST", "/admin/employees/e-1005/deactivate"), 403, "forbidden");
  isErr(call(HELP, "POST", "/admin/employees", { name: "x", email: "x@y.test" }), 403, "forbidden");
  isErr(call(HELP, "POST", "/admin/enrollment-tokens", { employeeId: "e-1005", expiresInMinutes: 30 }), 403, "forbidden");
  isErr(call(HELP, "POST", "/admin/rollouts/ro-1/pause"), 403, "forbidden");
  assert.equal(call(HELP, "POST", "/admin/devices/dv-2003/suspend").status, 200);
  assert.equal(call(ADMIN, "POST", "/admin/devices/dv-2003/revoke").status, 200);
  isErr(call(ADMIN, "GET", "/portal/me"), 403, "forbidden");
});

test("workflow: policy edit, validate, conflicts, publish version, assign, rollback", () => {
  const { ok, call } = setup();
  const finance = ok(ADMIN, "GET", "/admin/policies").items.find((p) => p.name === "Finance workstation");
  const content = { diskEncryption: true, screenLockMinutes: 3, usbStorage: "blocked" };
  assert.equal(ok(ADMIN, "POST", "/admin/policies/validate", { content }).valid, true);
  const bad = ok(ADMIN, "POST", "/admin/policies/validate", { content: { screenLockMinutes: 500, diskEncryption: "yes", mystery: 1 } });
  assert.equal(bad.valid, false);
  assert.equal(bad.errors.length, 2);
  assert.equal(bad.warnings.length, 1);
  isErr(call(ADMIN, "POST", `/admin/policies/${finance.id}/versions`, { content: { screenLockMinutes: 500 } }), 422, "policy_invalid");
  const { conflicts } = ok(ADMIN, "POST", `/admin/policies/${finance.id}/conflicts`, { content });
  assert.ok(conflicts.some((c) => c.path === "screenLockMinutes" && c.policyName === "Baseline security"));
  const v2 = ok(ADMIN, "POST", `/admin/policies/${finance.id}/versions`, { content, note: "Tighter lock" }, undefined, 201);
  assert.equal(v2.number, 2);
  const detail = ok(ADMIN, "GET", `/admin/policies/${finance.id}`);
  assert.equal(detail.activeVersionId, v2.id);
  const v1 = detail.versions[0];
  const diff = ok(ADMIN, "GET", `/admin/policies/${finance.id}/diff`, {}, { from: v1.id, to: v2.id });
  assert.deepEqual(diff.changes, [{ path: "screenLockMinutes", type: "changed", before: 5, after: 3 }]);
  const assigned = ok(ADMIN, "POST", `/admin/policies/${finance.id}/assign`, { versionId: v2.id, target: { type: "employee", id: "e-1004" } });
  assert.ok(assigned.assignments.some((a) => a.id === "e-1004"));
  const rb = ok(ADMIN, "POST", `/admin/policies/${finance.id}/rollback`, { versionId: v1.id }, undefined, 201);
  assert.equal(rb.number, 3);
  assert.deepEqual(rb.content, v1.content);
  assert.equal(ok(ADMIN, "GET", `/admin/policies/${finance.id}`).activeVersionId, rb.id);
  isErr(call(ADMIN, "POST", `/admin/policies/${finance.id}/rollback`, { versionId: rb.id }), 409, "already_active");
});

async function sha(bytes) { return Buffer.from(await crypto.subtle.digest("SHA-256", bytes)).toString("hex"); }

test("workflow: package upload, signature verified, assign, rollout progress, pause, resume, rollback", async () => {
  const { ok, call, api } = setup();
  const bytes = Buffer.from("fake installer bytes (test data)");
  isErr(call(ADMIN, "POST", "/admin/packages", { applicationId: "a-lumen", version: "1.6.0", fileName: "x.msi", sizeBytes: 1, sha256: "nope" }), 422, "invalid_request");
  const meta = { applicationId: "a-lumen", version: "1.6.0", fileName: "lumen-1.6.0.signed.msi", sizeBytes: bytes.length, sha256: await sha(bytes) };
  const pkg = ok(ADMIN, "POST", "/admin/packages", meta, undefined, 201);
  assert.equal(pkg.signatureStatus, "pending");
  isErr(call(ADMIN, "POST", `/admin/packages/${pkg.id}/assign`, { target: { type: "all" } }), 409, "package_not_verified");
  const done = api.handle({ method: "PUT", path: `/admin/packages/${pkg.id}/content`, raw: bytes, claims: ADMIN }).body;
  assert.equal(done.signatureStatus, "verified");
  const res = ok(ADMIN, "POST", `/admin/packages/${pkg.id}/assign`, { target: { type: "all" } });
  assert.equal(res.rollout.status, "running");
  assert.ok(res.rollout.total >= 3);
  const id = res.rollout.id;
  const progress = () => structuredClone(ok(ADMIN, "GET", `/admin/rollouts/${id}`));
  const p1 = progress(); const p2 = progress();
  assert.ok(p2.succeeded + p2.failed > p1.succeeded + p1.failed, "progress advances while running");
  assert.equal(ok(ADMIN, "POST", `/admin/rollouts/${id}/pause`).status, "paused");
  const frozen = progress(); assert.equal(progress().pending, frozen.pending, "paused rollout does not advance");
  isErr(call(ADMIN, "POST", `/admin/rollouts/${id}/pause`), 409, "invalid_transition");
  assert.equal(ok(ADMIN, "POST", `/admin/rollouts/${id}/resume`).status, "running");
  assert.equal(ok(ADMIN, "POST", `/admin/rollouts/${id}/rollback`).status, "rolled_back");
  // Hash mismatch and unsigned/tampered names fail verification.
  const wrong = ok(ADMIN, "POST", "/admin/packages", { ...meta, sha256: "f".repeat(64) }, undefined, 201);
  assert.equal(api.handle({ method: "PUT", path: `/admin/packages/${wrong.id}/content`, raw: bytes, claims: ADMIN }).body.signatureStatus, "invalid");
  const uns = ok(ADMIN, "POST", "/admin/packages", { ...meta, fileName: "lumen-1.6.0.unsigned.msi" }, undefined, 201);
  assert.equal(api.handle({ method: "PUT", path: `/admin/packages/${uns.id}/content`, raw: bytes, claims: ADMIN }).body.signatureStatus, "unsigned");
});

test("application lifecycle and availability rules", () => {
  const { ok, call } = setup();
  const a = ok(ADMIN, "POST", "/admin/applications", { name: "Test App" }, undefined, 201);
  assert.equal(a.lifecycle, "draft");
  isErr(call(ADMIN, "POST", `/admin/applications/${a.id}/lifecycle`, { lifecycle: "published" }), 409, "no_versions");
  ok(ADMIN, "POST", `/admin/applications/${a.id}/versions`, { version: "1.0.0" }, undefined, 201);
  assert.equal(ok(ADMIN, "POST", `/admin/applications/${a.id}/lifecycle`, { lifecycle: "published" }).lifecycle, "published");
  isErr(call(ADMIN, "DELETE", `/admin/applications/${a.id}`), 409, "still_published");
  assert.deepEqual(ok(ADMIN, "PUT", `/admin/applications/${a.id}/availability`, { all: false, departments: ["d-fin"], platforms: ["windows"] }).availability, { all: false, departments: ["d-fin"], platforms: ["windows"] });
});

test("portal: catalog, compatibility, install request, history progress, fix-it hints", () => {
  let t = 1_700_000_000_000;
  const { ok, call } = setup({ now: () => t });
  const me = ok(EMP, "GET", "/portal/me");
  assert.equal(me.employee.name, "Ravi Menon");
  const issue = me.devices.find((d) => d.complianceIssues.length).complianceIssues[0];
  assert.ok(issue.hint && issue.code, "issues carry a plain-language hint");
  const cat = ok(EMP, "GET", "/portal/catalog");
  assert.equal(cat.device.os, "windows");
  const ids = cat.items.map((i) => i.id);
  assert.ok(ids.includes("a-ledger") && !ids.includes("a-pixel"), "availability rules apply (Finance sees Ledger, not Pixel Forge)");
  assert.ok(!ids.includes("a-lens"), "draft apps are hidden");
  const ledger = cat.items.find((i) => i.id === "a-ledger");
  assert.equal(ledger.installedVersionId, "a-ledger-v8.0.1");
  for (const k of ["versions", "latestVersionId", "compatible", "installedVersionId", "category"]) assert.ok(k in ledger);
  for (const k of ["id", "version", "compatible", "reason"]) assert.ok(k in ledger.versions[0]);
  const req = ok(EMP, "POST", "/portal/install-requests", { applicationId: "a-ledger", versionId: "a-ledger-v8.1.0" }, undefined, 201);
  assert.equal(req.action, "update");
  isErr(call(EMP, "POST", "/portal/install-requests", { applicationId: "a-ledger", versionId: "a-ledger-v8.1.0" }), 409, "already_requested");
  isErr(call(EMP, "POST", "/portal/install-requests", { applicationId: "a-pixel", versionId: "a-pixel-v3.1.0" }), 403, "not_available");
  assert.equal(ok(EMP, "GET", "/portal/history").items[0].status, "requested");
  t += 5000; assert.equal(ok(EMP, "GET", "/portal/history").items[0].status, "in_progress");
  t += 5000; assert.equal(ok(EMP, "GET", "/portal/history").items[0].status, "succeeded");
  assert.equal(ok(EMP, "GET", "/portal/catalog").items.find((i) => i.id === "a-ledger").installedVersionId, "a-ledger-v8.1.0");
});

test("portal install is refused for incompatible platforms", () => {
  const { call, ok } = setup();
  // Mei (macOS) cannot install the Windows-only Ledger Desk even if she calls the API directly.
  const mei = claimsFor("e-1003", ["employee"]);
  assert.equal(ok(mei, "GET", "/portal/catalog").device.os, "macos");
  const r = call(mei, "POST", "/portal/install-requests", { applicationId: "a-ledger", versionId: "a-ledger-v8.1.0" });
  assert.ok([403, 409].includes(r.status));
});

test("audit search filters and records actors", () => {
  const { ok } = setup();
  ok(HELP, "POST", "/admin/devices/dv-2003/suspend");
  const res = ok(ADMIN, "GET", "/admin/audit", {}, { actor: "hana", action: "device." });
  assert.ok(res.total >= 1 && res.items.every((a) => a.actor.toLowerCase().includes("hana") && a.action.startsWith("device.")));
});
