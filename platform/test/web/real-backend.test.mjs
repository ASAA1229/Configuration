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
