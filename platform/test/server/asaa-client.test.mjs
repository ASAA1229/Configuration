// Contract tests for the ASAA client. The fixtures copy the response SHAPE of ASAA's real routes on origin/new
// (asaa_people.api hr_router, asaa_governance.administration units). TEMPORARY / TEST DATA: no real person or unit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createAsaaClient, currentRecord, mapDepartment, mapEmployee } from "../../server/asaa-client.mjs";

const EMP = (n, over = {}) => ({ id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, organization_id: "org-test", employee_code: `T${n}`, first_name: "Test", last_name: `Person${n}`, preferred_name: null, work_email: `Person${n}@Test.invalid`, work_phone: null, employment_type: "Full-time", status: "Active", hire_date: "2024-01-15", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", created_by: "svc", version: 1, ...over });
const UNIT = (n, over = {}) => ({ id: `11111111-0000-4000-8000-${String(n).padStart(12, "0")}`, organization_id: "org-test", parent_id: null, unit_type: "Department", unit_code: `D${n}`, name: `Dept ${n}`, description: null, owner_subject: null, status: "Active", effective_from: "2024-01-01", effective_to: null, version: 1, ...over });
const REC = (dept, from = "2024-01-15", to = null) => ({ id: "r", employee_id: "e", department_id: dept, effective_from: from, effective_to: to, status: "Active", employment_type: "Full-time" });

function fake(handler) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    calls.push({ path: u.pathname, query: Object.fromEntries(u.searchParams), method: init.method, auth: init.headers.authorization });
    const r = await handler(u);
    return { ok: r.status === undefined || r.status < 400, status: r.status ?? 200, json: async () => { if (r.bad) throw new Error("x"); return r.body; } };
  };
  return { fetchImpl, calls };
}
const client = (f) => createAsaaClient({ baseUrl: "http://asaa.test/", serviceToken: "t" }, f.fetchImpl);

test("unconfigured client is NOT_YET_AVAILABLE and makes no call", async () => {
  const c = createAsaaClient({});
  await assert.rejects(c.listEmployees(), (e) => e.status === 501 && e.code === "NOT_YET_AVAILABLE");
  await assert.rejects(c.listDepartments(), (e) => e.code === "NOT_YET_AVAILABLE");
});

test("departments: units endpoint, Department/Active filter, offset paging, field mapping", async () => {
  const f = fake((u) => ({ body: u.searchParams.get("offset") === "0" ? Array.from({ length: 500 }, (_, i) => UNIT(i)) : [UNIT(500)] }));
  const deps = await client(f).listDepartments();
  assert.equal(deps.length, 501);
  assert.deepEqual(f.calls.map((c) => [c.path, c.query.offset, c.query.limit]), [["/api/v1/administration/units", "0", "500"], ["/api/v1/administration/units", "500", "500"]]);
  assert.equal(f.calls[0].query.unit_type, "Department");
  assert.equal(f.calls[0].query.status, "Active");
  assert.ok(f.calls.every((c) => c.method === "GET" && c.auth === "Bearer t"));
  assert.deepEqual(mapDepartment(UNIT(1)), { id: UNIT(1).id, name: "Dept 1", code: "D1", parentId: null, status: "Active" });
});

test("employees: hr/employees paging, department from the current employment record, email normalised", async () => {
  const f = fake((u) => {
    if (u.pathname === "/api/v1/hr/employees") return { body: [EMP(1), EMP(2, { work_email: null }), EMP(3, { preferred_name: "Pat" })] };
    if (u.pathname.endsWith("/employment-records")) return { body: u.pathname.includes("000000000001/") ? [REC("d-new", "2025-06-01"), REC("d-old", "2024-01-15", "2025-05-31")] : [] };
    return { status: 404, body: {} };
  });
  const emps = await client(f).listEmployees();
  assert.equal(emps.length, 3);
  assert.deepEqual([emps[0].email, emps[0].displayName, emps[0].departmentId, emps[0].employeeCode, emps[0].asaaStatus], ["person1@test.invalid", "Test Person1", "d-new", "T1", "Active"]);
  assert.equal(emps[1].email, null);
  assert.equal(emps[1].departmentId, null);
  assert.equal(emps[2].displayName, "Pat Person3");
  assert.equal(f.calls[0].path, "/api/v1/hr/employees");
  assert.equal(f.calls[0].query.limit, "200");
  assert.ok(f.calls.slice(1).every((c) => /^\/api\/v1\/hr\/employees\/[^/]+\/employment-records$/.test(c.path)));
});

test("employee paging continues while pages are full and stops on a short page", async () => {
  const f = fake((u) => {
    if (u.pathname === "/api/v1/hr/employees") return { body: u.searchParams.get("offset") === "0" ? Array.from({ length: 200 }, (_, i) => EMP(i)) : [EMP(200)] };
    return { body: [] };
  });
  assert.equal((await client(f).listEmployees()).length, 201);
  assert.deepEqual(f.calls.filter((c) => c.path === "/api/v1/hr/employees").map((c) => c.query.offset), ["0", "200"]);
});

test("currentRecord prefers the record covering today and falls back to the newest", () => {
  assert.equal(currentRecord([REC("a", "2025-01-01"), REC("b", "2024-01-01", "2024-12-31")], "2025-06-01").department_id, "a");
  assert.equal(currentRecord([REC("future", "2030-01-01"), REC("old", "2020-01-01", "2029-12-31")], "2025-06-01").department_id, "old");
  assert.equal(currentRecord([]), null);
  assert.equal(mapEmployee(EMP(9), null).departmentId, null);
});

test("errors are consistent: 401, 403, 404, 5xx, timeout, network, bad body, wrong shape", async () => {
  const run = (h) => client(fake(h)).listDepartments();
  await assert.rejects(run(() => ({ status: 401 })), (e) => e.status === 502 && e.code === "ASAA_UNAUTHORIZED");
  await assert.rejects(run(() => ({ status: 403 })), (e) => e.code === "ASAA_FORBIDDEN" && /organization:structure:read/.test(e.message));
  await assert.rejects(run(() => ({ status: 404 })), (e) => e.code === "ASAA_NOT_FOUND");
  await assert.rejects(run(() => ({ status: 500 })), (e) => e.code === "ASAA_ERROR");
  await assert.rejects(run(() => ({ bad: true })), (e) => e.code === "ASAA_BAD_RESPONSE");
  await assert.rejects(run(() => ({ body: { items: [] } })), (e) => e.code === "ASAA_BAD_RESPONSE");
  const timeout = createAsaaClient({ baseUrl: "http://a", serviceToken: "t" }, async () => { const e = new Error("t"); e.name = "TimeoutError"; throw e; });
  await assert.rejects(timeout.listDepartments(), (e) => e.status === 504 && e.code === "ASAA_TIMEOUT");
  const down = createAsaaClient({ baseUrl: "http://a", serviceToken: "t" }, async () => { throw new TypeError("fetch failed"); });
  await assert.rejects(down.listEmployees(), (e) => e.code === "ASAA_UNREACHABLE");
  const forbiddenEmp = fake((u) => (u.pathname.endsWith("employment-records") ? { status: 403 } : { body: [EMP(1)] }));
  await assert.rejects(client(forbiddenEmp).listEmployees(), (e) => e.code === "ASAA_FORBIDDEN");
});
