// Opt-in LIVE test of the Configuration ASAA client (CFG-I03, CFG-22) against a RUNNING ASAA API (branch feat/project-followups)
// with a real Keycloak token. TEMPORARY / TEST DATA only (seed.py). Needs the disposable stack:
//   1. disposable Keycloak with the asaa realm (see live-clients.test.mjs), KC_TEST_BASE / KC_TEST_ADMIN_USER / KC_TEST_ADMIN_PASSWORD
//   2. node platform/test/identity/asaa-live/asaa-live-up.mjs up --asaa <ASAA clone>/apps/ap-api --port 55481
//   3. CONFIG_LIVE_ASAA=1 ASAA_LIVE_BASE=http://127.0.0.1:55481 node --test platform/test/identity/live-asaa.test.mjs
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { createServer as createHttp } from "node:http";
import { admin, codeFor, createUser, deleteCreatedUsers, jwtClaims, login, rawSecret } from "./live-kit.mjs";
import { createAsaaClient } from "../../server/asaa-client.mjs";
import { startApp, adminToken, startFakeKeycloak } from "../server/helpers.mjs";

const LIVE = process.env.CONFIG_LIVE_ASAA === "1" && Boolean(process.env.ASAA_LIVE_BASE);
const skip = LIVE ? false : "set CONFIG_LIVE_ASAA=1 and ASAA_LIVE_BASE (see the header) to run against a running ASAA API";
const BASE = (process.env.ASAA_LIVE_BASE ?? "").replace(/\/$/, "");
const SEEDED = 405;

let reader, noPerm, calls;
const recording = (log) => async (url, init) => { log.push({ method: init?.method ?? "GET", url: String(url) }); return fetch(url, init); };

async function tokenFor(roles) {
  const secret = rawSecret();
  const u = await createUser({ groups: ["employees"], otpSecret: secret });
  for (const r of roles) {
    const role = (await admin("GET", `/roles/${encodeURIComponent(r)}`)).json;
    await admin("POST", `/users/${u.id}/role-mappings/realm`, [role]);
  }
  const res = await login(u, { client: "asaa-portal", redirect: "http://127.0.0.1:5173/cb", otp: () => codeFor(secret) });
  assert.ok(res.ok, JSON.stringify({ kind: res.kind, status: res.status }));
  return res.tokens.access_token;
}

before(async () => {
  if (!LIVE) return;
  reader = await tokenFor(["hr:employee:read", "organization:structure:read"]);
  noPerm = await tokenFor([]);
});
after(async () => { if (LIVE) await deleteCreatedUsers(); });

const clientFor = (token, base = BASE, log = []) => createAsaaClient({ baseUrl: base, serviceToken: token }, recording(log));

test("the Keycloak token carries aud=asaa-api, org_id and exactly the read permissions the client needs", { skip }, async () => {
  const c = jwtClaims(reader);
  assert.ok([].concat(c.aud).includes("asaa-api"));
  assert.ok(c.org_id);
  assert.ok(c.permissions.includes("hr:employee:read") && c.permissions.includes("organization:structure:read"));
  assert.ok(!c.permissions.includes("hr:employee:write"), "read-only token");
});

test("departments: only Active units of type Department are returned", { skip }, async () => {
  const deps = await clientFor(reader).listDepartments();
  const names = deps.map((d) => d.name).sort();
  assert.deepEqual(names, ["TEST Department A (TEMPORARY / TEST DATA)", "TEST Department B (TEMPORARY / TEST DATA)"]);
  assert.ok(deps.every((d) => d.id && d.code?.startsWith("TST-DEPT-") && d.status === "Active"));
});

test("employees: paginates across several pages (200 per page) and returns every seeded employee once", { skip }, async () => {
  calls = [];
  const emps = await clientFor(reader, BASE, calls).listEmployees();
  assert.equal(emps.length, SEEDED);
  assert.equal(new Set(emps.map((e) => e.id)).size, SEEDED, "no duplicates across pages");
  const pages = calls.filter((c) => /\/hr\/employees\?/.test(c.url)).map((c) => new URL(c.url).searchParams.get("offset"));
  assert.deepEqual(pages, ["0", "200", "400"], "three pages: 200 + 200 + 5");
  assert.ok(calls.filter((c) => /employment-records/.test(c.url)).length >= SEEDED, "one employment-record lookup per employee");
});

test("current department comes from the employment record in force today, not the newest or the first", { skip }, async () => {
  const emps = await clientFor(reader).listEmployees();
  const byCode = Object.fromEntries(emps.map((e) => [e.employeeCode, e]));
  const deps = Object.fromEntries((await clientFor(reader).listDepartments()).map((d) => [d.code, d.id]));
  assert.equal(byCode["TST-0000"].departmentId, deps["TST-DEPT-A"], "single open-ended record");
  assert.equal(byCode["TST-0001"].departmentId, deps["TST-DEPT-B"], "moved A -> B: the current record wins");
  assert.equal(byCode["TST-0002"].departmentId, deps["TST-DEPT-A"], "a future-dated record (2099) must not win today");
  assert.equal(byCode["TST-0003"].departmentId, deps["TST-DEPT-A"], "no record in force: falls back to the newest, documented behaviour");
  assert.equal(byCode["TST-0004"].departmentId, null, "no employment record: no department");
});

test("email normalization and display-name rules", { skip }, async () => {
  const emps = await clientFor(reader).listEmployees();
  const byCode = Object.fromEntries(emps.map((e) => [e.employeeCode, e]));
  assert.equal(byCode["TST-0010"].email, "mixed.case@example.invalid", "trimmed and lower-cased");
  assert.equal(byCode["TST-0011"].email, null);
  assert.match(byCode["TST-0012"].displayName, /^Prefy Test/, "preferred name wins over first name");
  assert.match(byCode["TST-0005"].displayName, /^Emp005 Test/, "first name when there is no preferred name");
  assert.equal(byCode["TST-0014"].displayName, "Emp014", "no last name: first name only, no stray space");
});

test("sync into Configuration: departments and employees upserted, employees without an email skipped, department linked, ASAA unchanged", { skip }, async () => {
  const kc = await startFakeKeycloak();
  const log = [];
  const ctx = await startApp({ keycloak: kc, configOverrides: { asaa: { baseUrl: BASE, serviceToken: reader } }, deps: { fetchImpl: recording(log) } });
  try {
    const admn = adminToken(kc);
    const before = await fetch(`${BASE}/api/v1/hr/employees?limit=1`, { headers: { authorization: `Bearer ${reader}` } });
    assert.equal(before.status, 200);
    const sync = await ctx.api("POST", "/admin/asaa/sync", { token: admn });
    assert.equal(sync.status, 200, sync.text);
    assert.deepEqual(sync.json.departments, { created: 2, updated: 0 });
    assert.equal(sync.json.employees.skipped, 1, "the employee without an email is skipped");
    assert.equal(sync.json.employees.created, SEEDED - 1);
    const again = await ctx.api("POST", "/admin/asaa/sync", { token: admn });
    assert.equal(again.json.employees.created, 0, "idempotent");
    assert.equal(again.json.employees.updated, SEEDED - 1);
    const list = await ctx.api("GET", "/admin/employees?q=emp001&limit=5", { token: admn });
    const e1 = list.json.items.find((e) => e.email === "emp001@example.invalid");
    assert.ok(e1?.departmentId, "department linked from the current employment record");
    const dep = await ctx.api("GET", `/admin/departments/${e1.departmentId}`, { token: admn });
    assert.match(dep.json.name, /Department B/);
    // Read-only: every request Configuration made to ASAA was a GET (only the backend's own fetches carry ASAA URLs here).
    const toAsaa = log.filter((c) => c.url.startsWith(BASE));
    assert.ok(toAsaa.length > 0 && toAsaa.every((c) => c.method === "GET"), "only GET requests reach ASAA");
    const st = await ctx.api("GET", "/admin/asaa/status", { token: admn });
    assert.equal(st.json.mode, "read-only");
  } finally { await ctx.cleanup(); await kc.close(); }
  const after = await (await fetch(`${BASE}/api/v1/hr/employees?limit=200&offset=200`, { headers: { authorization: `Bearer ${reader}` } })).json();
  assert.equal(after.length, 200, "ASAA data is unchanged");
});

test("the client exposes no write operation and ASAA refuses writes with a read-only token", { skip }, async () => {
  const c = clientFor(reader);
  assert.deepEqual(Object.keys(c).sort(), ["apiVersion", "configured", "listDepartments", "listEmployees"]);
  const w = await fetch(`${BASE}/api/v1/hr/employees`, { method: "POST", headers: { authorization: `Bearer ${reader}`, "content-type": "application/json" }, body: JSON.stringify({ first_name: "X", last_name: "Y", employment_type: "Full-time" }) });
  assert.equal(w.status, 403);
});

async function codeOf(p) { try { await p; return null; } catch (e) { return { status: e.status, code: e.code }; } }

test("error mapping against the live ASAA: 401, 403, 404", { skip }, async () => {
  assert.deepEqual(await codeOf(clientFor("not.a.jwt").listEmployees()), { status: 502, code: "ASAA_UNAUTHORIZED" });
  assert.deepEqual(await codeOf(clientFor(reader.slice(0, -4) + "AAAA").listEmployees()), { status: 502, code: "ASAA_UNAUTHORIZED" }, "bad signature");
  assert.deepEqual(await codeOf(clientFor(noPerm).listEmployees()), { status: 502, code: "ASAA_FORBIDDEN" });
  assert.deepEqual(await codeOf(clientFor(noPerm).listDepartments()), { status: 502, code: "ASAA_FORBIDDEN" });
  assert.deepEqual(await codeOf(clientFor(reader, `${BASE}/no-such-prefix`).listEmployees()), { status: 502, code: "ASAA_NOT_FOUND" });
});

test("error mapping: unreachable, timeout and bad response", { skip }, async () => {
  // unreachable: a port nothing listens on
  const free = await new Promise((r) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
  assert.deepEqual(await codeOf(clientFor(reader, `http://127.0.0.1:${free}`).listEmployees()), { status: 502, code: "ASAA_UNREACHABLE" });
  // timeout: accepts the connection and never answers
  const stall = createHttp(() => { /* never respond */ });
  await new Promise((r) => stall.listen(0, "127.0.0.1", r));
  try { assert.deepEqual(await codeOf(clientFor(reader, `http://127.0.0.1:${stall.address().port}`).listEmployees()), { status: 504, code: "ASAA_TIMEOUT" }); }
  finally { stall.closeAllConnections?.(); await new Promise((r) => stall.close(r)); }
  // bad response: HTTP 200 that is not a JSON array, and one that is not JSON at all
  for (const body of ['{"items":[]}', "<html>not json</html>"]) {
    const bad = createHttp((req, res) => { res.setHeader("content-type", "application/json"); res.end(body); });
    await new Promise((r) => bad.listen(0, "127.0.0.1", r));
    try { assert.deepEqual(await codeOf(clientFor(reader, `http://127.0.0.1:${bad.address().port}`).listDepartments()), { status: 502, code: "ASAA_BAD_RESPONSE" }, body); }
    finally { await new Promise((r) => bad.close(r)); }
  }
});
