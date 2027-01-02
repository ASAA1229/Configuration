// ASAA client, OpenAPI contract, monitoring, db CLI. TEMPORARY / TEST DATA.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";
import { routes } from "../../server/routes.mjs";
import { buildOpenApi, CONTRACT_PATH } from "../../server/scripts/gen-openapi.mjs";
import { startServerEnv } from "./cli-helper.mjs";

let kc, ctx, admin;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

describe("ASAA integration (CFG-22)", () => {
  test("disabled when not configured: NOT_YET_AVAILABLE, nothing faked", async () => {
    const st = await ctx.api("GET", "/admin/asaa/status", { token: admin });
    assert.equal(st.json.configured, false);
    assert.equal(st.json.mode, "read-only");
    for (const p of ["/admin/asaa/employees", "/admin/asaa/departments"]) {
      const r = await ctx.api("GET", p, { token: admin });
      assert.equal(r.status, 501);
      assert.equal(r.json.error.code, "not_yet_available");
    }
    assert.equal((await ctx.api("POST", "/admin/asaa/sync", { token: admin })).json.error.code, "not_yet_available");
  });

  test("when configured it reads over HTTP GET only, with the service token, and syncs locally", async () => {
    const seen = [];
    const asaa = createServer((req, res) => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization });
      res.setHeader("content-type", "application/json");
      const u = new URL(req.url, "http://x");
      if (u.pathname === "/api/v1/administration/units") return res.end(JSON.stringify([{ id: "d-1", unit_type: "Department", unit_code: "ENG", name: "TEST DEPT From ASAA", status: "Active", parent_id: null }]));
      if (u.pathname === "/api/v1/hr/employees") return res.end(JSON.stringify([{ id: "e-1", first_name: "Imported", last_name: "(TEST DATA)", work_email: "from-asaa@test.invalid", status: "Active", employment_type: "Full-time" }, { id: "e-2", first_name: "Bad", last_name: "Mail", work_email: "not-an-email", status: "Active", employment_type: "Full-time" }]));
      if (u.pathname === "/api/v1/hr/employees/e-1/employment-records") return res.end(JSON.stringify([{ department_id: "d-1", effective_from: "2020-01-01", effective_to: null }]));
      if (u.pathname === "/api/v1/hr/employees/e-2/employment-records") return res.end("[]");
      res.statusCode = 404;
      res.end("{}");
    });
    await new Promise((r) => asaa.listen(0, "127.0.0.1", r));
    const c2 = await startApp({ keycloak: kc, configOverrides: { asaa: { baseUrl: `http://127.0.0.1:${asaa.address().port}`, serviceToken: "test-service-token" } } });
    try {
      const list = await c2.api("GET", "/admin/asaa/employees", { token: admin });
      assert.equal(list.status, 200);
      assert.equal(list.json.items.length, 2);
      const sync = await c2.api("POST", "/admin/asaa/sync", { token: admin });
      assert.deepEqual(sync.json, { departments: { created: 1, updated: 0 }, employees: { created: 1, updated: 0, skipped: 1 } });
      const emps = await c2.api("GET", "/admin/employees?q=from-asaa", { token: admin });
      assert.equal(emps.json.items[0].status, "created", "sync never activates anyone");
      assert.ok(emps.json.items[0].departmentId);
      assert.ok(seen.every((s) => s.method === "GET" && s.auth === "Bearer test-service-token" && s.url.startsWith("/api/v1/")));
      assert.equal((await c2.api("GET", "/admin/status", { token: admin })).json.integrations.asaaIntegration, true);
    } finally {
      await c2.cleanup();
      await new Promise((r) => { asaa.closeAllConnections?.(); asaa.close(r); });
    }
  });
});

describe("OpenAPI contract", () => {
  const spec = JSON.parse(readFileSync(CONTRACT_PATH, "utf8"));
  test("the committed file matches what the route table generates (run `npm run openapi` after route changes)", () => {
    assert.deepEqual(spec, JSON.parse(JSON.stringify(buildOpenApi())));
  });
  test("describes every contract v1 endpoint", () => {
    const need = [
      "POST /admin/enrollment-tokens", "POST /agent/enroll", "POST /admin/devices/{id}/approve", "POST /admin/devices/{id}/reject", "POST /admin/devices/{id}/revoke", "POST /admin/devices/{id}/suspend",
      "GET /agent/policy", "POST /agent/report", "POST /agent/events", "GET /agent/packages/assigned", "GET /agent/packages/{id}/download", "POST /agent/install-status", "GET /agent/update",
      "GET /admin/employees", "POST /admin/employees", "POST /admin/employees/{id}/activate", "POST /admin/employees/{id}/suspend", "POST /admin/employees/{id}/deactivate",
      "GET /admin/departments", "GET /admin/assignments", "GET /admin/devices", "GET /admin/devices/{id}", "GET /admin/applications", "GET /admin/packages", "POST /admin/packages",
      "GET /admin/policies", "POST /admin/policies", "POST /admin/policies/{name}/rollback", "GET /admin/reports/summary", "GET /admin/audit",
      "GET /portal/catalog", "POST /portal/install-requests", "GET /portal/history", "GET /me/sessions", "DELETE /me/sessions/{id}",
    ];
    for (const n of need) {
      const [m, p] = n.split(" ");
      assert.ok(spec.paths[p]?.[m.toLowerCase()], `missing ${n}`);
    }
    assert.equal(Object.values(spec.paths).reduce((n, p) => n + Object.keys(p).length, 0), routes.length);
    assert.ok(spec.components.schemas.Error);
  });
});

describe("monitoring and status", () => {
  test("fleet summary and operational status reflect devices and the audit chain", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "mon@test.invalid", kcId: "kc-mon" });
    const d = await approvedDevice(ctx, kc, e.id, { serial: "MON-1" });
    await agentCall(ctx, d, "POST", "/agent/report", { inventory: { installedApps: [] }, compliance: { checks: [{ id: "firewall", status: "pass" }] }, agentVersion: "1.0.0" });
    await agentCall(ctx, d, "GET", "/agent/policy");
    const sum = await ctx.api("GET", "/admin/reports/summary", { token: admin });
    assert.ok(sum.json.devices.byStatus.approved >= 1);
    assert.ok(sum.json.approvedDevices.compliance.compliant >= 1);
    assert.ok(sum.json.approvedDevices.connectivity.online >= 1);
    const st = await ctx.api("GET", "/admin/status", { token: admin });
    assert.equal(st.json.status, "ok");
    assert.equal(st.json.auditChain.ok, true);
    assert.equal(st.json.integrations.keycloakAdminActive, false);
    assert.equal(st.json.core.source, "platform/core");
    assert.ok(!JSON.stringify(st.json).includes("secret"), "status never carries configuration values");
    const ev = await ctx.api("GET", `/admin/events?deviceId=${d.id}`, { token: admin });
    assert.equal(ev.status, 200);
    const health = await ctx.api("GET", "/health");
    assert.deepEqual(health.json, { status: "ok" });
  });
});

describe("database commands (db:migrate, db:backup, db:restore)", () => {
  test("migrate, backup and restore work end to end through the CLI", () => {
    const dir = mkdtempSync(join(tmpdir(), "cfg-cli-test-"));
    try {
      const env = startServerEnv(dir);
      const cli = (...args) => spawnSync(process.execPath, [fileURLToPath(new URL("../../server/cli-db.mjs", import.meta.url)), ...args], { env, encoding: "utf8" });
      const mig = cli("migrate");
      assert.equal(mig.status, 0, mig.stderr);
      assert.ok(JSON.parse(mig.stdout.trim().split("\n").pop()).applied.length >= 1);
      const bak = cli("backup", join(dir, "snap.db"));
      assert.equal(bak.status, 0, bak.stderr);
      assert.ok(existsSync(join(dir, "snap.db")));
      const res = cli("restore", join(dir, "snap.db"));
      assert.equal(res.status, 0, res.stderr);
      assert.equal(cli("restore", join(dir, "missing.db")).status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("web app support (static apps, paging, monitoring aliases)", () => {
  test("serves platform/web apps at /admin/, /portal/ and /shared/ and blocks traversal", async () => {
    const root = mkdtempSync(join(tmpdir(), "cfg-web-test-"));
    for (const d of ["admin", "portal", "shared"]) mkdirSync(join(root, d));
    writeFileSync(join(root, "admin", "index.html"), "<h1>TEST admin</h1>");
    writeFileSync(join(root, "shared", "api.js"), "export const x = 1;");
    writeFileSync(join(root, "secret.txt"), "outside");
    const c = await startApp({ keycloak: kc, configOverrides: { webRoot: root } });
    try {
      const a = await fetch(`${c.base}/admin/`);
      assert.equal(a.status, 200);
      assert.match(a.headers.get("content-type"), /text\/html/);
      assert.match(await a.text(), /TEST admin/);
      assert.match(a.headers.get("content-security-policy"), /script-src 'self'/);
      assert.equal((await fetch(`${c.base}/shared/api.js`)).headers.get("content-type").startsWith("text/javascript"), true);
      // A file the browser already has is not sent again; after a change it is.
      const tag = (await fetch(`${c.base}/shared/api.js`)).headers.get("etag");
      const again = (t) => fetch(`${c.base}/shared/api.js`, { headers: { "if-none-match": t, "cache-control": "no-cache" } });
      assert.match(tag, /^"[\w-]{27}"$/);
      const same = await again(`W/${tag}`);
      assert.deepEqual([same.status, await same.text(), same.headers.get("etag")], [304, "", tag]);
      assert.match(same.headers.get("content-security-policy"), /script-src 'self'/);
      assert.equal((await again('"other"')).status, 200);
      writeFileSync(join(root, "shared", "api.js"), "export const x = 22;");
      const changed = await again(tag);
      assert.deepEqual([changed.status, await changed.text()], [200, "export const x = 22;"]);
      assert.equal((await fetch(`${c.base}/portal/`)).status, 404, "no index.html in portal");
      assert.equal((await fetch(`${c.base}/admin/..%2fsecret.txt`)).status, 404);
      assert.equal((await fetch(`${c.base}/admin/%2e%2e/secret.txt`)).status, 404);
      assert.equal((await fetch(`${c.base}/admin`, { redirect: "manual" })).status, 301);
      // API routes are unaffected by the static mounts.
      assert.equal((await c.api("GET", "/admin/employees", { token: admin })).status, 200);
    } finally {
      await c.cleanup();
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("lists accept q, page and pageSize and answer { items, total }", async () => {
    for (let i = 0; i < 5; i++) await ctx.api("POST", "/admin/departments", { token: admin, body: { name: `TEST DEPT page ${i}` } });
    const p1 = await ctx.api("GET", "/admin/departments?q=page&page=1&pageSize=2", { token: admin });
    assert.equal(p1.json.items.length, 2);
    assert.equal(p1.json.total, 5);
    const p3 = await ctx.api("GET", "/admin/departments?q=page&page=3&pageSize=2", { token: admin });
    assert.equal(p3.json.items.length, 1);
    const emp = await ctx.api("GET", "/admin/employees?page=1&pageSize=1", { token: admin });
    assert.equal(emp.json.items.length, 1);
    assert.ok(emp.json.total >= 1);
  });

  test("monitoring sub-paths, policy validate/conflicts, overrides and the suspend result shape", async () => {
    for (const p of ["health", "connectivity", "compliance", "security-events", "activity"]) assert.equal((await ctx.api("GET", `/admin/monitoring/${p}`, { token: admin })).status, 200, p);
    const conn = (await ctx.api("GET", "/admin/monitoring/connectivity", { token: admin })).json;
    assert.deepEqual(Object.keys(conn).sort(), ["offline", "online", "stale", "total"]);
    assert.deepEqual(Object.keys((await ctx.api("GET", "/admin/monitoring/compliance", { token: admin })).json).sort(), ["compliant", "nonCompliant", "topIssues", "total", "unknown"]);
    const doc = { type: "securityBaseline", name: "TEST", mode: "audit", settings: { firewall: true } };
    assert.equal((await ctx.api("POST", "/admin/policies/validate", { token: admin, body: { content: doc } })).json.valid, true);
    assert.equal((await ctx.api("POST", "/admin/policies/validate", { token: admin, body: { content: { type: "nope" } } })).json.valid, false);
    await ctx.api("POST", "/admin/policies", { token: admin, body: { name: "web-pol", content: doc } });
    await ctx.api("POST", "/admin/policy-assignments", { token: admin, body: { policyName: "web-pol", targetType: "all" } });
    const conflicts = await ctx.api("POST", "/admin/policies/web-pol/conflicts", { token: admin, body: { content: { ...doc, mode: "enforce", settings: { firewall: false } } } });
    assert.equal(conflicts.status, 200);
    assert.ok(Array.isArray(conflicts.json.conflicts));
    const v = await ctx.api("POST", "/admin/policies/web-pol/versions", { token: admin, body: { content: doc, note: "TEST" } });
    assert.equal(v.json.version, 2);
    const e = await createActiveEmployee(ctx, kc, { email: "suspend-shape@test.invalid", kcId: "kc-suspend-shape" });
    await approvedDevice(ctx, kc, e.id, { serial: "SHAPE-1" });
    const sus = await ctx.api("POST", `/admin/employees/${e.id}/suspend`, { token: admin });
    assert.equal(sus.json.accessRevoked, true);
    assert.equal(sus.json.devicesFlagged, 1);
    assert.equal(sus.json.employee.status, "suspended");
    const ov = await ctx.api("POST", "/admin/overrides", { token: admin, body: { scope: "all", reason: "TEST", ttlMinutes: 100000 } });
    assert.equal(ov.status, 422, "overrides are capped at 72 hours");
  });

  test("portal /me returns the employee and devices", async () => {
    const e = await createActiveEmployee(ctx, kc, { email: "me-shape@test.invalid", kcId: "kc-me-shape" });
    await approvedDevice(ctx, kc, e.id, { serial: "ME-1" });
    const me = await ctx.api("GET", "/portal/me", { token: kc.mint({ sub: "kc-me-shape", roles: ["employee"] }) });
    assert.equal(me.status, 200);
    assert.equal(me.json.employee.email, "me-shape@test.invalid");
    assert.equal(me.json.devices[0].status, "approved");
  });
});
