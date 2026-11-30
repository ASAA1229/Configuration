// ASAA client, OpenAPI contract, monitoring, db CLI. TEMPORARY / TEST DATA.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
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
      assert.equal(r.json.error.code, "NOT_YET_AVAILABLE");
    }
    assert.equal((await ctx.api("POST", "/admin/asaa/sync", { token: admin })).json.error.code, "NOT_YET_AVAILABLE");
  });

  test("when configured it reads over HTTP GET only, with the service token, and syncs locally", async () => {
    const seen = [];
    const asaa = createServer((req, res) => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization });
      res.setHeader("content-type", "application/json");
      if (req.url === "/api/v1/departments") return res.end(JSON.stringify({ items: [{ id: "d-1", name: "TEST DEPT From ASAA" }] }));
      if (req.url === "/api/v1/employees") return res.end(JSON.stringify([{ id: "e-1", email: "from-asaa@test.invalid", name: "Imported (TEST DATA)", departmentId: "d-1" }, { id: "e-2", email: "not-an-email", name: "Bad" }]));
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
