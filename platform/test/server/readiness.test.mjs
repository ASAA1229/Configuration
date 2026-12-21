// Readiness probe (GET /api/v1/ready). TEMPORARY / TEST DATA only: temp directories and a fake identity provider.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { statSync } from "node:fs";
import { dirname, join } from "node:path";
import { adminToken, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); });
after(async () => { await ctx.cleanup(); await kc.close(); });

describe("readiness probe", () => {
  test("ready when the database answers and the signing key is loaded; public, values never exposed", async () => {
    const r = await ctx.api("GET", "/ready");
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { status: "ready", checks: { database: "ok", signingKey: "ok", userAuth: "keycloak" } });
    assert.ok(!r.text.includes(kc.issuer), "no configuration values in the answer");
  });

  test("503 when the database is gone", async () => {
    const other = await startApp();
    try {
      other.app.db.close();
      const r = await other.api("GET", "/ready");
      assert.equal(r.status, 503);
      assert.equal(r.json.status, "not_ready");
      assert.equal(r.json.checks.database, "fail");
      assert.equal(r.json.checks.userAuth, "not_configured");
    } finally {
      await other.app.close().catch(() => {});
    }
  });

  test("a newly generated signing key sits in an owner-only directory (POSIX)", { skip: process.platform === "win32" }, () => {
    const keyPath = join(ctx.dir, "keys", "signing.pem");
    assert.equal(statSync(keyPath).mode & 0o777, 0o600);
    assert.equal(statSync(dirname(keyPath)).mode & 0o777, 0o700);
  });
});

describe("admin health report (GET /api/v1/admin/monitoring/health)", () => {
  test("ok with readiness checks and a timestamp when every critical check passes; staff only", async () => {
    const r = await ctx.api("GET", "/admin/monitoring/health", { token: adminToken(kc) });
    assert.equal(r.status, 200);
    assert.equal(r.json.status, "ok");
    assert.equal(r.json.database.ok, true);
    assert.deepEqual(r.json.readiness, { database: "ok", signingKey: "ok", userAuth: "keycloak" });
    assert.ok(!Number.isNaN(Date.parse(r.json.checkedAt)));
    assert.equal((await ctx.api("GET", "/admin/monitoring/health")).status, 401);
  });

  test("degraded, never ok, when the signing key is unavailable", async () => {
    const other = await startApp({ keycloak: kc });
    try {
      other.app.signingKey.keySet = () => { throw new Error("TEST: key unavailable"); };
      const r = await other.api("GET", "/admin/monitoring/health", { token: adminToken(kc) });
      assert.equal(r.status, 200);
      assert.equal(r.json.status, "degraded");
      assert.equal(r.json.readiness.signingKey, "fail");
      assert.equal((await other.api("GET", "/ready")).status, 503);
      assert.equal((await other.api("GET", "/health")).json.status, "ok", "liveness stays a liveness probe");
    } finally {
      await other.cleanup();
    }
  });
});
