// Readiness probe (GET /api/v1/ready). TEMPORARY / TEST DATA only: temp directories and a fake identity provider.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { statSync } from "node:fs";
import { dirname, join } from "node:path";
import { startApp, startFakeKeycloak } from "./helpers.mjs";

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
