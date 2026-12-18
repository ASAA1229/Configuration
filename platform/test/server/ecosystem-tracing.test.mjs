// ASAA ecosystem integration of config-server: X-Request-ID correlation (incoming, echoed, forwarded to ASAA) and the
// /.well-known/asaa-service manifest. TEMPORARY / TEST DATA only (temp database, fake ASAA fetch).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createAsaaClient } from "../../server/asaa-client.mjs";
import { currentRequestId, resolveRequestId, runWithRequestId } from "../../server/request-context.mjs";
import { manifestCommit, manifestEnvironment } from "../../server/manifest.mjs";
import { validate } from "../../../checks/lib/schema.mjs";
import { startApp } from "./helpers.mjs";

const contract = (name) => JSON.parse(readFileSync(new URL(`../../../contracts/asaa-ecosystem/v1/${name}`, import.meta.url), "utf8"));
const manifestSchema = contract("service-manifest.schema.json");
const registry = contract("ecosystem-registry.json");

test("request ids: valid incoming ids are reused, anything else is replaced by a UUID", () => {
  assert.equal(resolveRequestId("trace.abc_1234"), "trace.abc_1234");
  for (const bad of [undefined, "", "short", "bad id!", "x".repeat(65), ["trace-12345678"]]) assert.match(resolveRequestId(bad), /^[0-9a-f-]{36}$/);
  assert.equal(currentRequestId(), undefined);
  assert.equal(runWithRequestId("ctx-12345678", () => currentRequestId()), "ctx-12345678");
});

test("ASAA client forwards the current request id and sends none outside a request", async () => {
  const seen = [];
  const fetchImpl = async (_url, init) => { seen.push(init.headers["x-request-id"]); return { ok: true, status: 200, json: async () => [] }; };
  const client = createAsaaClient({ baseUrl: "http://asaa.test", serviceToken: "t" }, fetchImpl);
  await runWithRequestId("corr-0000-1111", () => client.listDepartments());
  await client.listDepartments();
  assert.deepEqual(seen, ["corr-0000-1111", undefined]);
});

test("HTTP: X-Request-ID is echoed when valid and generated otherwise", async () => {
  const ctx = await startApp();
  try {
    const echoed = await ctx.api("GET", "/health", { headers: { "x-request-id": "trace-12345678" } });
    assert.equal(echoed.headers.get("x-request-id"), "trace-12345678");
    const bad = await ctx.api("GET", "/health", { headers: { "x-request-id": "bad id!" } });
    assert.match(bad.headers.get("x-request-id"), /^[0-9a-f-]{36}$/);
    const error = await ctx.api("GET", "/no-such-route", { headers: { "x-request-id": "trace-87654321" } });
    assert.equal(error.status, 404);
    assert.equal(error.json.error.requestId, "trace-87654321");
  } finally {
    await ctx.cleanup();
  }
});

test("GET /.well-known/asaa-service is public, schema-valid, secret-free and matches the registry", async () => {
  const ctx = await startApp({ configOverrides: { asaa: { baseUrl: "http://asaa.test", serviceToken: "secret-service-token" } } });
  try {
    const res = await fetch(`${ctx.base}/.well-known/asaa-service`, { headers: { "x-request-id": "trace-manifest-1" } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("x-request-id"), "trace-manifest-1");
    const text = await res.text();
    const manifest = JSON.parse(text);
    assert.deepEqual(validate(manifestSchema, manifest), []);
    assert.equal(manifest.service, "config-server");
    assert.equal(manifest.project, "CONFIGURATION");
    assert.equal(manifest.status, "ok");
    assert.equal(manifest.checks.database, "ok");
    assert.equal(manifest.checks.asaaIntegration, "ok");
    assert.equal(manifest.checks.keycloakJwtVerification, "disabled");
    for (const secret of ["secret-service-token", "asaa.test", ctx.dir]) assert.equal(text.includes(secret), false);
    const entry = registry.projects.find((p) => p.code === "CONFIGURATION").services.find((s) => s.service === manifest.service);
    assert.equal(entry.manifestPath, "/.well-known/asaa-service");
    assert.equal((await fetch(`${ctx.base}/.well-known/asaa-service`, { method: "HEAD" })).status, 200);
    assert.equal((await fetch(`${ctx.base}/.well-known/asaa-service`, { method: "POST" })).status, 405);
  } finally {
    await ctx.cleanup();
  }
});

test("manifest commit and environment only take validated values", () => {
  assert.equal(manifestCommit({ CONFIG_BUILD_COMMIT: "ABCDEF1" }), "abcdef1");
  assert.equal(manifestCommit({ CONFIG_BUILD_COMMIT: "not-a-sha" }), null);
  assert.equal(manifestEnvironment({ CONFIG_ENVIRONMENT: "local-prod" }), "local-prod");
  assert.equal(manifestEnvironment({ CONFIG_ENVIRONMENT: "weird" }), "development");
});
