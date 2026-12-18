// The vendored ASAA ecosystem registry (contracts/asaa-ecosystem/v1) must stay valid and complete: identical copies live
// in ASAA, JARVIS, Templates, Configuration and cloud, so drift is caught here. Also checks Configuration's own
// services: the X-Request-ID correlation and the /.well-known/asaa-service manifest of checks/service.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { CONFIG_ROOT, readJson } from "../lib/env.mjs";
import { validate } from "../lib/schema.mjs";
import { createService, DEFAULT_PORT, handle, HOST, SERVICE_ID } from "../service.mjs";

const DIR = join(CONFIG_ROOT, "contracts", "asaa-ecosystem", "v1");
const registry = readJson(join(DIR, "ecosystem-registry.json"));
const registrySchema = readJson(join(DIR, "ecosystem-registry.schema.json"));
const manifestSchema = readJson(join(DIR, "service-manifest.schema.json"));
const envelopeSchema = readJson(join(DIR, "event-envelope.schema.json"));
const PROJECTS = ["ASAA", "JARVIS", "TEMPLATES", "PORTFOLIO", "CONFIGURATION", "CLOUD"];
const byCode = (code) => registry.projects.find((p) => p.code === code);

test("registry is valid against the vendored registry schema", () => {
  assert.deepEqual(validate(registrySchema, registry), []);
  assert.equal(registry.schema, "asaa.ecosystem-registry.v1");
  assert.equal(registry.contracts.correlationHeader, "X-Request-ID");
});

test("registry lists every ASAA1229 project exactly once", () => {
  const codes = registry.projects.map((p) => p.code);
  assert.deepEqual([...codes].sort(), [...PROJECTS].sort());
  assert.equal(new Set(registry.projects.map((p) => p.repository.toLowerCase())).size, PROJECTS.length);
});

test("service ids are unique and every service has a base URL", () => {
  const ids = registry.projects.flatMap((p) => p.services.map((s) => s.service));
  assert.equal(new Set(ids).size, ids.length);
  for (const p of registry.projects) for (const s of p.services) assert.ok(s.devBaseUrl || s.localProdBaseUrl, s.service);
});

test("schema project enums cover every registry project", () => {
  for (const schema of [manifestSchema.properties.project, envelopeSchema.properties.project]) {
    for (const code of PROJECTS) assert.ok(schema.enum.includes(code), code);
  }
});

test("Configuration's registry entries match the ports this repository actually uses", () => {
  const services = Object.fromEntries(byCode("CONFIGURATION").services.map((s) => [s.service, s]));
  assert.equal(services[SERVICE_ID].devBaseUrl, `http://${HOST}:${DEFAULT_PORT}`);
  assert.equal(services["config-server"].localProdBaseUrl, "http://127.0.0.1:8090");
  const compose = readJson(join(CONFIG_ROOT, "deploy", "ops", "endpoints.json")).endpoints.find((e) => e.name === "config-server");
  assert.equal(new URL(compose.url).origin, services["config-server"].localProdBaseUrl);
  for (const s of Object.values(services)) assert.equal(s.manifestPath, "/.well-known/asaa-service");
});

test("asaa-configuration manifest is valid and matches the registry", () => {
  const r = handle("GET", "/.well-known/asaa-service");
  assert.equal(r.status, 200);
  assert.deepEqual(validate(manifestSchema, r.body), []);
  assert.equal(r.body.service, SERVICE_ID);
  assert.equal(r.body.project, "CONFIGURATION");
  assert.ok(byCode("CONFIGURATION").services.some((s) => s.service === r.body.service));
  assert.equal(handle("POST", "/.well-known/asaa-service").status, 405);
});

test("X-Request-ID: valid ids are echoed, invalid or missing ones replaced, and every request is logged with it", async () => {
  const lines = [];
  const server = createService({ log: (line) => lines.push(JSON.parse(line)) });
  await new Promise((r) => server.listen(0, HOST, r));
  try {
    const base = `http://${HOST}:${server.address().port}`;
    const echoed = await fetch(`${base}/v1/health`, { headers: { "x-request-id": "trace.abc_1234" } });
    assert.equal(echoed.headers.get("x-request-id"), "trace.abc_1234");
    const bad = await fetch(`${base}/v1/health`, { headers: { "x-request-id": "bad id!" } });
    assert.match(bad.headers.get("x-request-id"), /^[0-9a-f-]{36}$/);
    const missing = await fetch(`${base}/nope`);
    assert.equal(missing.status, 404);
    assert.match(missing.headers.get("x-request-id"), /^[0-9a-f-]{36}$/);
    const manifest = await fetch(`${base}/.well-known/asaa-service`);
    assert.deepEqual(validate(manifestSchema, await manifest.json()), []);
    assert.equal(lines.length, 4);
    assert.equal(lines[0].requestId, "trace.abc_1234");
    assert.deepEqual([lines[2].path, lines[2].status], ["/nope", 404]);
    assert.equal(lines[2].requestId, missing.headers.get("x-request-id"));
  } finally {
    server.close();
  }
});
