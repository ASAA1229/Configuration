// Tests for the Configuration service contract and behaviour. Run with: node --test checks/test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { createService, handle, HOST } from "../service.mjs";
import { CONFIG_ROOT, readJson } from "../lib/env.mjs";
import { validate } from "../lib/schema.mjs";

const spec = readJson(join(CONFIG_ROOT, "api", "config-service.openapi.json"));
const check = (name, value) => validate({ ...spec.components.schemas[name], $defs: spec.components.schemas }, value);

test("contract declares only GET operations with unique operation ids", () => {
  const ids = [];
  for (const item of Object.values(spec.paths)) {
    assert.deepEqual(Object.keys(item), ["get"]);
    ids.push(item.get.operationId);
  }
  assert.equal(new Set(ids).size, ids.length);
});

test("every parameter-free contract path is served", () => {
  for (const path of Object.keys(spec.paths)) {
    if (path.includes("{") || path === "/v1/policy/report" || path === "/v1/images/classify") continue;
    assert.equal(handle("GET", path).status, 200, path);
  }
});

test("health and environments match their schemas", () => {
  assert.deepEqual(check("Health", handle("GET", "/v1/health").body), []);
  const list = handle("GET", "/v1/environments").body;
  assert.deepEqual(check("EnvironmentList", list), []);
  assert.ok(list.environments.includes("local"));
});

test("environment resolution: ok, unknown, abstract and invalid names", () => {
  const ok = handle("GET", "/v1/environments/local");
  assert.equal(ok.status, 200);
  assert.deepEqual(check("ResolvedEnvironment", ok.body), []);
  assert.equal(handle("GET", "/v1/environments/nope").status, 404);
  assert.equal(handle("GET", "/v1/environments/..%2Fx").status, 400);
  assert.equal(handle("GET", "/v1/environments/base").status, 422);
});

test("image classification requires ref and flags unpinned references", () => {
  assert.equal(handle("GET", "/v1/images/classify").status, 400);
  const latest = handle("GET", "/v1/images/classify?ref=nginx:latest");
  assert.equal(latest.status, 200);
  assert.deepEqual(check("ImageClassification", latest.body), []);
  assert.equal(latest.body.pinned, false);
});

test("policy report rejects invalid environment names", () => {
  assert.equal(handle("GET", "/v1/policy/report?env=Bad_Name").status, 400);
});

test("non-GET methods and unknown paths are refused", () => {
  assert.equal(handle("POST", "/v1/health").status, 405);
  assert.equal(handle("DELETE", "/v1/inventory").status, 405);
  assert.equal(handle("GET", "/v1/constructor").status, 404);
  assert.equal(handle("GET", "/other").status, 404);
});

test("service listens on loopback and answers over HTTP", async () => {
  const server = createService({ log: () => {} });
  await new Promise((r) => server.listen(0, HOST, r));
  try {
    const base = `http://${HOST}:${server.address().port}`;
    assert.equal(server.address().address, HOST);
    const res = await fetch(`${base}/v1/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal((await res.json()).status, "ok");
    assert.equal((await fetch(`${base}/v1/health`, { method: "POST" })).status, 405);
  } finally {
    server.close();
  }
});
