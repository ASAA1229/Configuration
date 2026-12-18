// Configuration service: a read-only, loopback-only HTTP API over the Configuration checks. Standard library only.
// Contract: api/config-service.openapi.json. Usage: node checks/service.mjs [--port 8290]
// Only GET is served. Secret references are never resolved; no secret values are read or returned.
// Ecosystem integration: GET /.well-known/asaa-service serves the ASAA service manifest
// (contracts/asaa-ecosystem/v1/service-manifest.schema.json) and every response carries X-Request-ID (a valid incoming
// value is reused, otherwise a new UUID), which is also written to the one-line JSON request log.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_ROOT, readJson } from "./lib/env.mjs";
import { runAll } from "./check-all.mjs";
import { collectAll } from "./check-dependency-approval.mjs";
import { buildInventory } from "./lib/inventory.mjs";
import { classifyImageRef } from "./lib/docker-ref.mjs";
import { defaultEnvironmentName, listEnvironments, resolveEnvironment } from "./lib/environments.mjs";
import { configurationVersion, loadLedger, verifyLedger } from "./lib/history.mjs";

export const DEFAULT_PORT = 8290;
export const HOST = "127.0.0.1";
const ENV_NAME = /^[a-z][a-z0-9-]*$/;
const OPENAPI_PATH = join(CONFIG_ROOT, "api", "config-service.openapi.json");
export const SERVICE_ID = "asaa-configuration";
export const REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{8,64}$/;
const COMMIT = /^[0-9a-f]{7,40}$/;
const ENVIRONMENTS = new Set(["development", "test", "staging", "production", "local-prod"]);

export const resolveRequestId = (header) => (typeof header === "string" && REQUEST_ID_PATTERN.test(header) ? header : randomUUID());

function releaseVersion() {
  try { return readFileSync(join(CONFIG_ROOT, "deploy", "release", "VERSION"), "utf8").trim().slice(0, 64) || "0.0.0"; } catch { return "0.0.0"; }
}

export function buildManifest(env = process.env, now = new Date()) {
  const version = configurationVersion();
  const commit = typeof version?.commit === "string" && COMMIT.test(version.commit) ? version.commit : null;
  const ledgerOk = version?.ledger?.chainOk === true;
  return {
    schema: "asaa.service-manifest.v1",
    service: SERVICE_ID,
    project: "CONFIGURATION",
    version: releaseVersion(),
    commit,
    environment: ENVIRONMENTS.has(env.CONFIG_ENVIRONMENT) ? env.CONFIG_ENVIRONMENT : "development",
    status: ledgerOk ? "ok" : "degraded",
    checkedAt: now.toISOString(),
    checks: { historyLedger: ledgerOk ? "ok" : "degraded" },
    capabilities: ["configuration.policy-checks", "configuration.environments", "configuration.inventory"],
    contracts: { serviceManifest: "v1" },
  };
}

const routes = {
  "/.well-known/asaa-service": () => [200, buildManifest()],
  "/v1/health": () => [200, { status: "ok", service: "asaa-configuration", configurationVersion: configurationVersion() }],
  "/v1/openapi.json": () => [200, readJson(OPENAPI_PATH)],
  "/v1/environments": () => [200, { environments: listEnvironments(), default: defaultEnvironmentName() }],
  "/v1/inventory": () => [200, { schema: "asaa.configuration.dependency-inventory.v1", records: [...buildInventory(collectAll()).values()] }],
  "/v1/history/verify": () => {
    const ledger = loadLedger();
    return [200, { entries: ledger.entries.length, ...verifyLedger(ledger) }];
  },
  "/v1/images/classify": (q) => {
    const ref = q.get("ref");
    if (!ref || ref.length > 512) return [400, { error: "query parameter ref is required (1-512 characters)" }];
    const c = classifyImageRef(ref);
    return [200, { reference: c.ref.raw, level: c.level, pinned: c.pinned, reason: c.reason, registry: c.ref.registry, repository: c.ref.repository, tag: c.ref.tag, digest: c.ref.digest }];
  },
  "/v1/policy/report": (q) => {
    const env = q.get("env") ?? defaultEnvironmentName();
    if (!ENV_NAME.test(env)) return [400, { error: "invalid environment name" }];
    return [200, runAll(env)];
  },
};

export function handle(method, rawUrl) {
  if (method !== "GET") return { status: 405, body: { error: "method not allowed; the service is read-only" }, headers: { allow: "GET" } };
  const url = new URL(rawUrl, `http://${HOST}`);
  const envMatch = /^\/v1\/environments\/([^/]+)$/.exec(url.pathname);
  try {
    if (envMatch) {
      const name = decodeURIComponent(envMatch[1]);
      if (!ENV_NAME.test(name)) return { status: 400, body: { error: "invalid environment name" } };
      if (!listEnvironments().includes(name)) return { status: 404, body: { error: "environment not defined" } };
      const r = resolveEnvironment(name);
      return { status: r.ok ? 200 : 422, body: r };
    }
    const route = Object.hasOwn(routes, url.pathname) ? routes[url.pathname] : undefined;
    if (!route) return { status: 404, body: { error: "not found" } };
    const [status, body] = route(url.searchParams);
    return { status, body };
  } catch {
    // The error message is not echoed: it could carry file contents.
    return { status: 500, body: { error: "internal error" } };
  }
}

// log: receives one JSON line per request (default stdout); pass () => {} to silence it.
export function createService({ log = (line) => process.stdout.write(line + "\n") } = {}) {
  return createServer((req, res) => {
    const requestId = resolveRequestId(req.headers["x-request-id"]);
    const { status, body, headers } = handle(req.method, req.url ?? "/");
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "x-request-id": requestId, ...headers });
    res.end(JSON.stringify(body));
    let path = "/";
    try { path = new URL(req.url ?? "/", `http://${HOST}`).pathname; } catch { /* malformed URL: logged as / */ }
    log(JSON.stringify({ ts: new Date().toISOString(), level: "info", msg: "request", service: SERVICE_ID, requestId, method: req.method, path, status }));
  });
}

if (process.argv[1]?.endsWith("service.mjs")) {
  const i = process.argv.indexOf("--port");
  const port = i >= 0 ? Number(process.argv[i + 1]) : DEFAULT_PORT;
  if (!Number.isInteger(port) || port < 0 || port > 65535) { console.error("usage: node checks/service.mjs [--port <0-65535>]"); process.exit(2); }
  createService().listen(port, HOST, function () { console.log(`asaa-configuration service listening on http://${HOST}:${this.address().port}`); });
}
