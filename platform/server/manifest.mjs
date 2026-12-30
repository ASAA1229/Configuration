// ASAA ecosystem service manifest v1 (contracts/asaa-ecosystem/v1/service-manifest.schema.json), served unauthenticated
// at GET /.well-known/asaa-service. Secret-free: only names, versions and ok/degraded/down/disabled values.

import { readFileSync } from "node:fs";
import { configSummary } from "./config.mjs";

export const SERVICE_ID = "config-server";
export const PROJECT = "CONFIGURATION";
const COMMIT = /^[0-9a-f]{7,40}$/;
const ENVIRONMENTS = new Set(["development", "test", "staging", "production", "local-prod"]);
export const CAPABILITIES = ["configuration.devices", "configuration.policies", "configuration.packages", "configuration.employees"];

let cachedVersion;
function packageVersion() {
  if (cachedVersion === undefined) {
    try { cachedVersion = String(JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version).slice(0, 64); } catch { cachedVersion = "0.0.0"; }
  }
  return cachedVersion;
}

export function manifestCommit(env = process.env) {
  const value = String(env.CONFIG_BUILD_COMMIT ?? "").trim().toLowerCase();
  return COMMIT.test(value) ? value : null;
}

export function manifestEnvironment(env = process.env) {
  const value = String(env.CONFIG_ENVIRONMENT ?? "").trim();
  return ENVIRONMENTS.has(value) ? value : "development";
}

export function buildManifest({ config, dbOk, backup, env = process.env, now = new Date() }) {
  const summary = configSummary(config);
  const checks = {
    database: dbOk ? "ok" : "down",
    keycloakJwtVerification: summary.keycloakJwtVerification ? "ok" : "disabled",
    keycloakAdmin: summary.keycloakAdmin ? "ok" : "disabled",
    asaaIntegration: summary.asaaIntegration ? "ok" : "disabled",
    // Only whether the scheduled backups are fine, so an unauthenticated monitor can raise the alarm. Not part of `status`.
    backups: !backup || backup.state === "not_monitored" ? "disabled" : backup.ok ? "ok" : "degraded",
  };
  return {
    schema: "asaa.service-manifest.v1",
    service: SERVICE_ID,
    project: PROJECT,
    version: packageVersion(),
    commit: manifestCommit(env),
    environment: manifestEnvironment(env),
    status: dbOk ? "ok" : "down",
    checkedAt: now.toISOString(),
    checks,
    capabilities: CAPABILITIES,
    contracts: { serviceManifest: "v1" },
  };
}
