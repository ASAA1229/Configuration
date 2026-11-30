// HTTP application: node:http server, router, request ids, body limits, security headers, CORS, structured logs,
// authentication (user JWT / signed device) and error rendering. Business logic lives in services/*.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { loadConfig } from "./config.mjs";
import { migrate, openDb } from "./db.mjs";
import { createAudit } from "./audit.mjs";
import { loadOrCreateSigningKey } from "./crypto.mjs";
import { createLogger } from "./logger.mjs";
import { createJwtVerifier } from "./jwt.mjs";
import { createKeycloakAdmin } from "./keycloak.mjs";
import { createAsaaClient } from "./asaa-client.mjs";
import { ApiError, forbidden, unauthenticated } from "./errors.mjs";
import { routes } from "./routes.mjs";
import { createEmployeeService } from "./services/employees.mjs";
import { createDeviceService } from "./services/devices.mjs";
import { createPolicyService } from "./services/policies.mjs";
import { createPackageService } from "./services/packages.mjs";
import { createMonitoringService } from "./services/monitoring.mjs";
import { createAsaaSync } from "./services/asaa-sync.mjs";

// ---- router
const compile = (path) => {
  const names = [];
  const re = new RegExp(`^/api/v1${path.replace(/\{(\w+)\}/g, (_, n) => { names.push(n); return "([^/]+)"; })}$`);
  return { re, names };
};
const compiled = routes.map((r) => ({ ...r, ...compile(r.path) }));

function match(method, path) {
  let pathMatched = false;
  for (const r of compiled) {
    const m = r.re.exec(path);
    if (!m) continue;
    pathMatched = true;
    if (r.method !== method) continue;
    const params = {};
    for (const [i, n] of r.names.entries()) {
      try { params[n] = decodeURIComponent(m[i + 1]); } catch { throw new ApiError(400, "BAD_REQUEST", "Malformed path parameter"); }
    }
    return { route: r, params };
  }
  return { route: null, pathMatched };
}

async function readBody(req, limit) {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > limit) throw new ApiError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${limit} bytes`);
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new ApiError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${limit} bytes`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "cross-origin-resource-policy": "same-origin",
};

export function createApp(configOverrides = {}, deps = {}) {
  const config = deps.config ?? loadConfig(process.env, configOverrides);
  const now = deps.now ?? (() => new Date());
  const logger = deps.logger ?? createLogger({ level: config.logLevel });
  const startedAt = now().toISOString();

  const db = deps.db ?? openDb(config.dbPath);
  migrate(db);
  const audit = createAudit(db, { now });
  const signingKey = loadOrCreateSigningKey(config.signingKeyPath, { log: logger });
  const keycloak = createKeycloakAdmin(config.keycloak, deps.fetchImpl);
  const asaa = createAsaaClient(config.asaa, deps.fetchImpl);
  const jwt = createJwtVerifier({ issuer: config.keycloak.issuer, jwksUrl: config.keycloak.jwksUrl, allowedClients: config.keycloak.allowedClients, fetchImpl: deps.fetchImpl ?? fetch, now: () => now().getTime() });

  const policies = createPolicyService({ db, audit, signingKey, now });
  const devices = createDeviceService({ db, audit, config, signingKey, policyRevision: policies.revision, now });
  const employees = createEmployeeService({ db, audit, keycloak, now });
  const packages = createPackageService({ db, audit, config, signingKey, now });
  const monitoring = createMonitoringService({ db, audit, config, devices, keycloak, asaa, startedAt });
  const svc = { employees, devices, policies, packages, monitoring, audit, asaa, asaaSync: createAsaaSync({ db, audit, asaa, now }) };

  const rate = new Map();
  const limited = (ip, max = 30, windowMs = 60_000) => {
    const t = Date.now();
    const hits = (rate.get(ip) ?? []).filter((x) => t - x < windowMs);
    hits.push(t);
    rate.set(ip, hits);
    if (rate.size > 5000) for (const [k, v] of rate) if (!v.some((x) => t - x < windowMs)) rate.delete(k);
    return hits.length > max;
  };

  async function authenticateUser(req, route, base) {
    const header = req.headers.authorization ?? "";
    const m = /^Bearer\s+(\S+)$/i.exec(header);
    if (!m) throw unauthenticated("A Keycloak bearer token is required");
    const principal = await jwt.verify(m[1]);
    if (employees.sessions.isRevoked(principal.sid)) throw unauthenticated("This session has been revoked");
    const actor = { actorType: "user", actorId: principal.sub, ip: base.ip, requestId: base.requestId };
    const employee = employees.employees.resolveForUser(principal, actor);
    principal.employee = employee;
    principal.employeeId = employee?.id ?? null;
    if (!route.roles.some((r) => principal.roles.includes(r))) {
      audit.append({ ...actor, action: "auth.denied", detail: { reason: "missing role", path: base.path, required: route.roles } });
      throw forbidden("Your account does not have a role that permits this action", "ROLE_REQUIRED");
    }
    if (route.portal && (!employee || employee.status !== "active")) {
      audit.append({ ...actor, action: "auth.denied", detail: { reason: "employee not active", path: base.path } });
      throw forbidden("Your employee record is not active", "EMPLOYEE_NOT_ACTIVE");
    }
    if (employee && employee.status === "deactivated") throw forbidden("Your employee record is deactivated", "EMPLOYEE_NOT_ACTIVE");
    const seen = principal.sid ? employees.sessions.touch(principal, { ip: base.ip, userAgent: req.headers["user-agent"] }) : null;
    if (seen?.created) audit.append({ ...actor, action: "auth.session.started", targetType: "session", targetId: principal.sid, detail: { client: principal.clientId } });
    return principal;
  }

  function send(res, status, body, extra = {}) {
    const payload = body === undefined ? "" : JSON.stringify(body);
    res.writeHead(status, { ...(body === undefined ? {} : { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(payload) }), ...extra });
    res.end(payload);
  }

  async function handle(req, res) {
    const requestId = randomUUID();
    const started = process.hrtime.bigint();
    const ip = req.socket.remoteAddress ?? null;
    res.setHeader("x-request-id", requestId);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    const url = new URL(req.url ?? "/", "http://localhost");
    const path = url.pathname.length > 1 ? url.pathname.replace(/\/$/, "") : url.pathname;
    let status = 500;
    let who = null;
    try {
      const origin = req.headers.origin;
      const originAllowed = origin && config.corsAllowedOrigins.includes(origin);
      if (originAllowed) {
        res.setHeader("access-control-allow-origin", origin);
        res.setHeader("vary", "Origin");
        res.setHeader("access-control-expose-headers", "X-Request-Id, X-Package-Sha256, X-Package-Signature, X-Package-Manifest");
      }
      if (req.method === "OPTIONS") {
        if (!originAllowed) throw new ApiError(403, "CORS_ORIGIN_DENIED", "Origin is not allowed");
        res.setHeader("access-control-allow-methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
        res.setHeader("access-control-allow-headers", "Authorization, Content-Type");
        res.setHeader("access-control-max-age", "600");
        status = 204;
        return send(res, 204);
      }
      const { route, params, pathMatched } = match(req.method, path);
      if (!route) throw pathMatched ? new ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed for this path") : new ApiError(404, "NOT_FOUND", "No such endpoint");

      const base = { ip, requestId, path };
      if (route.rateLimit && limited(ip)) throw new ApiError(429, "RATE_LIMITED", "Too many requests");

      let rawBody = Buffer.alloc(0);
      let body = {};
      if (route.body !== "stream") {
        rawBody = await readBody(req, config.maxJsonBodyBytes);
        if (rawBody.length > 0 && route.method !== "GET") {
          try { body = JSON.parse(rawBody.toString("utf8")); } catch { throw new ApiError(400, "INVALID_JSON", "Request body is not valid JSON"); }
        }
      }

      const c = { req, res, svc, config, params, query: Object.fromEntries(url.searchParams), body, rawBody, ...base };
      if (route.auth === "user") {
        c.principal = await authenticateUser(req, route, base);
        who = c.principal.sub;
        c.actor = { actorType: "user", actorId: c.principal.sub, ip, requestId };
      } else if (route.auth === "device" || route.auth === "device-any") {
        c.device = devices.authenticate({ method: req.method, path, headers: req.headers, rawBody, ip, requestId }, { allowAnyStatus: route.auth === "device-any" });
        who = c.device.id;
        c.actor = { actorType: "device", actorId: c.device.id, ip, requestId };
      } else {
        c.actor = { actorType: "anonymous", ip, requestId };
      }

      const out = await route.handler(c);
      status = out.status ?? 200;
      if (out.file) {
        res.writeHead(200, { "content-type": "application/octet-stream", "content-length": out.file.size, ...out.file.headers });
        await pipeline(createReadStream(out.file.path), res);
        return;
      }
      return send(res, status, status === 204 ? undefined : out.body, out.headers);
    } catch (err) {
      if (err instanceof ApiError) {
        status = err.status;
        if (err.status === 401 && path.includes("/agent/") === false) res.setHeader("www-authenticate", "Bearer");
        if (res.headersSent) { res.destroy(); return; }
        return send(res, status, { error: { code: err.code, message: err.message, requestId, ...(err.details ? { details: err.details } : {}) } });
      }
      logger.error("unhandled error", { requestId, path, error: err?.message, stack: err?.stack });
      status = 500;
      if (res.headersSent) { res.destroy(); return; }
      return send(res, 500, { error: { code: "INTERNAL_ERROR", message: "Internal server error", requestId } });
    } finally {
      logger.info("request", { requestId, method: req.method, path, status, ms: Number(process.hrtime.bigint() - started) / 1e6, actor: who, ip });
    }
  }

  const server = createServer((req, res) => { handle(req, res).catch((err) => { logger.error("handler crashed", { error: err?.message }); res.destroy(); }); });
  server.headersTimeout = 20_000;
  server.requestTimeout = 10 * 60_000;

  const listen = () => new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, () => {
      const a = server.address();
      logger.info("listening", { host: config.host, port: a.port });
      resolve(`http://${config.host === "::" ? "localhost" : config.host}:${a.port}`);
    });
  });
  const close = () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => { try { db.close(); } catch { /* already closed */ } resolve(); }); });

  return { server, db, config, svc, signingKey, audit, listen, close };
}
