// HTTP application: node:http server, router, request ids, body limits, security headers, CORS, structured logs,
// authentication (user JWT / signed device) and error rendering. Business logic lives in services/*.

import { createServer } from "node:http";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { extname, join, resolve, sep } from "node:path";
import { pipeline } from "node:stream/promises";
import { loadConfig, resolveUserAuth, securityPosture } from "./config.mjs";
import { migrate, one, openDb } from "./db.mjs";
import { createAudit } from "./audit.mjs";
import { createLogger } from "./logger.mjs";
import { createJwtVerifier } from "./jwt.mjs";
import { createProxyTrust } from "./proxy.mjs";
import { createSigningKeys } from "./signing-keys.mjs";
import { createKeycloakAdmin } from "./keycloak.mjs";
import { createIdentityQueueWorker } from "./services/identity-queue.mjs";
import { createAsaaClient } from "./asaa-client.mjs";
import { ApiError, conflict, forbidden, unauthenticated } from "./errors.mjs";
import { ADMIN, STAFF, routes } from "./routes.mjs";
import { REQUEST_ID_HEADER, resolveRequestId, runWithRequestId } from "./request-context.mjs";
import { buildManifest } from "./manifest.mjs";
import { createEmployeeService } from "./services/employees.mjs";
import { createDeviceService } from "./services/devices.mjs";
import { createPolicyService } from "./services/policies.mjs";
import { createPackageService } from "./services/packages.mjs";
import { createMonitoringService } from "./services/monitoring.mjs";
import { createAsaaSync } from "./services/asaa-sync.mjs";
import { createMfaService } from "./services/mfa.mjs";
import { createBreakGlass } from "./services/break-glass.mjs";
import { createLifecycleService } from "./services/lifecycle.mjs";
import { createAccessService } from "./services/access.mjs";
import { createBackupService } from "./services/backups.mjs";
import { createWebhookService } from "./services/webhook.mjs";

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

// ---- static web apps: platform/web/admin at /admin/, platform/web/portal at /portal/, platform/web/shared at /shared/
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8", ".map": "application/json" };
const STATIC_MOUNTS = ["admin", "portal", "shared"];

export function staticTarget(webRoot, path) {
  const m = /^\/(admin|portal|shared)(\/.*)?$/.exec(path);
  if (!m || !webRoot) return null;
  const base = resolve(webRoot, m[1]);
  if (!existsSync(base)) return null;
  let rel;
  try { rel = decodeURIComponent(m[2] ?? "/"); } catch { return { status: 400 }; }
  if (rel.includes("\0") || rel.split("/").some((seg) => seg.startsWith(".") && seg !== "")) return { status: 404 };
  let file = resolve(base, "." + rel);
  if (file !== base && !file.startsWith(base + sep)) return { status: 404 };
  if (existsSync(file) && statSync(file).isDirectory()) file = join(file, "index.html");
  if (!existsSync(file) || !statSync(file).isFile()) return { status: 404 };
  return { file, type: MIME[extname(file).toLowerCase()] ?? "application/octet-stream" };
}

// A file's ETag comes from its content; the hash is made again only when the file changes.
const tags = new Map();
function etagOf(file, stat) {
  const known = tags.get(file), mark = `${stat.mtimeMs}:${stat.size}`;
  if (known?.mark === mark) return known.tag;
  const tag = `"${createHash("sha256").update(readFileSync(file)).digest("base64url").slice(0, 27)}"`;
  tags.set(file, { mark, tag });
  return tag;
}

// What the second-step rule still asks of this sign-in; null when nothing. The gate and GET /me/mfa both use it.
export function missingStep({ config, mfa, principal }) {
  if (!config.requireMfa || !principal.mfaOwner) return null;
  if (config.mfaSource === "keycloak") return principal.amr.some((m) => m === "otp" || m === "mfa") ? null : "provider";
  if (!mfa.isEnrolled(principal.mfaOwner)) return "enroll";
  if (!principal.sid) return "session";
  return mfa.isSessionVerified(principal.sid) ? null : "verify";
}

export function createApp(configOverrides = {}, deps = {}) {
  const config = deps.config ?? loadConfig(process.env, configOverrides);
  const now = deps.now ?? (() => new Date());
  const logger = deps.logger ?? createLogger({ level: config.logLevel });
  const startedAt = now().toISOString();

  const db = deps.db ?? openDb(config.dbPath);
  migrate(db);
  const audit = createAudit(db, { now });
  const signingKey = createSigningKeys({ path: config.signingKeyPath, nextPath: config.signingNextKeyPath, nextActivatesAt: config.signingNextActivatesAt, now, log: logger });
  const keycloak = createKeycloakAdmin(config.keycloak, deps.fetchImpl);
  const asaa = createAsaaClient(config.asaa, deps.fetchImpl);
  const userAuth = resolveUserAuth(config);
  const jwt = createJwtVerifier({ ...userAuth, fetchImpl: deps.fetchImpl ?? fetch, now: () => now().getTime() });
  const proxies = createProxyTrust(config.trustedProxies ?? []);
  // Identity-provider origins the served web apps may call (discovery, token, JWKS): CSP connect-src.
  const idpOrigins = [...new Set([config.keycloak.issuer, config.oidc?.issuer].filter(Boolean).map((u) => new URL(u).origin))].join(" ");

  const policies = createPolicyService({ db, audit, signingKey, config, now });
  const devices = createDeviceService({ db, audit, config, signingKey, policyRevision: policies.revision, onReport: policies.rollouts.onReport, onEvents: policies.rollouts.onEvents, now });
  const employees = createEmployeeService({ db, audit, keycloak, sessionIdleMinutes: config.sessionIdleMinutes, now });
  const identityQueue = createIdentityQueueWorker({ configured: keycloak.configured, intervalMs: config.identityQueueIntervalMs, logger, flush: (o) => employees.flushIdpQueue({ actorType: "system" }, { automatic: true, ...o }) });
  const packages = createPackageService({ db, audit, config, signingKey, now });
  const backups = createBackupService({ db, audit, config, now });
  const monitoring = createMonitoringService({ db, audit, config, devices, policies, backups, keycloak, asaa, startedAt, now, webhook: () => { const { state, problem, failed } = webhook.status(); return { state, problem, failed }; } });
  const webhook = createWebhookService({ db, audit, config: config.webhook, logger, nonCompliantDevices: monitoring.nonCompliantDevices, now, net: deps.webhookNet });
  const webhookWorker = createIdentityQueueWorker({ name: "webhook", configured: webhook.configured, intervalMs: config.webhook.intervalMs, maxDelayMs: config.webhook.intervalMs, logger, flush: webhook.run });
  const mfa = createMfaService({ db, audit, signingKey, now });
  const breakGlass = createBreakGlass({ db, audit, now });
  const lifecycle = createLifecycleService({ db, audit, employees, devices, mfa });
  const access = createAccessService({ db, audit, policies, now });
  // Readiness (GET /api/v1/ready): the database answers and the server signing key is loaded. Booleans only, never values.
  const readiness = () => {
    let database = true;
    try { one(db, "SELECT 1"); } catch { database = false; }
    let key = true;
    try { key = Boolean(signingKey.keySet()?.current); } catch { key = false; }
    const checks = { database: database ? "ok" : "fail", signingKey: key ? "ok" : "fail", userAuth: userAuth.issuer ? userAuth.provider : "not_configured" };
    return { ready: database && key, checks };
  };
  const svc = { readiness, signingKeys: signingKey, mfa, lifecycle, employees, devices, policies, packages, monitoring, access, backups, webhook, audit, asaa, asaaSync: createAsaaSync({ db, audit, asaa, now }) };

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
    if (!m) throw unauthenticated(userAuth.provider === "oidc" ? "A bearer token is required" : "A Keycloak bearer token is required");
    const principal = await jwt.verify(m[1]);
    if (employees.sessions.isRevoked(principal.sid)) throw unauthenticated("This session has been revoked");
    if (employees.sessions.isExpired(principal)) throw unauthenticated("This session expired after being idle; sign in again");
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
    // Second factor: every linked employee, and every administrator or helpdesk account even without an employee record.
    // The only way around it is a break-glass grant made on the server itself (cli-db.mjs break-glass): timed and audited.
    const staff = STAFF.some((r) => principal.roles.includes(r));
    principal.mfaOwner = employee || staff ? mfa.ownerFor(principal) : null;
    const isAdmin = ADMIN.some((r) => principal.roles.includes(r));
    const missing = missingStep({ config, mfa, principal });
    principal.step = missing && isAdmin && breakGlass.isOpen(principal.sub) ? null : missing; // shown by GET /me/mfa
    const gated = config.requireMfa && !route.mfaExempt && principal.mfaOwner && !(isAdmin && breakGlass.use(principal, actor));
    if (config.mfaSource === "keycloak" && route.path.startsWith("/me/mfa") && req.method !== "GET") {
      throw conflict("MFA is managed by the company login (Keycloak); use its account console or ask an administrator to reset your authenticator", "MFA_MANAGED_BY_IDP");
    }
    if (gated) {
      // honour the identity provider's assertion: the realm browser flow requires password + TOTP and marks the token amr=otp
      if (missing === "provider") throw forbidden("Sign in with your authenticator app (company login) to continue", "MFA_REQUIRED");
      if (missing === "enroll") throw forbidden("Enroll an authenticator app before continuing", "MFA_ENROLLMENT_REQUIRED");
      if (missing === "session") throw forbidden("Your sign-in has no session id, so the second factor cannot be recorded for it. The sign-in service must add one to the token", "MFA_REQUIRED");
      if (missing === "verify") throw forbidden("Verify your authenticator code to continue", "MFA_REQUIRED");
    }
    return principal;
  }

  function send(res, status, body, extra = {}) {
    const payload = body === undefined ? "" : JSON.stringify(body);
    res.writeHead(status, { ...(body === undefined ? {} : { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(payload) }), ...extra });
    res.end(payload);
  }

  async function handle(req, res, requestId) {
    const started = process.hrtime.bigint();
    const ip = proxies.clientIp(req);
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
        res.setHeader("access-control-allow-headers", "Authorization, Content-Type, X-Request-Id");
        res.setHeader("access-control-max-age", "600");
        status = 204;
        return send(res, 204);
      }
      if ((req.method === "GET" || req.method === "HEAD") && STATIC_MOUNTS.some((s) => path === "/" + s || path.startsWith("/" + s + "/"))) {
        const t = staticTarget(config.webRoot, path);
        if (t) {
          if (!t.file) throw new ApiError(t.status, t.status === 400 ? "bad_request" : "not_found", "No such file");
          if (!url.pathname.endsWith("/") && path === "/" + path.split("/")[1]) { status = 301; res.writeHead(301, { location: path + "/" }); return res.end(); }
          res.setHeader("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' " + idpOrigins + "; frame-ancestors 'none'; base-uri 'none'");
          res.setHeader("cache-control", "no-cache");
          const stat = statSync(t.file), etag = etagOf(t.file, stat);
          res.setHeader("etag", etag);
          if (String(req.headers["if-none-match"] ?? "").split(",").some((x) => x.trim().replace(/^W\//, "") === etag)) { status = 304; res.writeHead(304); return res.end(); }
          status = 200;
          res.writeHead(200, { "content-type": t.type, "content-length": stat.size });
          if (req.method === "HEAD") return res.end();
          await pipeline(createReadStream(t.file), res);
          return;
        }
      }
      if (path === "/.well-known/asaa-service") {
        if (req.method !== "GET" && req.method !== "HEAD") { res.setHeader("allow", "GET, HEAD"); throw new ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed for this path"); }
        let dbOk = true;
        try { one(db, "SELECT 1"); } catch { dbOk = false; }
        status = 200;
        const manifest = JSON.stringify(buildManifest({ config, dbOk, backup: backups.health(), now: now() }));
        res.writeHead(200, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(manifest) });
        return res.end(req.method === "HEAD" ? undefined : manifest);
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
        c.device = devices.authenticate({ method: req.method, path: req.url, headers: req.headers, rawBody, ip, requestId }, { allowAnyStatus: route.auth === "device-any" });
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
        return send(res, status, { error: { code: err.code.toLowerCase(), message: err.message, requestId, ...(err.details ? { details: err.details } : {}) } });
      }
      logger.error("unhandled error", { requestId, path, error: err?.message, stack: err?.stack });
      status = 500;
      if (res.headersSent) { res.destroy(); return; }
      return send(res, 500, { error: { code: "internal_error", message: "Internal server error", requestId } });
    } finally {
      logger.info("request", { requestId, method: req.method, path, status, ms: Number(process.hrtime.bigint() - started) / 1e6, actor: who, ip });
    }
  }

  // Ecosystem correlation: reuse a valid incoming X-Request-ID, otherwise generate one. The id is echoed, logged, written to
  // audit records and, through the async request context, forwarded on outbound ASAA calls.
  const server = createServer((req, res) => { const requestId = resolveRequestId(req.headers[REQUEST_ID_HEADER]); runWithRequestId(requestId, () => handle(req, res, requestId)).catch((err) => { logger.error("handler crashed", { error: err?.message }); res.destroy(); }); });
  server.headersTimeout = 20_000;
  server.requestTimeout = 10 * 60_000;

  const listen = () => new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, () => {
      const a = server.address();
      logger.info("listening", { host: config.host, port: a.port });
      identityQueue.start();
      webhook.begin();
      webhookWorker.start();
      if (webhook.settings.problem) logger.warn("the webhook is not used", { problem: webhook.settings.problem });
      for (const w of securityPosture(config).warnings) logger.warn("security setting needs attention", w);
      if (config.requireMfa) logger.warn("administrators without an employee record now need a second factor too; if nobody can sign in, use break-glass on the server (docs/deploy/PRODUCTION_SAFETY.md)", { mfaSource: config.mfaSource });
      const b = backups.health();
      if (!b.ok) logger.warn("backups need attention", { state: b.state, message: b.message });
      resolve(`http://${config.host === "::" ? "localhost" : config.host}:${a.port}`);
    });
  });
  const close = () => Promise.all([identityQueue.stop(), webhookWorker.stop()]).then(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => { try { db.close(); } catch { /* already closed */ } resolve(); }); }));

  return { server, db, config, svc, signingKey, audit, identityQueue, listen, close };
}
