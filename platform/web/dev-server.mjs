// Dev static server for the Configuration web front-ends. Node standard library only.
//   node platform/web/dev-server.mjs [--mock] [--port 8088] [--host 127.0.0.1]
// Serves /admin, /portal and /shared. With --mock it also serves a mock API (contract v1) and a mock identity
// provider, both clearly labelled TEMPORARY / TEST DATA. Without --mock, /api is not served here (the real backend does that).
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join, normalize, extname, sep } from "node:path";

const ROOT = dirname(fileURLToPath(import.meta.url));
const MOUNTS = { "/admin": join(ROOT, "admin"), "/portal": join(ROOT, "portal"), "/shared": join(ROOT, "shared") };
const TYPES = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png" };

function securityHeaders(extraConnect = "") {
  return {
    "Content-Security-Policy": `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'${extraConnect}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
  };
}

export async function startDevServer({ port = 8088, host = "127.0.0.1", mock = false, now, autoEnrollMs = 6000 } = {}) {
  let mockApi, mockOidc, origin = `http://${host}:${port}`;
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, origin);
      // Keep one canonical origin (the mock issuer and redirect URIs depend on it).
      if (mock && req.headers.host && `http://${req.headers.host}` !== origin) { res.writeHead(302, { Location: origin + req.url }); res.end(); return; }
      if (mock && mockOidc && (await mockOidc.handle(req, res, url))) return;
      if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url);
      if (url.pathname === "/") { res.writeHead(200, { "Content-Type": TYPES[".html"], ...securityHeaders() }); res.end(`<!doctype html><meta charset="utf-8"><title>Configuration web (dev)</title><link rel="icon" href="data:,"><link rel="stylesheet" href="/shared/tokens.css"><link rel="stylesheet" href="/shared/base.css"><body><main class="signin"><div class="card"><h1>ASAA Configuration (dev server)</h1><p><a href="/admin/">Administrator dashboard</a></p><p><a href="/portal/">Company portal</a></p>${mock ? "<p class=\"banner-test\">MOCK MODE: TEST DATA</p>" : ""}</div></main></body>`); return; }
      for (const [prefix, dir] of Object.entries(MOUNTS)) {
        if (url.pathname === prefix) { res.writeHead(302, { Location: `${prefix}/` }); res.end(); return; }
        if (!url.pathname.startsWith(`${prefix}/`)) continue;
        if (mock && url.pathname.endsWith("/config.json") && prefix !== "/shared") {
          res.writeHead(200, { "Content-Type": TYPES[".json"], ...securityHeaders() });
          res.end(JSON.stringify({ issuer: mockOidc.issuer, clientId: prefix === "/admin" ? "config-admin" : "config-portal", apiBase: "/api/v1", mock: true })); return;
        }
        let rel = decodeURIComponent(url.pathname.slice(prefix.length)); if (rel.endsWith("/")) rel += "index.html";
        const file = normalize(join(dir, rel));
        if (!file.startsWith(dir + sep)) { res.writeHead(403); res.end("Forbidden"); return; }
        try {
          if (!(await stat(file)).isFile()) throw new Error("not a file");
          res.writeHead(200, { "Content-Type": TYPES[extname(file)] ?? "application/octet-stream", ...securityHeaders() });
          res.end(await readFile(file));
        } catch { res.writeHead(404, securityHeaders()); res.end("Not found"); }
        return;
      }
      res.writeHead(404, securityHeaders()); res.end("Not found");
    } catch {
      res.writeHead(500); res.end("Internal error");
    }
  });

  async function handleApi(req, res, url) {
    const json = (status, body, extra = {}) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...extra }); res.end(status === 204 ? undefined : JSON.stringify(body)); };
    if (!mock) return json(502, { error: { code: "no_backend", message: "No backend is attached to the dev server. Start with --mock or use the real server.", requestId: req.headers["x-request-id"] ?? "none" } });
    const chunks = []; for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    const isJson = (req.headers["content-type"] ?? "").includes("application/json");
    let body = {};
    if (isJson && raw.length) { try { body = JSON.parse(raw.toString()); } catch { return json(400, { error: { code: "invalid_json", message: "Request body is not valid JSON.", requestId: "mock" } }); } }
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    const claims = bearer ? mockOidc.verifyAccessToken(bearer) : null;
    const out = mockApi.handle({ method: req.method, path: url.pathname.slice("/api/v1".length), query: Object.fromEntries(url.searchParams), body, raw: isJson ? undefined : raw, claims });
    json(out.status, out.body, { "X-Request-Id": out.requestId });
  }

  await new Promise((resolve) => server.listen(port, host, resolve));
  const actual = server.address().port;
  origin = `http://${host}:${actual}`;
  if (mock) {
    const { createMockApi } = await import("./mock/mock-api.mjs");
    const { createMockOidc } = await import("./mock/mock-oidc.mjs");
    mockApi = createMockApi({ autoEnrollMs, ...(now ? { now } : {}) });
    mockOidc = createMockOidc({ origin, ...(now ? { now } : {}) });
  }
  return { server, origin, port: actual, close: () => new Promise((r) => server.close(r)) };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const opt = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : d; };
  const mock = args.includes("--mock");
  const { origin } = await startDevServer({ port: Number(opt("port", 8088)), host: opt("host", "127.0.0.1"), mock });
  console.log(`Configuration web dev server: ${origin}/admin/  ${origin}/portal/`);
  if (mock) console.log("MOCK MODE: TEMPORARY / TEST DATA. Mock identity MFA code is 000000. Do not use outside local development.");
}
