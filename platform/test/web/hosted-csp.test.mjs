// The hosted dashboard and portal (Vercel) under the content security policy of platform/web/vercel.json, in a real browser:
// the real files at the hosted address, with exactly the headers of vercel.json, the real server behind /api, and a stand-in
// for the identity provider at its real address. Nothing external is contacted. TEMPORARY / TEST DATA only.
// CSP_LIVE=1 (by hand) also opens the real identity provider's sign-in page.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createSign, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { startApp } from "../server/helpers.mjs";
import { staticTarget } from "../../server/app.mjs";
import { exe, pw, skip } from "./browser.mjs";

const SITE = "https://configuration-web-sigma.vercel.app";
const WEB = fileURLToPath(new URL("../../web", import.meta.url));
const vercel = JSON.parse(readFileSync(new URL("../../web/vercel.json", import.meta.url), "utf8"));
const hosted = Object.fromEntries(["admin", "portal"].map((app) => [app, JSON.parse(readFileSync(new URL(`../../web/${app}/config.json`, import.meta.url), "utf8")).hosted]));
const IDENTITY = new URL(hosted.admin.issuer).origin;

const headersFor = (path) => Object.fromEntries(vercel.headers.filter((rule) => new RegExp(`^${rule.source}$`).test(path)).flatMap((rule) => rule.headers.map(({ key, value }) => [key.toLowerCase(), value])));
const parse = (text) => Object.fromEntries(text.split(";").map((part) => part.trim().split(/\s+/)).map(([name, ...sources]) => [name, sources]));
const policy = parse(headersFor("/admin/")["content-security-policy"]);

test("the hosted policy is exact: own files, the identity provider in config.json, nothing inline", () => {
  assert.deepEqual(policy, {
    "default-src": ["'self'"], "script-src": ["'self'"], "style-src": ["'self'"], "img-src": ["'self'", "data:"],
    "connect-src": ["'self'", IDENTITY], "object-src": ["'none'"], "frame-ancestors": ["'none'"], "base-uri": ["'none'"], "form-action": ["'self'"],
  });
  assert.equal(new URL(hosted.portal.issuer).origin, IDENTITY);
  for (const app of Object.values(hosted)) assert.ok(app.apiBase.startsWith("/"), "the hosted API is same-origin (a rewrite in vercel.json)");
});

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwks = { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig", alg: "RS256" }] };
const part = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const USERS = {
  admin: { sub: "auth0|csp-admin", email: "csp.admin@example.test", roles: ["config-admin"] },
  portal: { sub: "auth0|csp-employee", email: "csp.employee@example.test", roles: ["employee"] },
};
function mint(app, claims) {
  const { roles, ...user } = USERS[app];
  const now = Math.floor(Date.now() / 1000);
  const body = `${part({ alg: "RS256", typ: "JWT", kid: "k1" })}.${part({ iss: hosted[app].issuer, azp: hosted[app].clientId, iat: now, exp: now + 300, name: "Policy Check", email_verified: true, [hosted[app].rolesClaim]: roles, ...user, ...claims })}`;
  return `${body}.${createSign("RSA-SHA256").update(body).sign(privateKey, "base64url")}`;
}

let browser, keys, server;
before(async () => {
  if (skip) return;
  keys = createServer((req, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(jwks)));
  await new Promise((r) => keys.listen(0, "127.0.0.1", r));
  server = await startApp({ configOverrides: { oidc: { issuer: hosted.admin.issuer, audiences: [hosted.admin.audience], jwksUrl: `http://127.0.0.1:${keys.address().port}/`, allowedClients: [], rolesClaim: hosted.admin.rolesClaim, claimNamespace: "" } } });
  const { employees } = server.app.svc.employees; // also gives the audit page something to download
  const employee = await employees.create({ email: USERS.portal.email, displayName: "Policy Check (TEST DATA)", keycloakUserId: USERS.portal.sub }, { actorType: "system" });
  await employees.transition(employee.id, "activate", { actorType: "system" });
  browser = await pw.chromium.launch({ executablePath: exe, headless: true });
});
after(async () => { await browser?.close(); await server?.cleanup(); keys?.closeAllConnections(); keys?.close(); });

// A page of the hosted site. `violations` collects what the browser reports, `authorizations` the sign-in requests.
async function open(app, { csp, live = false } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const violations = [], authorizations = [];
  await page.exposeBinding("reportViolation", (_source, text) => violations.push(text));
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", (e) => window.reportViolation(`${e.effectiveDirective} ${e.blockedURI}`)));
  await page.route(`${SITE}/**`, async (route) => {
    const url = new URL(route.request().url());
    const headers = { ...headersFor(url.pathname), ...(csp ? { "content-security-policy": csp } : {}) };
    if (url.pathname.startsWith("/api/")) {
      const response = await route.fetch({ url: server.base + url.pathname + url.search });
      return route.fulfill({ response, headers: { ...response.headers(), ...headers } });
    }
    const target = staticTarget(WEB, url.pathname);
    if (!target?.file) return route.fulfill({ status: 404, headers, body: "" });
    return route.fulfill({ headers: { ...headers, "content-type": target.type }, body: readFileSync(target.file) });
  });
  let nonce;
  if (!live) await page.route(`${IDENTITY}/**`, (route) => {
    const url = new URL(route.request().url());
    const json = (body) => route.fulfill({ contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(body) });
    if (url.pathname === "/.well-known/openid-configuration") return json({ issuer: hosted[app].issuer, authorization_endpoint: `${IDENTITY}/authorize`, token_endpoint: `${IDENTITY}/oauth/token`, jwks_uri: `${IDENTITY}/.well-known/jwks.json` });
    if (url.pathname === "/.well-known/jwks.json") return json(jwks);
    if (url.pathname === "/oauth/token") return json({ token_type: "Bearer", expires_in: 300, access_token: mint(app, { aud: [hosted[app].audience] }), id_token: mint(app, { aud: hosted[app].clientId, nonce }) });
    authorizations.push(url.searchParams);
    nonce = url.searchParams.get("nonce");
    const back = `${url.searchParams.get("redirect_uri")}?code=c1&state=${encodeURIComponent(url.searchParams.get("state"))}`;
    return route.fulfill({ contentType: "text/html", body: `<title>Identity provider</title><script>location.replace(${JSON.stringify(back)})</script>` });
  });
  await page.goto(`${SITE}/${app}/`);
  return { ctx, page, violations, authorizations };
}
const signIn = (page) => page.getByRole("button", { name: "Sign in" }).click();

for (const [app, menu] of [["admin", "nav.sidebar a[data-route]"], ["portal", "nav a[data-route]"]]) {
  test(`${app}: sign-in, silent sign-in after a reload and every page work under the hosted policy`, { skip, timeout: 90_000 }, async () => {
    const { ctx, page, violations, authorizations } = await open(app);
    await signIn(page);
    await page.waitForSelector(menu);
    assert.equal(authorizations[0].get("redirect_uri"), `${SITE}/${app}/`);
    await page.reload();
    await page.waitForSelector(menu);
    assert.equal(authorizations[1].get("prompt"), "none");
    for (const route of await page.$$eval(menu, (links) => links.map((a) => a.dataset.route))) {
      await page.click(`${menu.replace("[data-route]", "")}[data-route="${route}"]`);
      await page.waitForSelector(`[data-route="${route}"][aria-current="page"]`);
      await page.waitForSelector("main h1");
      assert.equal(await page.locator("main .alert.bad[role=alert]:visible").count(), 0, `${route}: ${await page.textContent("main")}`);
    }
    if (app === "admin") {
      await page.click('nav.sidebar a[data-route="audit"]');
      const download = page.waitForEvent("download");
      await page.getByRole("button", { name: /CSV/ }).click();
      assert.match((await download).suggestedFilename(), /^audit-.*\.csv$/);
    }
    assert.deepEqual(violations, []);
    await ctx.close();
  });
}

test("a policy that lacks something the page needs is noticed", { skip, timeout: 60_000 }, async () => {
  for (const [directive, source, blocked] of [["script-src", "'self'", `script-src-elem ${SITE}`], ["style-src", "'self'", `style-src-elem ${SITE}`], ["img-src", "data:", "img-src data"], ["connect-src", "'self'", `connect-src ${SITE}`], ["connect-src", IDENTITY, `connect-src ${IDENTITY}`]]) {
    const less = { ...policy, [directive]: policy[directive].filter((value) => value !== source) };
    const { ctx, page, violations } = await open("admin", { csp: Object.entries(less).map(([name, sources]) => [name, ...sources].join(" ")).join("; ") });
    if (source === IDENTITY) await signIn(page);
    for (let i = 0; i < 50 && !violations.some((v) => v.startsWith(blocked)); i++) await page.waitForTimeout(100);
    assert.ok(violations.some((v) => v.startsWith(blocked)), `${directive} without ${source}: ${violations.join(", ") || "no violation"}`);
    await ctx.close();
  }
});

if (process.env.CSP_LIVE === "1") test("the real identity provider shows its sign-in page", { skip, timeout: 60_000 }, async () => {
  for (const app of ["admin", "portal"]) {
    const { ctx, page, violations } = await open(app, { live: true });
    await signIn(page);
    await page.waitForURL((url) => url.origin === IDENTITY && url.pathname.startsWith("/u/login"));
    await page.waitForSelector("input[name=username], input[name=email]");
    assert.deepEqual(violations, []);
    await ctx.close();
  }
});
