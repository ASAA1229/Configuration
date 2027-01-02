// The administrator dashboard and the portal in a real browser against the REAL server (platform/server), so a page that
// only works with the mock API is caught. Sign-in is the mock identity provider. TEMPORARY / TEST DATA only.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { startApp } from "../server/helpers.mjs";
import { base32Decode, totp } from "../../server/totp.mjs";
import { createMockOidc, MOCK_USERS } from "../../web/mock/mock-oidc.mjs";
import { exe, pw, skip } from "./browser.mjs";

let browser;
const stacks = [];
before(async () => { if (!skip) browser = await pw.chromium.launch({ executablePath: exe, headless: true }); });
after(async () => { await browser?.close(); for (const s of stacks) await s.close(); });

// One origin in front of the server, as the shared edge is in production: identity provider, config.json, then the server.
async function startStack(configOverrides, deps) {
  let oidc, app, origin;
  const front = createServer(async (req, res) => {
    const url = new URL(req.url, origin);
    if (await oidc.handle(req, res, url)) return;
    const m = /^\/(admin|portal)\/config\.json$/.exec(url.pathname);
    if (m) { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ issuer: oidc.issuer, clientId: `config-${m[1]}`, apiBase: "/api/v1" })); return; }
    const up = request(app.base + req.url, { method: req.method, headers: req.headers }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    up.on("error", () => res.destroy());
    req.pipe(up);
  });
  await new Promise((r) => front.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${front.address().port}`;
  oidc = createMockOidc({ origin });
  app = await startApp({ keycloak: { issuer: oidc.issuer }, configOverrides, deps });
  const s = { origin, app, close: async () => { front.closeAllConnections(); await new Promise((r) => front.close(r)); await app.cleanup(); } };
  stacks.push(s);
  return s;
}

async function signIn(stack, app, user) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const problems = [];
  page.on("console", (m) => { if (m.type() === "error") problems.push(`console: ${m.text()}`); });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("response", (r) => { if (r.status() >= 400) problems.push(`http ${r.status()} ${r.url()}`); });
  await page.goto(`${stack.origin}/${app}/`);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.selectOption("#user", user);
  await page.fill("#mfa", "000000");
  await page.getByRole("button", { name: "Sign in" }).click();
  return { ctx, page, problems };
}

test("administrator dashboard: every section renders against the real server", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({});
  const { ctx, page, problems } = await signIn(stack, "admin", "admin");
  await page.waitForSelector("nav.sidebar");
  const routes = await page.$$eval("nav.sidebar a[data-route]", (as) => as.map((a) => a.dataset.route));
  assert.ok(routes.length >= 10 && routes.includes("audit"), routes.join());
  for (const route of routes) {
    await page.click(`nav.sidebar a[data-route="${route}"]`);
    await page.waitForSelector(`nav.sidebar a[data-route="${route}"][aria-current="page"]`);
    await page.waitForSelector("main#main h1");
    assert.equal(await page.locator("main .alert.bad[role=alert]:visible").count(), 0, `${route}: ${await page.textContent("main")}`);
  }
  await page.getByRole("button", { name: /Account and settings/ }).click();
  await page.click('.account a[data-route="security"]');
  await page.waitForSelector('main#main h1:text-is("Security")');
  assert.equal(await page.locator("main .alert.bad[role=alert]:visible").count(), 0);
  await page.click('nav.sidebar a[data-route="monitoring"]');
  await page.waitForSelector("text=Second factor required");
  assert.match(await page.textContent("main"), /password alone/, "the switch that is off is explained");
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("portal: every page renders against the real server for an active employee", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({});
  const { svc } = stack.app.app;
  const u = MOCK_USERS.employee;
  const e = await svc.employees.employees.create({ email: u.email, displayName: "Portal Person (TEST DATA)", keycloakUserId: u.sub }, { actorType: "system" });
  await svc.employees.employees.transition(e.id, "activate", { actorType: "system" });
  const { ctx, page, problems } = await signIn(stack, "portal", "employee");
  await page.waitForSelector("nav a[data-route]");
  for (const route of await page.$$eval("nav a[data-route]", (as) => as.map((a) => a.dataset.route))) {
    await page.click(`nav a[data-route="${route}"]`);
    await page.waitForSelector(`nav a[data-route="${route}"][aria-current="page"]`);
    await page.waitForSelector("main h1");
    assert.equal(await page.locator("main .alert.bad[role=alert]:visible").count(), 0, `${route}: ${await page.textContent("main")}`);
  }
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("second factor on: an administrator without an employee record sets up an authenticator in the dashboard and gets in", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({ requireMfa: true });
  const { ctx, page, problems } = await signIn(stack, "admin", "admin");
  await page.click("text=Set up your authenticator");
  await page.click("#mfa-start");
  const secret = (await page.textContent("#mfa-secret")).replace(/\s/g, "");
  await page.fill("#mfa-confirm-code", totp(base32Decode(secret), Date.now()));
  await page.click("#mfa-confirm");
  await page.waitForSelector("#mfa-codes");
  await page.check("#mfa-ack");
  await page.click("#mfa-done");
  await page.click('nav.sidebar a[data-route="employees"]');
  await page.waitForSelector('main#main h1:text-is("Employees")');
  assert.deepEqual(problems, [], "nothing was asked for that the server had to refuse");
  await ctx.close();
});

const activeEmployee = async (stack) => {
  const { svc } = stack.app.app, u = MOCK_USERS.employee;
  const e = await svc.employees.employees.create({ email: u.email, displayName: "Portal Person (TEST DATA)", keycloakUserId: u.sub }, { actorType: "system" });
  await svc.employees.employees.transition(e.id, "activate", { actorType: "system" });
};
const setUp = async (page) => {
  await page.click("#mfa-start");
  const secret = base32Decode((await page.textContent("#mfa-secret")).replace(/\s/g, ""));
  await page.fill("#mfa-confirm-code", totp(secret, Date.now())); await page.keyboard.press("Enter");
  await page.check("#mfa-ack"); await page.click("#mfa-done");
  return secret;
};

test("portal, first visit with the second factor on: straight to the set-up step without a refused request; the next sign-in asks for a code", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({ requireMfa: true });
  await activeEmployee(stack);
  const first = await signIn(stack, "portal", "employee");
  await first.page.waitForSelector("h1:text-is('One more step: set up your authenticator')");
  assert.match(await first.page.textContent(".signed-in-as"), /Signed in as Ravi Menon/);
  const secret = await setUp(first.page);
  await first.page.waitForSelector("h1:text-is('Apps')");
  assert.deepEqual(first.problems, []);
  await first.ctx.close();

  const next = await signIn(stack, "portal", "employee");
  await next.page.waitForSelector("h1:text-is('Enter your authenticator code')");
  await next.page.fill("#mfa-verify-code", "12"); await next.page.keyboard.press("Enter");
  await next.page.waitForSelector("text=Enter the 6-digit code from the app");
  assert.equal(await next.page.locator("header.pbar").count(), 0, "a wrong code opens nothing");
  await next.page.fill("#mfa-verify-code", totp(secret, Date.now() + 30_000)); await next.page.keyboard.press("Enter"); // the next code: one code works once
  await next.page.waitForSelector("h1:text-is('Apps')");
  assert.deepEqual(next.problems, []);
  await next.ctx.close();
});

test("the second factor is switched on while the dashboard is open: the step is asked for, then the same page opens", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({});
  const { ctx, page } = await signIn(stack, "admin", "admin");
  await page.waitForSelector("main#main h1");
  stack.app.app.config.requireMfa = true;
  await page.click('nav.sidebar a[data-route="devices"]');
  await page.waitForSelector("h1:text-is('One more step: set up your authenticator')");
  await setUp(page);
  await page.waitForSelector('main#main:not([aria-busy]) h1:text-is("Devices")');
  assert.equal(await page.locator("main .alert.bad:visible").count(), 0);
  await ctx.close();
});

test("portal without an active employee record: the page names the account and says who can help", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({});
  const { ctx, page } = await signIn(stack, "portal", "employee");
  await page.waitForSelector("h1:text-is('Your employee record is not active')");
  assert.match(await page.textContent("main"), /ravi\.employee@example\.test/);
  assert.equal(await page.locator("main").getByRole("button", { name: "Use a different account" }).count(), 1);
  await ctx.close();
});

// ---- staged policy rollout and the webhook
const named = (page, role, name) => page.getByRole(role, { name });
async function accessible(page, where) { // every control has a name, and nothing is wider than a phone
  const bad = await page.evaluate(() => [...document.querySelectorAll("main button, main select, main input, main textarea, dialog[open] select")].filter((e) => e.checkVisibility() && !(e.labels?.length || e.getAttribute("aria-label") || e.textContent.trim() && e.tagName === "BUTTON")).map((e) => e.outerHTML.slice(0, 120)));
  assert.deepEqual(bad, [], where);
  await page.setViewportSize({ width: 375, height: 800 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${where}: fits a phone`);
  await page.setViewportSize({ width: 1280, height: 900 });
}

test("policy in stages: publish, advance, pause, roll back, with the keyboard, and the helpdesk can only look", { skip, timeout: 90_000 }, async () => {
  const stack = await startStack({});
  const svc = stack.app.app.svc, by = { actorType: "user", actorId: "seed" }, db = stack.app.app.db;
  const content = { type: "securityBaseline", name: "TEST baseline", mode: "audit", settings: { firewall: true, screenLockMinutes: 10 } };
  svc.policies.policies.create({ name: "test-baseline", document: content }, by);
  svc.policies.assignments.create({ policyName: "test-baseline", targetType: "all" }, by);
  const e = svc.employees.employees.create({ email: "staged@example.test", displayName: "Staged Person (TEST)" }, by);
  for (const ring of ["pilot", "all"]) db.prepare("INSERT INTO devices(id, employee_id, serial, hostname, public_key_pem, status, ring, enrolled_at, created_at, updated_at) VALUES (?,?,?,?,'x','approved',?,?,?,?)").run(`d-${ring}`, e.id, `s-${ring}`, `TEST-${ring.toUpperCase()}`, ring, ...Array(3).fill(new Date().toISOString()));
  const { ctx, page, problems } = await signIn(stack, "admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.goto(`${stack.origin}/admin/#/policies/test-baseline`);
  await page.waitForSelector("#policy-editor");
  await page.fill("#policy-editor", JSON.stringify({ ...content, settings: { firewall: true, screenLockMinutes: 5 } }));
  await page.getByLabel("How it reaches the devices").selectOption("rings");
  await named(page, "button", "Validate and check conflicts").click();
  await page.waitForSelector("text=No conflicts with other policies");
  await accessible(page, "policy editor");
  await named(page, "button", "Publish new version").click();
  await page.waitForSelector("dialog[open] :text('The others keep version 1')");
  await page.locator("dialog[open]").getByRole("button", { name: "Publish" }).press("Enter");
  await page.waitForSelector("text=Version 2 is reaching devices in stages");
  assert.equal(await page.getByLabel("How it reaches the devices").count(), 0, "no second rollout can be started");
  await named(page, "button", "Open rollouts").click();
  const row = page.locator("main tr", { hasText: "test-baseline" });
  await row.waitFor();
  assert.match(await row.textContent(), /test group: 1, wider group: 0, all devices: 1/); assert.match(await row.textContent(), /reached: test group/);
  await accessible(page, "rollouts");
  await row.getByRole("button", { name: "Advance" }).click();
  await page.waitForSelector("main tr :text('reached: wider group')");
  await row.getByRole("button", { name: "Pause" }).click();
  await row.getByRole("button", { name: "Resume" }).click();
  await row.getByRole("button", { name: "Advance" }).click();
  await row.getByRole("button", { name: "Finish" }).waitFor();
  await row.getByRole("button", { name: "Roll back" }).click();
  await page.waitForSelector("dialog[open] :text('Every device returns to version 1')");
  await page.locator("dialog[open]").getByRole("button", { name: "Roll back" }).click();
  await page.waitForSelector("main tr .badge:text-is('Rolled back')");
  assert.equal(svc.policies.policies.get("test-baseline").activeVersion, 1);
  await page.goto(`${stack.origin}/admin/#/devices`);
  await page.locator("main tr", { hasText: "TEST-ALL" }).getByRole("button", { name: "Details" }).click();
  await page.getByLabel("Rollout group").selectOption("broad");
  await page.waitForSelector("text=Rollout group saved.");
  assert.equal(db.prepare("SELECT ring FROM devices WHERE id = 'd-all'").get().ring, "broad");
  assert.deepEqual(problems, []);
  await ctx.close();

  svc.policies.policies.publish("test-baseline", { document: content, rollout: {} }, by);
  const help = await signIn(stack, "admin", "helpdesk");
  await help.page.waitForSelector("nav.sidebar");
  await help.page.goto(`${stack.origin}/admin/#/rollouts`);
  const r = help.page.locator("main tr", { hasText: "version 3" });
  await r.waitFor();
  assert.equal(await r.getByRole("button").count(), 0);
  await help.page.goto(`${stack.origin}/admin/#/monitoring`);
  await help.page.getByRole("tab", { name: "Health" }).waitFor();
  assert.equal(await help.page.getByRole("tab", { name: "Alerts" }).count(), 0);
  await help.ctx.close();
});

test("monitoring, alerts: off, then a test that fails, one that arrives, and a retry; the address and the secret are not shown", { skip, timeout: 90_000 }, async () => {
  const off = await startStack({});
  const first = await signIn(off, "admin", "admin");
  await first.page.waitForSelector("nav.sidebar");
  await first.page.goto(`${off.origin}/admin/#/monitoring?tab=alerts`);
  await first.page.waitForSelector("text=Alerts to another system are off.");
  assert.equal(await named(first.page, "button", "Send a test").count(), 0);
  await first.ctx.close();

  let status = 500;
  const secret = "test-only-".repeat(4); // TEST DATA
  const webhookNet = { lookup: (h, o, cb) => cb(null, [{ address: "127.0.0.1", family: 4 }]), isAllowed: () => true, request: (url, o, cb) => request({ ...o, protocol: "http:", hostname: "receiver.test", port: receiver.address().port, path: url.pathname }, cb) };
  const receiver = createServer((req, res) => { req.resume(); res.writeHead(status); res.end(); });
  await new Promise((r) => receiver.listen(0, "127.0.0.1", r));
  const stack = await startStack({ webhook: { url: "https://siem.example.test/hidden-path", secret, intervalMs: 3_600_000 } }, { webhookNet });
  const { ctx, page, problems } = await signIn(stack, "admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.goto(`${stack.origin}/admin/#/monitoring?tab=alerts`);
  await page.waitForSelector("text=Sending to siem.example.test.");
  await named(page, "button", "Send a test").click();
  await page.waitForSelector("main tr :text('The receiver answered with error 500')");
  await accessible(page, "alerts");
  status = 200;
  await named(page, "button", "Try now").click();
  await page.waitForSelector("main tr .badge:text-is('Delivered')");
  await page.waitForSelector("text=0 failed");
  const html = await page.content();
  assert.ok(!html.includes(secret) && !html.includes("hidden-path"));
  assert.deepEqual(problems, []);
  await ctx.close(); receiver.closeAllConnections(); receiver.close();
});
