// Headless browser smoke test against the mock dev server.
// Uses playwright-core ONLY if it is already installed globally (or PLAYWRIGHT_CORE_PATH points at one) and a
// Chromium-family browser (Edge/Chrome) exists locally. Nothing is added to this repo; otherwise the tests skip with a note.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { createRequire } from "node:module";
import { join } from "node:path";
import { startDevServer } from "../../web/dev-server.mjs";

function findPlaywright() {
  const candidates = [process.env.PLAYWRIGHT_CORE_PATH];
  try { candidates.push(join(execSync("npm root -g", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(), "playwright-core")); } catch { /* npm not available */ }
  for (const c of candidates.filter(Boolean)) { try { return createRequire(import.meta.url)(c); } catch { /* try next */ } }
  return null;
}
function findBrowser() {
  const c = [process.env.CHROMIUM_PATH, "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/microsoft-edge"];
  return c.find((p) => p && existsSync(p)) ?? null;
}

const pw = findPlaywright();
const exe = findBrowser();
const skip = !pw ? "SKIPPED: playwright-core is not installed globally (set PLAYWRIGHT_CORE_PATH to use one)" : !exe ? "SKIPPED: no local Edge/Chrome found (set CHROMIUM_PATH)" : false;
if (skip) console.log(`# ${skip}`);

let srv, browser;
before(async () => {
  if (skip) return;
  srv = await startDevServer({ port: 0, mock: true, autoEnrollMs: 300 });
  browser = await pw.chromium.launch({ executablePath: exe, headless: true });
});
after(async () => { await browser?.close(); await srv?.close(); });

async function openPage(app, user) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const problems = [];
  page.on("console", (m) => { if (m.type() === "error") problems.push(`console: ${m.text()}`); });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("response", (r) => { if (r.status() >= 400) problems.push("http " + r.status() + " " + r.url()); });
  page.on("requestfailed", (r) => problems.push(`requestfailed: ${r.url()}`));
  await page.goto(`${srv.origin}/${app}/`);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.selectOption("#user", user);
  await page.fill("#mfa", "000000");
  await page.getByRole("button", { name: "Sign in" }).click();
  return { ctx, page, problems };
}

test("admin: signs in with mock OIDC and every section renders without console errors", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  const sections = [["overview", "Overview"], ["employees", "Employees"], ["devices", "Devices"], ["enrollment", "Enrollment"], ["applications", "Applications"], ["packages", "Packages"], ["policies", "Policies"], ["rollouts", "Rollouts"], ["monitoring", "Monitoring"], ["audit", "Audit"]];
  for (const [route, title] of sections) {
    await page.click(`nav.sidebar a[data-route="${route}"]`);
    await page.waitForSelector(`main#main h1:text-is("${title}")`);
    // Accessibility basics: every visible form control has an accessible name.
    const unnamed = await page.$$eval("main input:not([type=hidden]), main select, main textarea", (els) => els.filter((e) => !(e.labels?.length || e.getAttribute("aria-label") || e.getAttribute("aria-labelledby"))).map((e) => e.outerHTML.slice(0, 80)));
    assert.deepEqual(unnamed, [], `${route}: controls without labels`);
  }
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("admin workflow: onboard employee, issue token (once), approve device, suspend flags devices", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.click('nav.sidebar a[data-route="employees"]');
  await page.getByRole("button", { name: "Add employee" }).click();
  await page.fill('dialog input[name="name"]', "Zed Smoketest");
  await page.fill('dialog input[name="email"]', "zed.smoke@example.test");
  await page.getByRole("button", { name: "Create employee" }).click();
  await page.locator("dialog").getByRole("button", { name: "Issue token" }).click();
  await page.waitForSelector("#enroll-employee");
  assert.match(await page.$eval("#enroll-employee", (s) => s.selectedOptions[0].textContent), /Zed Smoketest/);
  await page.locator("form").getByRole("button", { name: "Issue token" }).click();
  const token = await page.textContent('dialog [aria-label="Enrollment token"]');
  assert.match(token, /^TEST-ENR-/);
  assert.match(await page.textContent("dialog"), /shown only once/);
  await page.getByRole("button", { name: "I have copied it" }).click();
  // The mock registers a device shortly after; refresh until it shows, then approve it.
  await page.waitForTimeout(600);
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.waitForSelector('tr:has-text("Zed")');
  await page.locator('tr:has-text("Zed")').getByRole("button", { name: "Approve" }).click();
  await page.waitForSelector('.toast:has-text("approve done")');
  // Suspend the employee: confirmation, access revoked, devices flagged.
  await page.click('nav.sidebar a[data-route="employees"]');
  await page.fill("#" + (await page.getAttribute('main input[type="search"]', "id")), "Zed");
  await page.waitForSelector('tr:has-text("Zed"):has-text("Active")');
  await page.getByRole("button", { name: "More actions for Zed Smoketest" }).click(); // less common actions are explained in a dialog
  await page.locator("dialog").getByRole("button", { name: "Suspend" }).click();
  assert.match(await page.textContent("dialog[open]"), /lose access immediately/);
  await page.locator("dialog").getByRole("button", { name: "Suspend employee" }).click();
  await page.waitForSelector('.toast:has-text("Access revoked; 1 device(s) flagged")');
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("admin workflow: policy validate, conflicts, publish, rollback", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.click('nav.sidebar a[data-route="policies"]');
  await page.locator('tr:has-text("Finance workstation")').getByRole("button", { name: "Open" }).click();
  await page.waitForSelector("#policy-editor");
  assert.equal(await page.isDisabled("button:has-text('Publish new version')"), true);
  await page.fill("#policy-editor", '{"diskEncryption": true, "screenLockMinutes": 3, "usbStorage": "blocked"}');
  await page.getByRole("button", { name: "Validate and check conflicts" }).click();
  await page.waitForSelector("text=conflict(s) with other policies");
  await page.fill("#policy-note", "smoke");
  await page.getByRole("button", { name: "Publish new version" }).click();
  await page.locator("dialog").getByRole("button", { name: "Publish" }).click();
  await page.waitForSelector('.toast:has-text("Version 2 published")');
  await page.locator('tr:has-text("v1")').getByRole("button", { name: "Roll back to this" }).click();
  await page.locator("dialog").getByRole("button", { name: "Roll back" }).click();
  await page.waitForSelector('.toast:has-text("Rolled back")');
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("admin workflow: package upload verified, assign, rollout progress, pause", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.click('nav.sidebar a[data-route="packages"]');
  await page.selectOption('main select[name="applicationId"]', "a-lumen");
  await page.fill('main input[name="version"]', "1.9.0");
  await page.setInputFiles('main input[name="file"]', { name: "lumen-1.9.0.signed.msi", mimeType: "application/octet-stream", buffer: Buffer.from("test installer bytes") });
  await page.getByRole("button", { name: "Upload and verify" }).click();
  await page.waitForSelector('.steps :text("Signature check finished")');
  await page.waitForSelector('tr:has-text("lumen-1.9.0.signed.msi"):has-text("Verified")');
  await page.locator('tr:has-text("lumen-1.9.0.signed.msi")').getByRole("button", { name: "Assign" }).click();
  await page.locator("dialog").getByRole("button", { name: "Assign and start rollout" }).click();
  await page.waitForSelector('main#main h1:text-is("Rollouts")');
  await page.waitForSelector('tr:has-text("Lumen Notes 1.9.0") progress');
  await page.locator('tr:has-text("Lumen Notes 1.9.0")').getByRole("button", { name: "Pause" }).click();
  await page.waitForSelector('tr:has-text("Lumen Notes 1.9.0"):has-text("Paused")');
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("role gating in the browser: helpdesk sees no admin-only actions; employee is refused the dashboard", { skip, timeout: 60_000 }, async () => {
  const help = await openPage("admin", "helpdesk");
  await help.page.waitForSelector("nav.sidebar");
  await help.page.click('nav.sidebar a[data-route="devices"]');
  await help.page.waitForSelector("table tbody tr");
  assert.equal(await help.page.getByRole("button", { name: "Revoke" }).count(), 0);
  assert.ok((await help.page.getByRole("button", { name: "Suspend" }).count()) > 0);
  await help.page.click('nav.sidebar a[data-route="employees"]');
  await help.page.waitForSelector("table tbody tr");
  assert.equal(await help.page.getByRole("button", { name: "Add employee" }).count(), 0);
  assert.equal(await help.page.getByRole("button", { name: "Deactivate" }).count(), 0);
  await help.ctx.close();
  const emp = await openPage("admin", "employee");
  await emp.page.waitForSelector("h1:text-is('No access')");
  assert.equal(await emp.page.locator("nav.sidebar").count(), 0);
  await emp.ctx.close();
});

test("portal: employee sees approved apps, requests an update, sees history and device fix-it hints", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("portal", "employee");
  await page.waitForSelector("h1:text-is('Apps')");
  await page.waitForSelector("article.app-card");
  assert.equal(await page.locator('article:has-text("Pixel Forge")').count(), 0, "not available to Finance");
  await page.fill("#app-q", "ledger");
  assert.equal(await page.locator("article.app-card").count(), 1);
  await page.getByRole("button", { name: "Update Ledger Desk" }).click();
  await page.waitForSelector('.toast:has-text("Update requested")');
  await page.click('nav a[data-route="history"]');
  await page.waitForSelector('tr:has-text("Ledger Desk")');
  await page.click('nav a[data-route="devices"]');
  await page.waitForSelector("text=How to fix");
  assert.match(await page.textContent("main"), /BitLocker|updates|lock/);
  // The admin dashboard refuses an employee-only account; the portal refuses an admin-only account.
  assert.deepEqual(problems, []);
  await ctx.close();
  const admin = await openPage("portal", "admin");
  await admin.page.waitForSelector("h1:text-is('No access')");
  await admin.ctx.close();
});

test("responsive and theme: mobile menu opens, dark mode toggles", { skip, timeout: 60_000 }, async () => {
  const { ctx, page } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.setViewportSize({ width: 390, height: 800 });
  assert.equal(await page.isVisible("nav.sidebar"), false);
  await page.getByRole("button", { name: "Menu" }).click();
  assert.equal(await page.isVisible("nav.sidebar"), true);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  assert.equal(overflow, false, "no horizontal page scroll at phone width");
  await page.getByRole("button", { name: "Dark mode" }).click();
  assert.equal(await page.getAttribute("html", "data-theme"), "dark");
  await ctx.close();
});

test("server not online: after sign-in the page says who is signed in and that the server could not be reached (no hang)", { skip, timeout: 60_000 }, async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  // Same mock identity, but without "mock": the page then checks the real API, which here answers like a static host's 404.
  await page.route("**/admin/config.json", async (r) => {
    const cfg = await (await r.fetch()).json(); delete cfg.mock;
    await r.fulfill({ contentType: "application/json", body: JSON.stringify(cfg) });
  });
  await page.route("**/api/v1/health", (r) => r.fulfill({ status: 404, contentType: "text/plain", body: "The page could not be found" }));
  await page.goto(`${srv.origin}/admin/`);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.selectOption("#user", "admin");
  await page.fill("#mfa", "000000");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForSelector('h1:text-is("Signed in")');
  assert.match(await page.locator("main").innerText(), /Signed in as .+\.[\s\S]*The Configuration server could not be reached/);
  assert.equal(await page.getByRole("button", { name: "Sign out" }).count(), 1);
  await ctx.close();
});

test("sign-in button: an unreachable sign-in service shows an error on the card and re-enables the button", { skip, timeout: 60_000 }, async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.route("**/admin/config.json", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify({ issuer: "http://127.0.0.1:1/realms/asaa", clientId: "config-admin", mock: true }) }));
  await page.goto(`${srv.origin}/admin/`);
  const btn = page.getByRole("button", { name: "Sign in" });
  await btn.click();
  await page.waitForSelector(".alert.bad");
  assert.match(await page.locator(".alert.bad").innerText(), /Could not reach the sign-in service/);
  assert.equal(await btn.isEnabled(), true);
  await ctx.close();
});
