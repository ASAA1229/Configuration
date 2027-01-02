// Headless browser smoke test against the mock dev server.
// Needs playwright-core and a local Edge/Chrome, see browser.mjs; otherwise the tests skip (in CI that fails the job).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { startDevServer } from "../../web/dev-server.mjs";
import { exe, pw, skip } from "./browser.mjs";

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
  await page.click('summary:has-text("Upload a package")');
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
  await page.getByRole("button", { name: /Account and settings/ }).click();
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

test("one sign-in session for both apps: No access names the account and the role, and another account can be chosen", { skip, timeout: 60_000 }, async () => {
  const { ctx, page } = await openPage("admin", "admin");
  await page.waitForSelector("nav.sidebar");
  await page.goto(`${srv.origin}/portal/`); // same tab: signed in through the session of the dashboard, without a question
  await page.waitForSelector("h1:text-is('No access')");
  assert.equal(await page.textContent("#denied-account"), "Alex Admin (alex.admin@example.test)");
  assert.equal(await page.textContent("#denied-needed"), "employee (employee)");
  assert.equal(await page.getByRole("link", { name: /administrator dashboard/ }).getAttribute("href"), "/admin/");
  await page.getByRole("button", { name: "Use a different account" }).click();
  await page.waitForSelector("#user"); // the sign-in page, although the session is still open
  await page.selectOption("#user", "employee"); await page.fill("#mfa", "000000");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForSelector("h1:text-is('Apps')");
  await page.getByRole("button", { name: /Account and settings: Ravi Menon/ }).click();
  assert.match(await page.textContent(".menu-who"), /ravi\.employee@example\.test/);
  await ctx.close();
});

test("add employee: says that the portal needs the sign-in role, and that a role label gives no access", { skip, timeout: 60_000 }, async () => {
  const { ctx, page } = await openPage("admin", "admin");
  await page.click('nav.sidebar a[data-route="employees"]');
  await page.getByRole("button", { name: "Add employee" }).click();
  const text = await page.textContent("dialog[open]");
  assert.match(text, /also needs the sign-in role employee in the sign-in service/);
  assert.match(text, /role label on the record \(for example "developer"\) gives no access/);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => document.activeElement?.textContent === "Add employee"); // focus is back where it was
  await ctx.close();
});

test("pages: a page seen before is there at once, a refresh keeps its rows, and a change drops what was kept", { skip, timeout: 60_000 }, async () => {
  const { ctx, page, problems } = await openPage("admin", "admin");
  const go = (r) => page.click(`nav.sidebar a[data-route="${r}"]`);
  const ready = (title) => page.waitForSelector(`main#main:not([aria-busy]) h1:text-is("${title}")`);
  await go("devices"); await ready("Devices"); await go("applications"); await ready("Applications");
  await page.route("**/api/v1/admin/devices?*", async (r) => { await new Promise((f) => setTimeout(f, 700)); await r.continue(); });
  await go("devices");
  await page.waitForSelector('main#main[aria-busy] tr:has-text("FIN-LAPTOP-04")', { timeout: 500 });
  assert.equal(await page.$eval("main#main > *", (e) => e.inert), true, "old rows can be read, not used");
  await ready("Devices");
  assert.equal(await page.$eval("main#main > *", (e) => e.inert), false);
  await page.selectOption("main .toolbar select >> nth=0", "approved");
  await page.waitForSelector('table[aria-busy="true"] tr:has-text("FIN-LAPTOP-07")', { timeout: 500 }); // still the unfiltered rows
  await page.waitForSelector('tr:has-text("FIN-LAPTOP-07")', { state: "detached" });
  // A change: the kept page must not come back.
  await page.locator('tr:has-text("FIN-LAPTOP-04")').getByRole("button", { name: "Suspend" }).click();
  await page.locator("dialog[open]").getByRole("button", { name: "Suspend" }).click();
  await page.waitForSelector(".toast"); await go("applications"); await ready("Applications");
  await go("devices");
  await page.waitForSelector(".skeleton", { timeout: 600 });
  assert.equal(await page.locator('tr:has-text("FIN-LAPTOP-04")').count(), 0);
  await ready("Devices");
  assert.match(await page.textContent('tr:has-text("FIN-LAPTOP-04")'), /Suspended/);
  assert.deepEqual(problems, []);
  await ctx.close();
});

test("keyboard: the account menu opens, closes with Escape and gives the focus back; a new page takes the focus and is announced", { skip, timeout: 60_000 }, async () => {
  const { ctx, page } = await openPage("admin", "admin");
  const button = page.getByRole("button", { name: /Account and settings/ });
  await button.focus(); await page.keyboard.press("Enter");
  assert.equal(await button.getAttribute("aria-expanded"), "true");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Your sign-in");
  await page.keyboard.press("Escape");
  assert.equal(await button.getAttribute("aria-expanded"), "false");
  assert.match(await page.evaluate(() => document.activeElement.getAttribute("aria-label")), /Account and settings/);
  await page.focus('nav.sidebar a[data-route="audit"]'); await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.activeElement?.id === "main");
  assert.equal(await page.textContent(".visually-hidden[role=status]"), "Audit loaded");
  // Somebody who moved on while a page was loading keeps the focus.
  await page.route("**/api/v1/admin/devices?*", async (r) => { await new Promise((f) => setTimeout(f, 400)); await r.continue(); });
  await page.click('nav.sidebar a[data-route="devices"]'); await page.waitForSelector("main#main[aria-busy]"); await button.focus();
  await page.waitForSelector('main#main:not([aria-busy]) h1:text-is("Devices")');
  assert.match(await page.evaluate(() => document.activeElement.getAttribute("aria-label")), /Account and settings/);
  await button.click(); await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForSelector("text=Sign in with your company account");
  await ctx.close();
});

test("motion: 120 to 220 ms, and none with prefers-reduced-motion; loading a page moves nothing", { skip, timeout: 60_000 }, async () => {
  const { ctx, page } = await openPage("admin", "admin");
  await page.waitForSelector("main#main:not([aria-busy]) h1");
  const motion = () => page.evaluate(() => { const s = getComputedStyle(document.querySelector("main#main > .enter")); return [s.animationName, parseFloat(s.animationDuration) * 1000]; });
  const [name, ms] = await motion();
  assert.equal(name, "rise"); assert.ok(ms >= 120 && ms <= 220, String(ms));
  await page.evaluate(() => { window.shift = 0; new PerformanceObserver((l) => { for (const e of l.getEntries()) window.shift += e.value; }).observe({ type: "layout-shift" }); });
  for (const r of ["employees", "audit", "policies", "overview"]) { await page.evaluate((x) => { location.hash = x; }, `#/${r}`); await page.waitForTimeout(500); }
  assert.ok((await page.evaluate(() => window.shift)) < 0.01);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.evaluate(() => { location.hash = "#/devices"; }); await page.waitForSelector('main#main:not([aria-busy]) h1:text-is("Devices")'); // a page not seen before
  assert.equal((await motion())[0], "none");
  await page.click('nav.sidebar a[data-route="employees"]');
  await page.getByRole("button", { name: "Add employee" }).click(); await page.waitForSelector("dialog[open]"); await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("dialog"));
  await ctx.close();
});

// WCAG AA: 4.5:1 for text (3:1 when large), measured on what is really painted, in both themes and at phone width.
const weakText = () => {
  const parse = (c) => { const m = /rgba?\(([^)]+)\)/.exec(c); const [r, g, b, a = 1] = m ? m[1].split(/[, /]+/).map(Number) : [0, 0, 0, 0]; return [r, g, b, a]; };
  const lum = (c) => { const [r, g, b] = c.map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const back = (e) => { for (; e; e = e.parentElement) { const b = parse(getComputedStyle(e).backgroundColor); if (b[3] === 1) return b; } return [255, 255, 255, 1]; };
  const bad = new Set(); const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const e = walk.currentNode.parentElement, s = getComputedStyle(e);
    if (!walk.currentNode.data.trim() || !e.checkVisibility() || e.closest(".visually-hidden, [disabled], option, .skip-link")) continue;
    const [a, b] = [lum(parse(s.color).slice(0, 3)), lum(back(e).slice(0, 3))], ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), px = parseFloat(s.fontSize);
    if (ratio < (px >= 24 || (px >= 18.66 && s.fontWeight >= 700) ? 3 : 4.5)) bad.add(`${e.tagName}.${e.className} "${walk.currentNode.data.trim().slice(0, 30)}" ${ratio.toFixed(2)}`);
  }
  return [...bad];
};
test("contrast, names and width: every page in light and dark at desktop and phone width", { skip, timeout: 120_000 }, async () => {
  for (const [app, user, routes] of [["admin", "admin", ["overview", "employees", "devices", "enrollment", "applications", "packages", "policies", "rollouts", "monitoring", "monitoring?tab=devices", "audit", "security"]], ["portal", "employee", ["apps", "history", "devices", "security"]]]) {
    const { ctx, page } = await openPage(app, user);
    for (const [width, colorScheme] of [[1280, "light"], [375, "dark"], [375, "light"], [1280, "dark"]]) {
      await page.setViewportSize({ width, height: 800 }); await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
      for (const r of routes) {
        await page.evaluate((x) => { location.hash = x; }, `#/${r}`);
        await page.waitForSelector(`a[data-route="${r.split("?")[0]}"][aria-current="page"]`, { state: "attached" });
        await page.waitForSelector("main#main:not([aria-busy]) h1");
        const where = `${app}/${r} ${width} ${colorScheme}`;
        assert.deepEqual(await page.evaluate(weakText), [], where);
        assert.deepEqual(await page.$$eval("button, a[href], input, select, textarea", (els) => els.filter((e) => e.checkVisibility() && !(e.textContent.trim() || e.getAttribute("aria-label") || e.labels?.length)).map((e) => e.outerHTML.slice(0, 90))), [], `${where}: without a name`);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false, `${where}: scrolls sideways`);
      }
    }
    await ctx.close();
  }
});
