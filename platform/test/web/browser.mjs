// Finds playwright-core (installed in this folder, globally, or at PLAYWRIGHT_CORE_PATH) and a local Chrome or Edge.
// Without them the browser tests skip, except with BROWSER_TESTS_REQUIRED=1 (CI), where that is an error.
import { existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { createRequire } from "node:module";
import { join } from "node:path";

function findPlaywright() {
  const candidates = [process.env.PLAYWRIGHT_CORE_PATH, "playwright-core"];
  try { candidates.push(join(execSync("npm root -g", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(), "playwright-core")); } catch { /* npm not available */ }
  for (const c of candidates.filter(Boolean)) { try { return createRequire(import.meta.url)(c); } catch { /* try next */ } }
  return null;
}
function findBrowser() {
  const c = [process.env.CHROMIUM_PATH, "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/microsoft-edge"];
  return c.find((p) => p && existsSync(p)) ?? null;
}

export const pw = findPlaywright();
export const exe = findBrowser();
export const skip = !pw ? "SKIPPED: playwright-core is not installed (npm install in platform/test/web, or set PLAYWRIGHT_CORE_PATH)" : !exe ? "SKIPPED: no local Edge/Chrome found (set CHROMIUM_PATH)" : false;
if (skip && process.env.BROWSER_TESTS_REQUIRED === "1") throw new Error(`browser tests are required here. ${skip}`);
if (skip) console.log(`# ${skip}`);
