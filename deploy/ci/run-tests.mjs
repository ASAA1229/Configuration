// Runs node:test for one area of the platform. Usage: node deploy/ci/run-tests.mjs <server|core|web|browser|identity|e2e>
// Areas are looked up in platform/test/<area> and platform/<area>; when no test file exists yet the step reports it and
// passes, so the pipeline works while the other components are still being built. An area that has test files and
// fails, fails the job.
import { spawnSync } from "node:child_process";
import { ROOT, walk } from "./lib.mjs";

const area = process.argv[2];
if (!["server", "core", "web", "browser", "identity", "e2e"].includes(area)) { console.error("usage: run-tests.mjs <server|core|web|browser|identity|e2e>"); process.exit(2); }
const isTest = (name) => /\.test\.(mjs|js|cjs)$/.test(name);
// "browser" is the part of platform/test/web that needs playwright-core and Chrome. There nothing may be skipped or missing.
const browser = area === "browser";
const files = browser ? ["platform/test/web/smoke.test.mjs", "platform/test/web/browser-real-server.test.mjs", "platform/test/web/hosted-csp.test.mjs"]
  : [...new Set([...walk(`platform/test/${area}`, isTest), ...walk(`platform/${area}`, isTest)])];
if (files.length === 0) { console.log(`no test files for platform/${area} yet: nothing to run`); process.exit(0); }
console.log(`running ${files.length} test file(s) for ${area}`);
const args = ["--test", ...(browser ? ["--test-reporter=tap"] : []), ...files];
const result = spawnSync(process.execPath, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["inherit", browser ? "pipe" : "inherit", "inherit"], env: { ...process.env, ...(browser ? { BROWSER_TESTS_REQUIRED: "1" } : {}) } });
if (browser) {
  console.log(result.stdout);
  const count = (name) => Number(new RegExp(`^# ${name} (\\d+)$`, "m").exec(result.stdout)?.[1] ?? NaN);
  if (!(count("pass") > 0) || count("skipped") !== 0 || count("todo") !== 0) { console.error("browser tests: a skipped or missing test fails this job"); process.exit(1); }
}
process.exit(result.status ?? 1);
