// Runs node:test for one area of the platform. Usage: node deploy/ci/run-tests.mjs <server|core|web|identity|e2e>
// Areas are looked up in platform/test/<area> and platform/<area>; when no test file exists yet the step reports it and
// passes, so the pipeline works while the other components are still being built. An area that has test files and
// fails, fails the job.
import { spawnSync } from "node:child_process";
import { ROOT, walk } from "./lib.mjs";

const area = process.argv[2];
if (!["server", "core", "web", "identity", "e2e"].includes(area)) { console.error("usage: run-tests.mjs <server|core|web|identity|e2e>"); process.exit(2); }
const isTest = (name) => /\.test\.(mjs|js|cjs)$/.test(name);
const files = [...new Set([...walk(`platform/test/${area}`, isTest), ...walk(`platform/${area}`, isTest)])];
if (files.length === 0) { console.log(`no test files for platform/${area} yet: nothing to run`); process.exit(0); }
console.log(`running ${files.length} test file(s) for ${area}`);
const result = spawnSync(process.execPath, ["--test", ...files], { cwd: ROOT, stdio: "inherit" });
process.exit(result.status ?? 1);
