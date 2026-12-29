// Builds the Windows agent once for all end-to-end files. node:test runs each file in its own process, and four
// concurrent `dotnet build` calls into one output folder break each other: tests then fail, or skip without a real reason.
// A lock directory serialises the build and a stamp lets later files reuse it while the sources are unchanged.
// CFG_REQUIRE_AGENT_E2E=1 (set in Windows CI) turns "agent not available" into a failure instead of a skip.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const agentRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "agent", "windows");
const agentProj = join(agentRoot, "tests", "CfgAgent.Tests");
const LOCK_STALE_MS = 10 * 60_000;
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

export function newestSource(dir) {
  let newest = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (["bin", "obj", "out", "TestResults"].includes(e.name)) continue;
    const p = join(dir, e.name);
    newest = Math.max(newest, e.isDirectory() ? newestSource(p) : statSync(p).mtimeMs);
  }
  return newest;
}

export function withLock(lock, fn, { timeoutMs = LOCK_STALE_MS, staleMs = LOCK_STALE_MS } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { mkdirSync(lock); break; } catch (err) {
      // Windows reports EPERM while another process is still removing the directory.
      if (err.code !== "EEXIST" && err.code !== "EPERM") throw err;
      const age = existsSync(lock) ? Date.now() - statSync(lock, { throwIfNoEntry: false })?.mtimeMs : 0;
      if (age > staleMs) { rmSync(lock, { recursive: true, force: true }); continue; }
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${lock}`);
      sleep(200);
    }
  }
  try { return fn(); } finally { rmSync(lock, { recursive: true, force: true }); }
}

function build() {
  if (process.platform !== "win32") throw new Error("the Windows agent needs Windows");
  execFileSync("dotnet", ["--version"], { stdio: "pipe" });
  const bin = join(agentProj, "bin");
  mkdirSync(bin, { recursive: true });
  return withLock(join(bin, ".e2e-build-lock"), () => {
    const release = join(bin, "Release"), stamp = join(bin, ".e2e-build-stamp");
    const find = (name) => existsSync(release) ? readdirSync(release).map((t) => join(release, t, name)).find(existsSync) ?? null : null;
    const outputs = () => ({ driver: find("CfgAgent.Tests.exe"), agent: find("CfgAgent.exe") });
    const version = String(newestSource(agentRoot));
    let out = outputs();
    if (!out.driver || !out.agent || !existsSync(stamp) || readFileSync(stamp, "utf8") !== version) {
      execFileSync("dotnet", ["build", agentProj, "-c", "Release", "--nologo", "-v", "q"], { stdio: "pipe", timeout: 400_000 });
      out = outputs();
      if (!out.driver || !out.agent) throw new Error("dotnet build succeeded but the agent executables are missing");
      writeFileSync(stamp, version);
    }
    return out;
  });
}

let driver = null, agent = null, reason = null;
try { ({ driver, agent } = build()); } catch (err) {
  reason = `dotnet SDK / Windows agent build not available: ${String(err.stdout || err.message).trim().slice(0, 300)}`;
  if (process.env.CFG_REQUIRE_AGENT_E2E === "1") throw new Error(reason, { cause: err });
}
/** Test driver executable, or null. */
export const driverExe = driver;
/** The real agent executable, or null. */
export const agentExe = agent;
/** `false` when the agent is ready, otherwise the reason to skip. */
export const skip = reason ?? false;
