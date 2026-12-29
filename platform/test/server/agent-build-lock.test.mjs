import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const helper = new URL("../e2e/agent-build.mjs", import.meta.url).href;
const run = promisify(execFile);
const node = (code, env = {}) => run(process.execPath, ["--input-type=module", "-e", code], { env: { ...process.env, PATH: "", Path: "", ...env } });

test("the build lock lets only one process in at a time", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cfg-lock-")), log = join(dir, "log"), lock = join(dir, "lock");
  writeFileSync(log, "");
  try {
    const code = `import { withLock } from ${JSON.stringify(helper)}; import { appendFileSync } from "node:fs";
      withLock(${JSON.stringify(lock)}, () => { appendFileSync(${JSON.stringify(log)}, "in\\n"); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100); appendFileSync(${JSON.stringify(log)}, "out\\n"); });`;
    await Promise.all(Array.from({ length: 4 }, () => node(code)));
    assert.equal(readFileSync(log, "utf8"), "in\nout\n".repeat(4));
    assert.equal(existsSync(lock), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a lock left by a crashed process is taken over", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cfg-lock-")), lock = join(dir, "lock");
  try {
    mkdirSync(lock); utimesSync(lock, new Date(0), new Date(0));
    const { stdout } = await node(`import { withLock } from ${JSON.stringify(helper)}; console.log(withLock(${JSON.stringify(lock)}, () => "entered", { timeoutMs: 5000 }));`);
    assert.equal(stdout.trim(), "entered");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("strict mode fails instead of skipping when the agent cannot be built", async () => {
  const code = `const m = await import(${JSON.stringify(helper)}); console.log(typeof m.skip);`;
  assert.equal((await node(code)).stdout.trim(), "string");
  await assert.rejects(node(code, { CFG_REQUIRE_AGENT_E2E: "1" }), /agent build not available/);
});
