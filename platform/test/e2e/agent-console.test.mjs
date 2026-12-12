// `CfgAgent.exe run --console --data-dir <dir>` (CFG-I04): the REAL production agent binary in console mode against a RUNNING backend.
// This is the mode for a dedicated test machine; it is gated so the installed service cannot use it (see ConsoleGate and its unit
// tests). Here: the gate is proven on the real exe, then enrollment, policy sync and a report cycle run with a temp data dir.
//
// SAFETY: not run elevated, no service created, no ACL or system setting changed, nothing outside the temp data dir is written
// (the test checks that ProgramData\ASAA was not created). Facts and inventory are READ-ONLY (registry / PowerShell queries).
// Only this machine's serial/hostname reach the loopback test backend. Skipped when dotnet / Windows is unavailable.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { adminToken, startApp, startFakeKeycloak } from "../server/helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const agentProj = join(here, "..", "..", "..", "agent", "windows", "tests", "CfgAgent.Tests");
const programData = process.env.ProgramData ?? "C:\\ProgramData";
let exe = null, dotnetOk = false;
try {
  execFileSync("dotnet", ["--version"], { stdio: "pipe" });
  if (process.platform === "win32") {
    execFileSync("dotnet", ["build", agentProj, "-c", "Release", "--nologo", "-v", "q"], { stdio: "pipe", timeout: 400_000 });
    exe = join(agentProj, "bin", "Release", "net11.0-windows", "CfgAgent.exe");
    dotnetOk = existsSync(exe);
  }
} catch { dotnetOk = false; }
const skip = !dotnetOk && "dotnet SDK / Windows agent build not available";

let kc, ctx, admin, work;
const serviceDataBefore = existsSync(join(programData, "ASAA"));
before(async () => {
  if (!dotnetOk) return;
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc, configOverrides: { requireMfa: false } });
  admin = adminToken(kc);
  work = mkdtempSync(join(tmpdir(), "cfg-e2e-console-"));
});
after(async () => { if (!dotnetOk) return; await ctx.cleanup(); await kc.close(); rmSync(work, { recursive: true, force: true }); });

const run = (args) => new Promise((resolve) => execFile(exe, args, { encoding: "utf8", timeout: 120_000 }, (err, stdout, stderr) => resolve({ code: err ? (err.code ?? 1) : 0, stdout, stderr })));
const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });

test("gate on the real exe: console-only options without --console, missing or protected --data-dir are refused (exit 64), nothing is created", { skip }, async () => {
  const target = join(programData, "ASAA", "Configuration", "Agent-console-test");
  for (const args of [
    ["run", "--data-dir", join(work, "x")],
    ["run", "--allow-loopback-http"],
    ["run", "--console"],
    ["run", "--console", "--data-dir", "relative"],
    ["run", "--console", "--data-dir", target],
    ["run", "--console", "--data-dir", programData],
    ["run", "--console", "--data-dir", "C:\\Program Files\\CfgConsoleTest"],
    ["run", "--console", "--data-dir", join(programData, "ASAA", "..", "ASAA", "x")],
  ]) {
    const r = await run(args);
    assert.equal(r.code, 64, `${args.join(" ")} -> ${r.code} ${r.stderr}`);
    assert.match(r.stderr, /--console|--data-dir|refusing|protected/i);
  }
  assert.ok(!existsSync(target), "the protected location was not touched");
  assert.equal(existsSync(join(programData, "ASAA")), serviceDataBefore, "ProgramData\\ASAA was neither created nor removed");
});

test("console run: first run enrolls with a one-time token (loopback http only with --allow-loopback-http), pending until approved", { skip }, async () => {
  const emp = await A("POST", "/admin/employees", { body: { email: "console@test.invalid", displayName: "Console (TEST DATA)", keycloakUserId: "kc-console" } });
  const ob = await A("POST", `/admin/employees/${emp.json.id}/onboard`, { body: {} });
  const dir = join(work, "agent");
  // plain http without the flag is refused by the agent's transport rules
  const refused = await run(["run", "--console", "--data-dir", dir, "--server", ctx.base, "--token", ob.json.enrollmentToken.token, "--once"]);
  assert.notEqual(refused.code, 0, refused.stdout);
  assert.match(refused.stderr, /loopback|https|server|enroll/i);
  const ok = await run(["run", "--console", "--data-dir", dir, "--server", ctx.base, "--token", ob.json.enrollmentToken.token, "--allow-loopback-http", "--once"]);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /enrolled: deviceId=/);
  const status = JSON.parse(ok.stdout.trim().split(String.fromCharCode(10)).pop());
  assert.equal(status.enrollment, "pending_approval");
  assert.ok(existsSync(join(dir, "data", "state.bin")) && existsSync(join(dir, "device-key.pem")), "identity lives in the data dir");
  globalThis.__console = { dir, deviceId: status.deviceId, empId: emp.json.id };
});

test("console run: after approval the agent syncs the signed policy, reads inventory and facts (read-only) and reports", { skip }, async () => {
  const { dir, deviceId } = globalThis.__console;
  assert.equal((await A("POST", `/admin/devices/${deviceId}/approve`)).status, 200);
  assert.equal((await A("POST", "/admin/policies", { body: { name: "console-pol", document: { type: "securityBaseline", name: "Console (TEST DATA)", mode: "audit", settings: { diskEncryption: true } } } })).status, 201);
  await A("POST", "/admin/policy-assignments", { body: { policyName: "console-pol", targetType: "all" } });
  const r = await run(["run", "--console", "--data-dir", dir, "--once"]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const st = JSON.parse(r.stdout.trim().split(String.fromCharCode(10)).pop());
  assert.equal(st.deviceId, deviceId, "identity persisted across runs");
  assert.equal(st.enrollment, "approved");
  assert.ok(st.policyVersion, "signed policy verified");
  assert.equal(st.enforcementMode, "audit");
  const d = (await A("GET", `/admin/devices/${deviceId}`)).json;
  assert.ok(d.compliance, "compliance report received");
  assert.ok(Array.isArray(d.inventory?.installedApps) && d.inventory.installedApps.length > 0, "real read-only inventory received");
  assert.equal(existsSync(join(programData, "ASAA")), serviceDataBefore, "nothing was written to ProgramData\\ASAA");
});
