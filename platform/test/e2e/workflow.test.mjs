// End-to-end employee workflow: real backend (HTTP on loopback) + the REAL .NET agent engine in DRY-RUN mode
// (agent/windows/tests/CfgAgent.Tests `e2e` driver: fake process runner / inventory / facts, nothing is applied to this PC).
// Identity provider is a local fake (TEMPORARY / TEST DATA). Skipped, not faked, when the dotnet SDK or the agent
// build is unavailable. Run: npm run test:e2e
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { adminToken, startApp, startFakeKeycloak } from "../server/helpers.mjs";
import { base32Decode, totp } from "../../server/totp.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const agentProj = join(here, "..", "..", "..", "agent", "windows", "tests", "CfgAgent.Tests");
const sha = (b) => createHash("sha256").update(b).digest("hex");
const code = (secret, offsetSec = 0) => totp(base32Decode(secret), Date.now() + offsetSec * 1000);

let dotnetOk = false, exe = null;
try {
  execFileSync("dotnet", ["--version"], { stdio: "pipe" });
  const built = () => {
    const root = join(agentProj, "bin", "Release");
    if (!existsSync(root)) return null;
    return readdirSync(root).map((t) => join(root, t, "CfgAgent.Tests.exe")).find(existsSync) ?? null;
  };
  exe = built();
  if (!exe && process.platform === "win32") {
    execFileSync("dotnet", ["build", agentProj, "-c", "Release", "--nologo", "-v", "q"], { stdio: "pipe", timeout: 400_000 });
    exe = built();
  }
  dotnetOk = Boolean(exe) && process.platform === "win32";
} catch { dotnetOk = false; }

let kc, ctx, admin, work;
before(async () => {
  kc = await startFakeKeycloak();
  ctx = await startApp({ keycloak: kc, configOverrides: { requireMfa: true } });
  admin = adminToken(kc);
  work = mkdtempSync(join(tmpdir(), "cfg-e2e-agent-"));
});
after(async () => { await ctx.cleanup(); await kc.close(); rmSync(work, { recursive: true, force: true }); });

// Async on purpose: the backend runs in this process, so a blocking spawn would deadlock it.
function agent(step, extra = []) {
  return new Promise((resolve, reject) => {
    execFile(exe, ["e2e", step, "--server", ctx.base, "--dir", join(work, "agent"), ...extra], { encoding: "utf8", timeout: 120_000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`agent ${step} failed: ${stdout}${stderr}${err.message}`));
      resolve(JSON.parse(stdout.trim().split(String.fromCharCode(10)).pop().trim()));
    });
  });
}

test("employee workflow, end to end", { skip: !dotnetOk && "dotnet SDK / Windows agent build not available" }, async () => {
  const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });

  // 1. admin creates the employee and onboards them (active + one-time enrollment token)
  const created = await A("POST", "/admin/employees", { body: { email: "e2e.employee@test.invalid", displayName: "E2E Employee (TEST DATA)", keycloakUserId: "kc-e2e-emp" } });
  assert.equal(created.status, 201, created.text);
  assert.equal(created.json.status, "created");
  const onboard = await A("POST", `/admin/employees/${created.json.id}/onboard`, { body: {} });
  assert.equal(onboard.json.employee.status, "active");
  const enrollToken = onboard.json.enrollmentToken.token;
  const emp = (sid) => kc.mint({ sub: "kc-e2e-emp", roles: ["employee"], email: "e2e.employee@test.invalid", sid, expIn: 100000 });

  // 2. login + TOTP: blocked until MFA is enrolled, then per-session verification
  const t1 = emp("sid-e2e-1");
  assert.equal((await ctx.api("GET", "/portal/me", { token: t1 })).json.error.code, "mfa_enrollment_required");
  const en = await ctx.api("POST", "/me/mfa/enroll", { token: t1 });
  assert.match(JSON.stringify(en.json), /otpauth:\/\/totp\//);
  const conf = await ctx.api("POST", "/me/mfa/confirm", { token: t1, body: { code: code(en.json.secret) } });
  assert.equal(conf.status, 200, conf.text);
  const recoveryCodes = conf.json.recoveryCodes;
  assert.equal((await ctx.api("GET", "/portal/me", { token: t1 })).status, 200);
  assert.equal((await ctx.api("GET", "/portal/me", { token: emp("sid-e2e-2") })).json.error.code, "mfa_required", "a new session must verify again");

  // 3. real agent enrolls with the token; the device is pending (untrusted) until approved
  const enrolled = await agent("enroll", ["--token", enrollToken]);
  assert.equal(enrolled.status, "pending_approval");
  const deviceId = enrolled.deviceId;
  const pendingCycle = await agent("cycle");
  assert.equal(pendingCycle.enrollment, "pending_approval");
  assert.equal(pendingCycle.compliant, false);
  assert.equal((await ctx.api("GET", `/portal/catalog?deviceId=${deviceId}`, { token: t1 })).json.deviceTrusted, false);
  const reuse = await ctx.api("POST", "/agent/enroll", { body: { enrollmentToken: enrollToken, publicKeyPem: "x", hardware: { serial: "X" } } });
  assert.ok(reuse.status >= 400, "enrollment token is one-time");

  // catalog content: permitted, unassigned, unverified (no artifact)
  const mkPkg = async (name, bytes, { upload = true, assign = true, required = false } = {}) => {
    const app = (await A("POST", "/admin/applications", { body: { name, publisher: "TEST Publisher" } })).json;
    const pkg = await A("POST", "/admin/packages", { body: { applicationId: app.id, version: "1.0.0", file: `${name}.msi`, installerType: "msi", sha256: sha(bytes), size: bytes.length, detection: { type: "registry", key: "HKLM\\SOFTWARE\\TEST\\E2E", value: "Version" } } });
    assert.equal(pkg.status, 201, pkg.text);
    if (upload) assert.equal((await A("PUT", `/admin/packages/${pkg.json.id}/artifact`, { raw: bytes, headers: { "content-type": "application/octet-stream" } })).status, 200);
    if (assign) assert.equal((await A("POST", `/admin/packages/${pkg.json.id}/assignments`, { body: { targetType: "employee", targetId: created.json.id, required } })).status, 201);
    return pkg.json;
  };
  const permitted = await mkPkg("E2E Package App", Buffer.from("TEMPORARY / TEST DATA E2E installer bytes"));
  const second = await mkPkg("E2E Second App", Buffer.from("TEMPORARY / TEST DATA second app"));
  const notPermitted = await mkPkg("E2E Unassigned App", Buffer.from("TEMPORARY / TEST DATA unassigned"), { assign: false });
  const unverified = await mkPkg("E2E Unverified App", Buffer.from("TEMPORARY / TEST DATA no artifact"), { upload: false });

  await A("POST", "/admin/policies", { body: { name: "e2e-baseline", document: { type: "securityBaseline", name: "E2E baseline (TEST DATA)", mode: "enforce", settings: { diskEncryption: true, firewall: true } } } });
  await A("POST", "/admin/policy-assignments", { body: { policyName: "e2e-baseline", targetType: "all" } });

  // 4. device approval, then the agent syncs the signed policy and reports compliance
  assert.equal((await A("POST", `/admin/devices/${deviceId}/approve`)).status, 200);
  const synced = await agent("cycle");
  assert.equal(synced.enrollment, "approved");
  assert.ok(synced.policyVersion, "agent verified and stored the signed policy");
  assert.equal(synced.compliant, true);
  assert.equal((await A("GET", `/admin/devices/${deviceId}`)).json.compliance.overall, "compliant");

  // 5. portal lists only approved (verified, not revoked) apps the employee is permitted to have
  const cat = (await ctx.api("GET", `/portal/catalog?deviceId=${deviceId}`, { token: t1 })).json;
  assert.equal(cat.deviceTrusted, true);
  const ids = cat.items.map((i) => i.packageId).sort();
  assert.deepEqual(ids, [permitted.id, second.id].sort());
  assert.ok(!ids.includes(notPermitted.id) && !ids.includes(unverified.id));
  assert.ok(cat.items.every((i) => i.installable));

  // 6. employee requests install; the agent downloads, verifies hash + signature, and "installs" (dry run)
  const req = await ctx.api("POST", "/portal/install-requests", { token: t1, body: { packageId: permitted.id, deviceId } });
  assert.equal(req.status, 201, req.text);
  const installed = await agent("cycle");
  assert.ok(installed.installedPackages.includes(permitted.id), JSON.stringify(installed));
  assert.equal(installed.msiexecCalls, 1);
  const hist = (await ctx.api("GET", "/portal/history", { token: t1 })).json;
  assert.ok(hist.installs.some((i) => i.packageId === permitted.id && i.status === "installed"));

  // 7. compliance gate: a non-compliant report stops new optional installs, and recovery lifts it
  const bad = await agent("cycle", ["--noncompliant"]);
  assert.equal(bad.compliant, false);
  assert.equal((await A("GET", `/admin/devices/${deviceId}`)).json.compliance.overall, "non_compliant");
  const gatedCat = (await ctx.api("GET", `/portal/catalog?deviceId=${deviceId}`, { token: t1 })).json;
  assert.equal(gatedCat.deviceCompliance, "non_compliant");
  assert.ok(gatedCat.items.every((i) => i.installable === false));
  const gatedReq = await ctx.api("POST", "/portal/install-requests", { token: t1, body: { packageId: second.id, deviceId } });
  assert.equal(gatedReq.status, 403);
  assert.equal(gatedReq.json.error.code, "device_non_compliant");
  await agent("cycle");
  assert.equal((await ctx.api("POST", "/portal/install-requests", { token: t1, body: { packageId: second.id, deviceId } })).status, 201);

  // 8. tamper: artifact bytes changed on the server disk are refused; the agent never installs them
  const tam = await mkPkg("E2E Tampered App", Buffer.from("TEMPORARY / TEST DATA tamper me"), { required: true });
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
  const file = walk(join(ctx.dir, "packages")).find((f) => f.includes(tam.id));
  assert.ok(file, "artifact file located");
  writeFileSync(file, Buffer.from("TEMPORARY / TEST DATA tamper me!"));
  const afterTamper = await agent("cycle");
  assert.ok(!afterTamper.installedPackages.includes(tam.id), "tampered package must not install");

  // 9. admin revokes a package: it leaves the catalog
  assert.equal((await A("POST", `/admin/packages/${second.id}/revoke`, { body: { reason: "TEST revoke" } })).status, 200);
  const cat2 = (await ctx.api("GET", `/portal/catalog?deviceId=${deviceId}`, { token: t1 })).json;
  assert.ok(!cat2.items.some((i) => i.packageId === second.id));

  // 10. admin revokes the device: the real agent is refused and stops syncing; installs are denied
  const seen = async () => { const d = (await A("GET", `/admin/devices/${deviceId}`)).json; return d.lastSyncAt ?? d.lastSeenAt ?? d.lastSeen; };
  const before = await seen();
  assert.equal((await A("POST", `/admin/devices/${deviceId}/revoke`, { body: { reason: "TEST lost laptop" } })).status, 200);
  const revokedCycle = await agent("cycle");
  assert.notEqual(revokedCycle.syncState, "Synced", JSON.stringify(revokedCycle));
  assert.equal((await A("GET", `/admin/devices/${deviceId}`)).json.status, "revoked");
  assert.equal(await seen(), before, "no accepted report after revocation");
  assert.equal((await ctx.api("POST", "/portal/install-requests", { token: t1, body: { packageId: permitted.id, deviceId } })).status, 403);

  // 11. admin revokes all sessions: the employee's token stops working
  const rv = await A("POST", `/admin/employees/${created.json.id}/sessions/revoke`);
  assert.ok(rv.json.revoked >= 1);
  assert.equal((await ctx.api("GET", "/portal/me", { token: t1 })).status, 401);

  // 12. emergency recovery: recovery code, admin MFA reset; break-glass admin never locked out
  const t3 = emp("sid-e2e-3");
  assert.equal((await ctx.api("GET", "/portal/me", { token: t3 })).json.error.code, "mfa_required");
  const rec = await ctx.api("POST", "/me/mfa/recover", { token: t3, body: { recoveryCode: recoveryCodes[0] } });
  assert.equal(rec.status, 200, rec.text);
  assert.equal(rec.json.reenrollRequired, true);
  const en3 = await ctx.api("POST", "/me/mfa/enroll", { token: t3 });
  assert.equal((await ctx.api("POST", "/me/mfa/confirm", { token: t3, body: { code: code(en3.json.secret) } })).status, 200);
  const reset = await A("POST", `/admin/employees/${created.json.id}/mfa/reset`, { body: { reason: "TEST emergency" } });
  assert.equal(reset.status, 200, reset.text);
  const t4 = emp("sid-e2e-4");
  assert.equal((await ctx.api("GET", "/portal/me", { token: t4 })).json.error.code, "mfa_enrollment_required");
  assert.equal((await A("GET", "/admin/employees")).status, 200, "break-glass admin (no linked employee) is not locked out by MFA gating");

  // the whole story is in the tamper-evident audit chain
  const v = (await A("GET", "/admin/audit/verify")).json;
  assert.ok(v.valid === true || v.ok === true, JSON.stringify(v));
});
