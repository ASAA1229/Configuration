// Agent <-> backend lifecycle E2E (CFG-T03, CFG-I04): a RUNNING backend over HTTP and the REAL .NET agent engine
// (agent/windows/tests/CfgAgent.Tests `e2e` driver; one process per step, so state persists across "restarts" exactly as
// the service would reload it). Covers: fresh enrollment, invalid/expired/reused tokens, identity persistence, ownership,
// signed policy sync, policy-signature failure, audit-mode enforcement state after restart, inventory refresh, tamper event
// reporting, configurable auto-suspension, signed self-update manifest/integrity, revocation and signed-request verification
// (replay, bad signature, stale timestamp, unknown device).
//
// SAFETY: the agent runs with a TEMP data directory, a file-held test device key, FAKE process runner / facts, and the
// Windows registry is only READ (inventory) when --real-inventory is used. Nothing is installed, no service is created,
// no system setting is touched. Package install success/failure is covered by agent unit tests (see Integration.cs).
// Everything created here is TEMPORARY / TEST DATA. Skipped (not faked) when dotnet or Windows is unavailable.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, createPrivateKey, randomBytes, sign as cryptoSign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { adminToken, startApp, startFakeKeycloak } from "../server/helpers.mjs";
import { deviceSigningString } from "../../server/crypto.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const agentProj = join(here, "..", "..", "..", "agent", "windows", "tests", "CfgAgent.Tests");
const sha = (b) => createHash("sha256").update(b).digest("hex");

let dotnetOk = false, exe = null;
try {
  execFileSync("dotnet", ["--version"], { stdio: "pipe" });
  const built = () => {
    const root = join(agentProj, "bin", "Release");
    if (!existsSync(root)) return null;
    return readdirSync(root).map((t) => join(root, t, "CfgAgent.Tests.exe")).find(existsSync) ?? null;
  };
  if (process.platform === "win32") {
    // Always rebuild: the driver flags used here (--tamper, --update, --offline, --add-app) must exist in the binary.
    execFileSync("dotnet", ["build", agentProj, "-c", "Release", "--nologo", "-v", "q"], { stdio: "pipe", timeout: 400_000 });
    exe = built();
  }
  dotnetOk = Boolean(exe) && process.platform === "win32";
} catch { dotnetOk = false; }
const skip = !dotnetOk && "dotnet SDK / Windows agent build not available";

let kc, ctx, ctxB, admin, work, skew = 0, proxy, proxyBase, mutatePolicy = false;
const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });
const AB = (m, p, o = {}) => ctxB.api(m, p, { token: admin, ...o });

before(async () => {
  if (!dotnetOk) return;
  kc = await startFakeKeycloak();
  const deps = { now: () => new Date(Date.now() + skew) };
  ctx = await startApp({ keycloak: kc, configOverrides: { requireMfa: false }, deps });
  ctxB = await startApp({ keycloak: kc, configOverrides: { requireMfa: false, autoSuspendOnTamper: true } });
  admin = adminToken(kc);
  work = mkdtempSync(join(tmpdir(), "cfg-e2e-life-"));
  // Transparent forwarding proxy between the agent and backend A; it can corrupt the signed policy in transit.
  proxy = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const headers = { ...req.headers }; delete headers.host; delete headers["content-length"];
    const up = await fetch(ctx.base + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined });
    let body = Buffer.from(await up.arrayBuffer());
    if (mutatePolicy && req.url.startsWith("/api/v1/agent/policy") && up.status === 200) {
      const j = JSON.parse(body.toString("utf8"));
      j.policies.compliance.requireFirewall = !j.policies.compliance.requireFirewall; // body changed, signature not
      body = Buffer.from(JSON.stringify(j));
    }
    const out = {}; up.headers.forEach((v, k) => { if (!["content-length", "transfer-encoding", "content-encoding"].includes(k)) out[k] = v; });
    res.writeHead(up.status, { ...out, "content-length": body.length }); res.end(body);
  });
  await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
  proxyBase = `http://127.0.0.1:${proxy.address().port}`;
});
after(async () => {
  if (!dotnetOk) return;
  await new Promise((r) => { proxy.closeAllConnections?.(); proxy.close(r); });
  await ctx.cleanup(); await ctxB.cleanup(); await kc.close(); rmSync(work, { recursive: true, force: true });
});

// Async on purpose: the backend runs in this process, so a blocking spawn would deadlock it.
function agent(dirName, server, step, extra = []) {
  return new Promise((resolve, reject) => {
    execFile(exe, ["e2e", step, "--server", server, "--dir", join(work, dirName), ...extra], { encoding: "utf8", timeout: 120_000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`agent ${step} failed: ${stdout}${stderr}${err.message}`));
      try { resolve(JSON.parse(stdout.trim().split(String.fromCharCode(10)).pop().trim())); } catch { reject(new Error(`unparseable agent output: ${stdout}`)); }
    });
  });
}
const onProxy = (step, extra) => agent("agentA", proxyBase, step, extra);

async function onboardEmployee(c, email, kcId) {
  const t = adminToken(kc);
  const created = await c.api("POST", "/admin/employees", { token: t, body: { email, displayName: `${email} (TEMPORARY / TEST DATA)`, keycloakUserId: kcId } });
  assert.equal(created.status, 201, created.text);
  const ob = await c.api("POST", `/admin/employees/${created.json.id}/onboard`, { token: t, body: {} });
  assert.equal(ob.status, 200, ob.text);
  return { id: created.json.id, enrollToken: ob.json.enrollmentToken.token };
}

// Device-signed raw request using the key the agent persisted in its data dir (ECDSA P-256, DER signature like the agent).
function signed(deviceId, keyFile, { method = "GET", path, body = "", timestamp = new Date().toISOString(), nonce = randomBytes(12).toString("hex"), tamperSignature = false }) {
  const key = createPrivateKey(readFileSync(keyFile));
  const message = deviceSigningString({ method, path: `/api/v1${path}`, timestamp, nonce, body: Buffer.from(body) });
  let signature = cryptoSign("sha256", Buffer.from(message), { key, dsaEncoding: "der" });
  if (tamperSignature) signature = Buffer.concat([signature.subarray(0, signature.length - 1), Buffer.from([signature[signature.length - 1] ^ 1])]);
  return { "x-device-id": deviceId, "x-timestamp": timestamp, "x-nonce": nonce, "x-signature": signature.toString("base64") };
}
const raw = async (c, headers, method, path, body) => {
  const res = await fetch(`${c.base}/api/v1${path}`, { method, headers: { ...headers, ...(body ? { "content-type": "application/json" } : {}) }, body: body || undefined });
  const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: res.status, json, text };
};

const S = { };

test("enrollment: invalid, expired and reused tokens are refused; a fresh token enrolls and stays pending", { skip }, async () => {
  S.emp = await onboardEmployee(ctx, "life.owner@test.invalid", "kc-life-owner");
  await assert.rejects(onProxy("enroll", ["--token", "not-a-real-token-0123456789abcdef", "--serial", "LIFE-SERIAL-1"]), /enroll|token|401|invalid/i);
  // expired: a short-lived token, then the backend clock moves two hours ahead (signed-request timestamps are only used after enrollment)
  const short = await A("POST", "/admin/enrollment-tokens", { body: { employeeId: S.emp.id, expiresInMinutes: 1 } });
  assert.equal(short.status, 201, short.text);
  skew = 2 * 3600_000;
  await assert.rejects(onProxy("enroll", ["--token", short.json.token, "--serial", "LIFE-SERIAL-1"]), /enroll|token|401|invalid|expired/i);
  skew = 0;
  const enrolled = await onProxy("enroll", ["--token", S.emp.enrollToken, "--serial", "LIFE-SERIAL-1"]);
  assert.equal(enrolled.status, "pending_approval");
  S.deviceId = enrolled.deviceId;
  await assert.rejects(onProxy("enroll", ["--token", S.emp.enrollToken, "--serial", "LIFE-SERIAL-2"]), /enroll|token|401|invalid|used/i);
  const dev = (await A("GET", `/admin/devices/${S.deviceId}`)).json;
  assert.equal(dev.status, "pending_approval");
  assert.equal(dev.employeeId ?? dev.employee?.id, S.emp.id, "the device is owned by the employee the token was issued for");
});

test("identity persists across agent restarts; the state on disk is protected; a pending device cannot sync", { skip }, async () => {
  const c1 = await onProxy("cycle");
  assert.equal(c1.deviceId, S.deviceId, "same device id after a restart");
  assert.equal(c1.enrollment, "pending_approval");
  const c2 = await onProxy("cycle");
  assert.equal(c2.deviceId, S.deviceId);
  const stateFile = join(work, "agentA", "data", "state.bin");
  assert.ok(existsSync(stateFile), "state file exists");
  // (DPAPI protection of the state file is covered by the agent unit test "state store: DPAPI round trip"; this driver uses the test protector.)
  assert.ok(existsSync(join(work, "agentA", "device-key.pem")), "device key persisted for the next start");
});

test("ownership: another employee cannot act on this device; admin sees the owner", { skip }, async () => {
  const other = kc.mint({ sub: "kc-life-other", roles: ["employee"], email: "life.other@test.invalid", sid: "sid-life-other", expIn: 100000 });
  const o2 = await A("POST", "/admin/employees", { body: { email: "life.other@test.invalid", displayName: "Other (TEST DATA)", keycloakUserId: "kc-life-other" } });
  await A("POST", `/admin/employees/${o2.json.id}/activate`);
  const res = await ctx.api("POST", "/portal/install-requests", { token: other, body: { packageId: "pkg-x", deviceId: S.deviceId } });
  assert.ok([403, 404].includes(res.status), `other employee must not use this device: ${res.status} ${res.text}`);
  const mine = (await A("GET", `/admin/devices?employeeId=${S.emp.id}`)).json;
  assert.ok(JSON.stringify(mine).includes(S.deviceId));
});

test("signed policy: sync and verification, audit mode, and the enforcement state a restarted agent comes up with", { skip }, async () => {
  assert.equal((await A("POST", `/admin/devices/${S.deviceId}/approve`)).status, 200);
  const pol = await A("POST", "/admin/policies", { body: { name: "life-baseline", document: { type: "securityBaseline", name: "Life baseline (TEST DATA)", mode: "audit", settings: { diskEncryption: true, firewall: true } } } });
  assert.equal(pol.status, 201, pol.text);
  assert.equal((await A("POST", "/admin/policy-assignments", { body: { policyName: "life-baseline", targetType: "all" } })).status, 201);
  const appsDoc = (mode) => ({ type: "applicationRestrictions", name: "Life apps (TEST DATA)", mode, settings: { blocklist: ["torrent*"], managedOnly: true } });
  assert.equal((await A("POST", "/admin/policies", { body: { name: "life-apps", document: appsDoc("audit") } })).status, 201);
  assert.equal((await A("POST", "/admin/policy-assignments", { body: { policyName: "life-apps", targetType: "all" } })).status, 201);
  const synced = await onProxy("cycle");
  assert.equal(synced.enrollment, "approved");
  assert.ok(synced.policyVersion, "signed policy verified and stored");
  assert.equal(synced.mode, "audit");
  assert.equal(synced.enforcing, false, "audit mode never blocks");
  S.policyVersion = synced.policyVersion;
  // Restart with the backend unreachable: the cached, signature-checked policy still decides.
  const offline = await onProxy("cycle", ["--offline"]);
  assert.equal(offline.deviceId, S.deviceId);
  assert.equal(offline.policyVersion, S.policyVersion, "cached policy survives the restart");
  assert.equal(offline.mode, "audit");
  assert.equal(offline.enforcing, false);
  // Publish an enforce version: the agent switches to enforcement, and a restart without the server keeps it.
  await A("POST", "/admin/policies/life-apps/versions", { body: { document: appsDoc("enforce") } });
  const enforced = await onProxy("cycle");
  assert.equal(enforced.mode, "enforce");
  const offline2 = await onProxy("cycle", ["--offline"]);
  assert.equal(offline2.mode, "enforce", "enforcement state is restored after restart from the verified cache");
  assert.equal(offline2.enforcing, true);
  // roll back to audit so the remaining steps never enforce
  await A("POST", "/admin/policies/life-apps/versions", { body: { document: appsDoc("audit") } });
  assert.equal((await onProxy("cycle")).mode, "audit");
});

test("policy signature: a policy altered in transit is rejected and the previous verified policy stays", { skip }, async () => {
  const before = await onProxy("cycle");
  assert.ok(before.policyVersion);
  // a new policy version, so the agent fetches a body (an unchanged version is answered without one)
  assert.equal((await A("POST", "/admin/policies/life-baseline/versions", { body: { document: { type: "securityBaseline", name: "Life baseline (TEST DATA)", mode: "audit", settings: { diskEncryption: true, firewall: true, defenderRealtime: true } } } })).status, 201);
  mutatePolicy = true;
  try {
    const bad = await onProxy("cycle");
    assert.ok(!["Updated", "Unchanged"].includes(bad.syncState), `tampered policy must not count as synced: ${JSON.stringify(bad)}`);
    assert.equal(bad.syncState, "Rejected");
    assert.equal(bad.policyVersion, before.policyVersion, "cached verified policy is unchanged");
    assert.equal(bad.mode, "audit");
  } finally { mutatePolicy = false; }
  assert.ok(["Updated", "Unchanged"].includes((await onProxy("cycle")).syncState), "recovers once the transport is clean");
});

test("inventory refresh: apps reported by the agent show on the device and change on the next report", { skip }, async () => {
  await onProxy("cycle", ["--add-app", "Life Test App|5.4.3|TEST Corp"]);
  const d1 = (await A("GET", `/admin/devices/${S.deviceId}`)).json;
  assert.match(JSON.stringify(d1.inventory), /Life Test App/);
  await onProxy("cycle");
  const d2 = (await A("GET", `/admin/devices/${S.deviceId}`)).json;
  assert.doesNotMatch(JSON.stringify(d2.inventory), /Life Test App/, "a refresh replaces the previous inventory");
});

test("real read-only Windows inventory is accepted by the backend (registry is only read)", { skip }, async () => {
  const r = await onProxy("cycle", ["--real-inventory"]);
  assert.ok(["Updated", "Unchanged"].includes(r.syncState), JSON.stringify(r));
  const apps = (await A("GET", `/admin/devices/${S.deviceId}`)).json.inventory;
  const list = apps?.installedApps ?? apps?.apps ?? apps;
  assert.ok(Array.isArray(list) && list.length > 0, "real inventory has entries");
});

test("tamper: a modified agent binary is reported as a critical tamper event; without the opt-in the device is not suspended", { skip }, async () => {
  const t = await onProxy("cycle", ["--tamper"]);
  assert.ok(t.tamperFindings >= 1, JSON.stringify(t));
  const d = (await A("GET", `/admin/devices/${S.deviceId}`)).json;
  assert.match(JSON.stringify(d.recentEvents), /tamper\.integrity/);
  assert.equal(d.status, "approved", "auto-suspension is opt-in (AUTO_SUSPEND_ON_TAMPER)");
});

test("auto-suspend when configured: the tamper event suspends the device and the agent is refused until an admin approves it again", { skip }, async () => {
  const e = await onboardEmployee(ctxB, "life.b@test.invalid", "kc-life-b");
  const en = await agent("agentB", ctxB.base, "enroll", ["--token", e.enrollToken, "--serial", "LIFE-SERIAL-B"]);
  assert.equal((await AB("POST", `/admin/devices/${en.deviceId}/approve`)).status, 200);
  assert.equal((await agent("agentB", ctxB.base, "cycle")).enrollment, "approved");
  await agent("agentB", ctxB.base, "cycle", ["--tamper"]);
  assert.equal((await AB("GET", `/admin/devices/${en.deviceId}`)).json.status, "suspended");
  const refused = await agent("agentB", ctxB.base, "cycle");
  assert.ok(!["Updated", "Unchanged"].includes(refused.syncState), JSON.stringify(refused));
  assert.equal((await AB("POST", `/admin/devices/${en.deviceId}/approve`)).status, 200);
  assert.ok(["Updated", "Unchanged"].includes((await agent("agentB", ctxB.base, "cycle")).syncState));
});

test("self-update: only a signed manifest with a matching artifact hash is staged; a corrupted artifact is rejected", { skip }, async () => {
  const good = Buffer.concat([Buffer.from("TEMPORARY / TEST DATA agent update (not an executable) "), randomBytes(512)]);
  const mk = await A("POST", "/admin/agent-releases", { body: { version: "9.9.9", file: "CfgAgent-9.9.9.exe", installerType: "exe", sha256: sha(good), size: good.length, strategy: { type: "percentage", percent: 100 } } });
  assert.equal(mk.status, 201, mk.text);
  assert.equal((await A("PUT", "/admin/agent-releases/9.9.9/artifact", { raw: good, headers: { "content-type": "application/octet-stream" } })).status, 200);
  // The manifest the agent receives is signed by the server key pinned at enrollment; the agent verifies it, downloads and checks the hash.
  const up = await onProxy("cycle", ["--update"]);
  const probe = await raw(ctx, signed(S.deviceId, join(work, "agentA", "device-key.pem"), { path: "/agent/update" }), "GET", "/agent/update");
  const evs = `probe=${probe.status} ${probe.text.slice(0, 300)} ` + JSON.stringify((await A("GET", `/admin/devices/${S.deviceId}`)).json.recentEvents.filter((e) => e.type.startsWith("update")));
  assert.ok(up.stagedUpdate.includes("CfgAgent-9.9.9.exe"), `staged=${JSON.stringify(up.stagedUpdate)} events=${evs}`);
  assert.equal(sha(readFileSync(join(work, "agentA", "data", "staging", "CfgAgent-9.9.9.exe"))), sha(good), "staged bytes are the verified artifact");
  assert.match(JSON.stringify((await A("GET", `/admin/devices/${S.deviceId}`)).json.recentEvents), /update\.staged/);

  // A newer release whose artifact bytes were altered on the server disk after verification is never staged.
  const bytes = Buffer.from("TEMPORARY / TEST DATA second update " + "x".repeat(64));
  assert.equal((await A("POST", "/admin/agent-releases", { body: { version: "9.9.10", file: "CfgAgent-9.9.10.exe", installerType: "exe", sha256: sha(bytes), size: bytes.length, strategy: { type: "percentage", percent: 100 } } })).status, 201);
  assert.equal((await A("PUT", "/admin/agent-releases/9.9.10/artifact", { raw: bytes, headers: { "content-type": "application/octet-stream" } })).status, 200);
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
  const file = walk(join(ctx.dir, "packages")).find((f) => f.includes("9.9.10"));
  assert.ok(file, "release artifact located on the server disk");
  writeFileSync(file, Buffer.from("TEMPORARY / TEST DATA second update " + "y".repeat(64)));
  const rej = await onProxy("cycle", ["--update"]);
  assert.ok(!rej.stagedUpdate.includes("CfgAgent-9.9.10.exe"), "corrupted artifact must not be staged");
  assert.match(JSON.stringify((await A("GET", `/admin/devices/${S.deviceId}`)).json.recentEvents), /update\.rejected/);
});

test("signed-request verification: valid, replayed nonce, bad signature, stale timestamp, unknown device", { skip }, async () => {
  const keyFile = join(work, "agentA", "device-key.pem");
  const ok = await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/status" }), "GET", "/agent/status");
  assert.equal(ok.status, 200, ok.text);
  const nonce = randomBytes(12).toString("hex");
  assert.equal((await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/status", nonce }), "GET", "/agent/status")).status, 200);
  const replay = await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/status", nonce }), "GET", "/agent/status");
  assert.equal(replay.status, 401);
  assert.match(replay.text, /nonce_replay|replay|already/i);
  const bad = await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/status", tamperSignature: true }), "GET", "/agent/status");
  assert.equal(bad.status, 401);
  assert.match(bad.text, /invalid_signature/i);
  const stale = await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/status", timestamp: new Date(Date.now() - 3600_000).toISOString() }), "GET", "/agent/status");
  assert.equal(stale.status, 401);
  assert.match(stale.text, /timestamp/i);
  const wrongPath = await raw(ctx, signed(S.deviceId, keyFile, { path: "/agent/policy" }), "GET", "/agent/status");
  assert.equal(wrongPath.status, 401, "a signature is bound to the path");
  const unknown = await raw(ctx, signed("00000000-0000-0000-0000-000000000000", keyFile, { path: "/agent/status" }), "GET", "/agent/status");
  assert.equal(unknown.status, 401);
  assert.equal((await raw(ctx, {}, "GET", "/agent/status")).status, 401);
});

test("revocation: the agent is refused, signed requests are denied and no report is accepted afterwards", { skip }, async () => {
  const keyFile = join(work, "agentA", "device-key.pem");
  const seen = async () => { const d = (await A("GET", `/admin/devices/${S.deviceId}`)).json; return d.lastSyncAt ?? d.lastSeenAt ?? d.lastSeen; };
  const before = await seen();
  assert.equal((await A("POST", `/admin/devices/${S.deviceId}/revoke`, { body: { reason: "TEST revoke" } })).status, 200);
  const cyc = await onProxy("cycle");
  assert.ok(!["Updated", "Unchanged"].includes(cyc.syncState), JSON.stringify(cyc));
  for (const p of ["/agent/policy", "/agent/packages/assigned", "/agent/update"]) {
    const r = await raw(ctx, signed(S.deviceId, keyFile, { path: p }), "GET", p);
    assert.equal(r.status, 403, `${p}: ${r.text}`);
    assert.match(r.text, /device_revoked|revoked/i);
  }
  assert.equal(await seen(), before, "no accepted report after revocation");
  assert.equal((await A("GET", `/admin/devices/${S.deviceId}`)).json.status, "revoked");
  const v = (await A("GET", "/admin/audit/verify")).json;
  assert.ok(v.valid === true || v.ok === true, JSON.stringify(v));
});
