// Server signing-key roll-over, end to end (CFG-O05, CFG-I04): a running backend with a scheduled next key and the REAL .NET agent
// engine (test driver, temp dir, fake runner; see agent-lifecycle.test.mjs for the safety notes). A device enrolled with the old
// key keeps working across the roll-over WITHOUT re-enrolling: it learns the next key from a key set signed by the pinned key,
// accepts a policy signed with the new key after activation, and pins the new key. A forged rotation is rejected.
// Skipped (not faked) when dotnet or Windows is unavailable. Everything is TEMPORARY / TEST DATA.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createPublicKey, createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { adminToken, startApp, startFakeKeycloak } from "../server/helpers.mjs";
import { canonicalJson } from "../../server/crypto.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const agentProj = join(here, "..", "..", "..", "agent", "windows", "tests", "CfgAgent.Tests");
let dotnetOk = false, exe = null;
try {
  execFileSync("dotnet", ["--version"], { stdio: "pipe" });
  const built = () => {
    const root = join(agentProj, "bin", "Release");
    return existsSync(root) ? readdirSync(root).map((t) => join(root, t, "CfgAgent.Tests.exe")).find(existsSync) ?? null : null;
  };
  if (process.platform === "win32") { execFileSync("dotnet", ["build", agentProj, "-c", "Release", "--nologo", "-v", "q"], { stdio: "pipe", timeout: 400_000 }); exe = built(); }
  dotnetOk = Boolean(exe) && process.platform === "win32";
} catch { dotnetOk = false; }
const skip = !dotnetOk && "dotnet SDK / Windows agent build not available";

const pem = (k) => k.export({ type: "spki", format: "pem" }).trim();
let kc, ctx, admin, work, proxy, proxyBase, forge = false, nextPem, activatesAt;
const evil = generateKeyPairSync("ed25519");

before(async () => {
  if (!dotnetOk) return;
  kc = await startFakeKeycloak();
  work = mkdtempSync(join(tmpdir(), "cfg-e2e-keyroll-"));
  const next = generateKeyPairSync("ed25519");
  nextPem = pem(next.publicKey);
  writeFileSync(join(work, "next.pem"), next.privateKey.export({ type: "pkcs8", format: "pem" }));
  activatesAt = Date.now() + 45_000;
  ctx = await startApp({ keycloak: kc, configOverrides: { requireMfa: false, signingNextKeyPath: join(work, "next.pem"), signingNextActivatesAt: new Date(activatesAt).toISOString() } });
  admin = adminToken(kc);
  proxy = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const headers = { ...req.headers }; delete headers.host; delete headers["content-length"];
    const up = await fetch(ctx.base + req.url, { method: req.method, headers, body: chunks.length ? Buffer.concat(chunks) : undefined });
    let body = Buffer.from(await up.arrayBuffer());
    if (forge && req.url.startsWith("/api/v1/agent/keys") && up.status === 200) {
      // An attacker in the path announces their own key, correctly signed with THEIR key (the only key they have).
      const body0 = { current: JSON.parse(body.toString()).current, next: { keyId: "evil", publicKeyPem: pem(evil.publicKey) + "\n", activatesAt: new Date(Date.now() - 1000).toISOString() }, issuedAt: new Date().toISOString() };
      body = Buffer.from(JSON.stringify({ ...body0, signature: sign(null, Buffer.from(canonicalJson(body0)), evil.privateKey).toString("base64"), signatureAlg: "Ed25519" }));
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
  await ctx.cleanup(); await kc.close(); rmSync(work, { recursive: true, force: true });
});

function agent(step, extra = []) {
  return new Promise((resolve, reject) => {
    execFile(exe, ["e2e", step, "--server", proxyBase, "--dir", join(work, "agent"), ...extra], { encoding: "utf8", timeout: 120_000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(`agent ${step} failed: ${stdout}${stderr}${err.message}`));
      try { resolve(JSON.parse(stdout.trim().split(String.fromCharCode(10)).pop().trim())); } catch { reject(new Error(`unparseable agent output: ${stdout}`)); }
    });
  });
}
const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });
const S = {};
const norm = (p) => (p ?? "").replace(/\r/g, "").trim();
const events = async () => JSON.stringify((await A("GET", `/admin/devices/${S.deviceId}`)).json.recentEvents.map((e) => e.type));

test("a device enrolled with the old key learns the announced next key from a key set signed by the pinned key", { skip }, async () => {
  const emp = await A("POST", "/admin/employees", { body: { email: "keyroll@test.invalid", displayName: "Keyroll (TEST DATA)", keycloakUserId: "kc-keyroll" } });
  const ob = await A("POST", `/admin/employees/${emp.json.id}/onboard`, { body: {} });
  const en = await agent("enroll", ["--token", ob.json.enrollmentToken.token, "--serial", "KEYROLL-1"]);
  S.deviceId = en.deviceId;
  assert.equal((await A("POST", `/admin/devices/${S.deviceId}/approve`)).status, 200);
  assert.equal((await A("POST", "/admin/policies", { body: { name: "kr", document: { type: "securityBaseline", name: "KR (TEST DATA)", mode: "audit", settings: { diskEncryption: true } } } })).status, 201);
  await A("POST", "/admin/policy-assignments", { body: { policyName: "kr", targetType: "all" } });
  const c = await agent("cycle");
  S.oldPem = norm(c.pinnedKeyPem);
  S.polV = c.policyVersion;
  assert.ok(S.polV, "policy verified with the old key");
  assert.equal(norm(c.pendingKeyPem), norm(nextPem), "next key stored");
  assert.ok(Date.now() < activatesAt, "still before activation (test timing)");
  assert.notEqual(S.oldPem, norm(nextPem));
});

test("a forged rotation (attacker key, self-signed) is rejected, reported, and changes nothing", { skip }, async () => {
  forge = true;
  try {
    const c = await agent("cycle");
    assert.equal(norm(c.pinnedKeyPem), S.oldPem, "pinned key unchanged");
    assert.equal(norm(c.pendingKeyPem), norm(nextPem), "announced key unchanged");
    assert.notEqual(norm(c.pendingKeyPem), pem(evil.publicKey));
  } finally { forge = false; }
  assert.match(await events(), /key\.rotation_rejected/);
});

test("after activation the device accepts a policy signed with the new key and pins it, without re-enrolling", { skip }, async () => {
  while (Date.now() < activatesAt + 1500) await new Promise((r) => setTimeout(r, 500));
  // a new policy version forces the agent to fetch a body that is signed by the NEW key
  assert.equal((await A("POST", "/admin/policies/kr/versions", { body: { document: { type: "securityBaseline", name: "KR (TEST DATA)", mode: "audit", settings: { diskEncryption: true, firewall: true } } } })).status, 201);
  const c = await agent("cycle");
  assert.equal(c.deviceId, S.deviceId, "same device, no re-enrollment");
  assert.ok(["Updated", "Unchanged"].includes(c.syncState), JSON.stringify(c));
  assert.notEqual(c.policyVersion, S.polV, "a newer policy, signed with the new key, was accepted");
  S.polV2 = c.policyVersion;
  assert.equal(norm(c.pinnedKeyPem), norm(nextPem), "new key pinned (promoted)");
  assert.equal(c.pendingKeyPem ?? null, null);
  assert.match(await events(), /key\.rotation_promoted/);
  // restart without the server: the cached policy still verifies under the new pinned key
  const off = await agent("cycle", ["--offline"]);
  assert.equal(off.policyVersion, S.polV2);
  assert.equal(off.mode, "audit");
});

test("after promotion a forged rotation back to another key is still rejected", { skip }, async () => {
  forge = true;
  try {
    const c = await agent("cycle");
    assert.equal(norm(c.pinnedKeyPem), norm(nextPem));
    assert.equal(c.pendingKeyPem ?? null, null);
  } finally { forge = false; }
  void createPublicKey; void createPrivateKey;
});
