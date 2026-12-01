// Application lifecycle, availability rules, soft delete, assignment by operating system, per-package staged rollouts
// and per-package install summary (migration 003). TEMPORARY / TEST DATA: fake identity provider, temp directories.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { deviceBucket } from "../../core/index.mjs";
import { adminToken, agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx, admin, n = 0;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); admin = adminToken(kc); });
after(async () => { await ctx.cleanup(); await kc.close(); });

const A = (m, p, o = {}) => ctx.api(m, p, { token: admin, ...o });
const sha = (b) => createHash("sha256").update(b).digest("hex");
const assignedIds = async (dev) => (await agentCall(ctx, dev, "GET", "/agent/packages/assigned")).json.items.map((i) => i.packageId);
const empToken = (sub, email) => kc.mint({ sub, roles: ["employee"], email });

async function newApp(over = {}) {
  const r = await A("POST", "/admin/applications", { body: { name: `Catalog App ${++n} (TEST DATA)`, ...over } });
  assert.equal(r.status, 201, r.text);
  return r.json;
}
async function newPackage(app, version = "1.0.0") {
  const bytes = Buffer.from(`TEMPORARY / TEST DATA bytes ${app.id} ${version}`);
  const pkg = await A("POST", "/admin/packages", { body: { applicationId: app.id, version, file: "a.msi", installerType: "msi", sha256: sha(bytes), size: bytes.length, detection: { type: "registry", key: "HKLM\\SOFTWARE\\TEST\\X" } } });
  assert.equal(pkg.status, 201, pkg.text);
  assert.equal((await A("PUT", `/admin/packages/${pkg.json.id}/artifact`, { raw: bytes, headers: { "content-type": "application/octet-stream" } })).status, 200);
  return pkg.json;
}
const assign = (pkgId, body) => A("POST", `/admin/packages/${pkgId}/assignments`, { body });
async function newDevice(empIdx) {
  const e = await createActiveEmployee(ctx, kc, { email: `cat${++n}-${empIdx}@test.invalid`, kcId: `kc-cat-${n}` });
  return { e, d: await approvedDevice(ctx, kc, e.id, { serial: `CAT-${n}` }) };
}

describe("application lifecycle", () => {
  test("migration 003 is applied and new applications default to published", async () => {
    assert.ok(ctx.app.db.prepare("SELECT 1 FROM schema_migrations WHERE version = 3").get());
    assert.ok(ctx.app.db.prepare("SELECT name FROM sqlite_master WHERE name = 'package_rollouts'").get());
    assert.equal((await newApp()).lifecycle, "published");
  });

  test("draft and retired are not offered; deprecated still is; transitions are enforced; publishing needs a version", async () => {
    const { e, d } = await newDevice(1);
    const app = await newApp({ lifecycle: "draft" });
    assert.equal(app.lifecycle, "draft");
    const pkg = await newPackage(app);
    await assign(pkg.id, { targetType: "employee", targetId: e.id, required: true });
    assert.ok(!(await assignedIds(d)).includes(pkg.id), "draft is not offered");
    // newPackage created version 1.0.0, so publishing is allowed
    assert.equal((await A("POST", `/admin/applications/${app.id}/lifecycle`, { body: { lifecycle: "published" } })).json.lifecycle, "published");
    assert.ok((await assignedIds(d)).includes(pkg.id));
    assert.equal((await A("POST", `/admin/applications/${app.id}/lifecycle`, { body: { lifecycle: "deprecated" } })).json.lifecycle, "deprecated");
    assert.ok((await assignedIds(d)).includes(pkg.id), "deprecated is still offered");
    assert.equal((await A("POST", `/admin/applications/${app.id}/lifecycle`, { body: { lifecycle: "retired" } })).json.lifecycle, "retired");
    assert.ok(!(await assignedIds(d)).includes(pkg.id), "retired is withdrawn");
    const back = await A("POST", `/admin/applications/${app.id}/lifecycle`, { body: { lifecycle: "published" } });
    assert.equal(back.status, 409);
    assert.equal(back.json.error.code, "invalid_lifecycle_transition");
    const empty = await newApp({ lifecycle: "draft" });
    assert.equal((await A("POST", `/admin/applications/${empty.id}/lifecycle`, { body: { lifecycle: "published" } })).json.error.code, "no_versions");
    const help = kc.mint({ sub: "h", roles: ["config-helpdesk"], azp: "config-admin" });
    assert.equal((await A("POST", `/admin/applications/${app.id}/lifecycle`, { token: help, body: { lifecycle: "retired" } })).status, 403);
  });

  test("soft delete is refused while assigned, then hides the application and keeps the audit trail", async () => {
    const { e } = await newDevice(2);
    const app = await newApp();
    const pkg = await newPackage(app);
    const asg = (await assign(pkg.id, { targetType: "employee", targetId: e.id })).json;
    const refused = await A("DELETE", `/admin/applications/${app.id}`);
    assert.equal(refused.status, 409);
    assert.equal(refused.json.error.code, "application_assigned");
    assert.equal((await A("DELETE", `/admin/package-assignments/${asg.id}`)).status, 204);
    assert.equal((await A("DELETE", `/admin/applications/${app.id}`)).status, 204);
    assert.equal((await A("GET", `/admin/applications/${app.id}`)).status, 404);
    assert.ok(!(await A("GET", "/admin/applications")).json.items.some((x) => x.id === app.id));
    assert.ok((await A("GET", "/admin/audit?action=application.delete")).json.items.some((x) => x.target_id === app.id));
    assert.ok(ctx.app.db.prepare("SELECT deleted_at FROM applications WHERE id = ?").get(app.id).deleted_at, "row kept");
  });
});

describe("availability rules", () => {
  test("department and platform rules narrow what is offered; clearing all restrictions offers it again", async () => {
    const dep = (await A("POST", "/admin/departments", { body: { name: `Avail Dept ${++n} (TEST DATA)` } })).json;
    const other = (await A("POST", "/admin/departments", { body: { name: `Avail Other ${++n} (TEST DATA)` } })).json;
    const { e, d } = await newDevice(3);
    await A("PATCH", `/admin/employees/${e.id}`, { body: { departmentId: dep.id } });
    const app = await newApp();
    const pkg = await newPackage(app);
    await assign(pkg.id, { targetType: "all" });
    assert.ok((await assignedIds(d)).includes(pkg.id));
    const set = (body) => A("PUT", `/admin/applications/${app.id}/availability`, { body });
    assert.equal((await set({ all: false, departments: [other.id], platforms: [] })).status, 200);
    assert.ok(!(await assignedIds(d)).includes(pkg.id), "wrong department");
    await set({ all: false, departments: [dep.id], platforms: ["windows"] });
    assert.ok((await assignedIds(d)).includes(pkg.id), "right department and platform (device reports Windows 11)");
    await set({ all: false, departments: [], platforms: ["linux"] });
    assert.ok(!(await assignedIds(d)).includes(pkg.id), "wrong platform");
    const portal = (await ctx.api("GET", `/portal/catalog?deviceId=${d.id}`, { token: empToken(e.keycloakUserId, e.email) })).json;
    assert.ok(!portal.items.some((i) => i.packageId === pkg.id), "portal honours the rules too");
    await set({ all: true, departments: [], platforms: [] });
    assert.ok((await assignedIds(d)).includes(pkg.id));
    assert.equal((await set({ platforms: ["amiga"] })).status, 422);
    assert.equal((await set({ departments: ["nope"] })).status, 404);
    assert.equal((await A("GET", `/admin/applications/${app.id}`)).json.availability.all, true);
  });
});

describe("assignment by operating system", () => {
  test("a package assigned to os=windows reaches a Windows device only; invalid os values are refused", async () => {
    const { d } = await newDevice(4);
    const app = await newApp();
    const win = await newPackage(app, "1.0.0");
    const app2 = await newApp();
    const lin = await newPackage(app2, "1.0.0");
    assert.equal((await assign(win.id, { targetType: "os", targetId: "windows", required: true })).status, 201);
    assert.equal((await assign(lin.id, { targetType: "os", targetId: "linux" })).status, 201);
    const ids = await assignedIds(d);
    assert.ok(ids.includes(win.id) && !ids.includes(lin.id));
    assert.equal((await assign(win.id, { targetType: "os", targetId: "amiga" })).status, 422);
    assert.equal((await assign(win.id, { targetType: "os", targetId: "windows" })).status, 409, "duplicate");
  });

  test("a policy targeted at os=windows is part of a Windows device's signed bundle", async () => {
    const { d } = await newDevice(5);
    await A("POST", "/admin/policies", { body: { name: "os-windows-policy", document: { type: "securityBaseline", name: "OS", mode: "enforce", settings: { firewall: true } } } });
    await A("POST", "/admin/policies", { body: { name: "os-linux-policy", document: { type: "securityBaseline", name: "OSL", mode: "enforce", settings: { firewall: true } } } });
    assert.equal((await A("POST", "/admin/policy-assignments", { body: { policyName: "os-windows-policy", targetType: "os", targetId: "windows" } })).status, 201);
    assert.equal((await A("POST", "/admin/policy-assignments", { body: { policyName: "os-linux-policy", targetType: "os", targetId: "linux" } })).status, 201);
    assert.equal((await A("POST", "/admin/policy-assignments", { body: { policyName: "os-linux-policy", targetType: "os", targetId: "beos" } })).status, 422);
    const names = (await agentCall(ctx, d, "GET", "/agent/policy")).json.policies.meta.sources.map((s) => s.name);
    assert.ok(names.includes("os-windows-policy") && !names.includes("os-linux-policy"));
  });
});

describe("per-package staged rollouts and install summary", () => {
  test("percentage rollout offers the package to devices below the percentage only; advance widens it", async () => {
    const x = await newDevice(6), y = await newDevice(7);
    const app = await newApp();
    const pkg = await newPackage(app);
    await assign(pkg.id, { targetType: "all", required: true });
    const [lo, hi] = [x, y].sort((a, b) => deviceBucket(pkg.id, a.d.id) - deviceBucket(pkg.id, b.d.id));
    const bl = deviceBucket(pkg.id, lo.d.id), bh = deviceBucket(pkg.id, hi.d.id);
    assert.ok(bl < bh, "distinct buckets");
    const mid = (bl + bh) / 2;
    assert.ok(mid > bl && mid <= bh);
    const started = await A("POST", `/admin/packages/${pkg.id}/rollout`, { body: { strategy: { type: "percentage", percent: mid } } });
    assert.equal(started.status, 201, started.text);
    assert.equal(started.json.state, "active");
    assert.ok((await assignedIds(lo.d)).includes(pkg.id));
    assert.ok(!(await assignedIds(hi.d)).includes(pkg.id), "outside the percentage");
    assert.equal((await A("POST", `/admin/packages/${pkg.id}/rollout`, { body: {} })).json.error.code, "rollout_exists");
    // pause stops new devices but the device that already installed keeps it (no uninstall)
    await agentCall(ctx, lo.d, "POST", "/agent/install-status", { packageId: pkg.id, version: "1.0.0", status: "installed" });
    assert.equal((await A("POST", `/admin/packages/${pkg.id}/rollout/control`, { body: { action: "pause" } })).json.state, "paused");
    assert.ok((await assignedIds(lo.d)).includes(pkg.id), "installed device keeps it while paused");
    assert.ok(!(await assignedIds(hi.d)).includes(pkg.id));
    await A("POST", `/admin/packages/${pkg.id}/rollout/control`, { body: { action: "resume" } });
    assert.equal((await A("POST", `/admin/packages/${pkg.id}/rollout/control`, { body: { action: "advance", percent: 100 } })).json.strategy.percent, 100);
    assert.ok((await assignedIds(hi.d)).includes(pkg.id));
    // install summary from agent reports
    await agentCall(ctx, hi.d, "POST", "/agent/install-status", { packageId: pkg.id, version: "1.0.0", status: "failed" });
    const detail = (await A("GET", `/admin/packages/${pkg.id}`)).json;
    assert.equal(detail.installSummary.installed, 1);
    assert.equal(detail.installSummary.failed, 1);
    assert.ok(detail.installSummary.targeted >= 2);
    assert.equal(detail.rollout.install.installed, 1);
    assert.ok((await A("GET", "/admin/package-rollouts")).json.items.some((r) => r.packageId === pkg.id));
    const listed = (await A("GET", "/admin/packages")).json.items.find((p) => p.id === pkg.id);
    assert.equal(listed.installSummary.failed, 1);
  });

  test("failures past the threshold auto-halt the rollout (audited); a rollout needs a verified package", async () => {
    const app = await newApp();
    const pkg = await newPackage(app);
    await assign(pkg.id, { targetType: "all", required: true });
    await A("POST", `/admin/packages/${pkg.id}/rollout`, { body: { strategy: { type: "percentage", percent: 100 }, failureThreshold: { maxFailures: 2, minSamples: 99 } } });
    for (const i of [1, 2]) {
      const { d } = await newDevice(10 + i);
      await agentCall(ctx, d, "POST", "/agent/install-status", { packageId: pkg.id, version: "1.0.0", status: "failed" });
    }
    assert.equal((await A("GET", `/admin/packages/${pkg.id}/rollout`)).json.state, "halted");
    assert.ok((await A("GET", "/admin/audit?action=package_rollout.auto_halted")).json.items.some((a) => a.target_id === pkg.id));
    const unverified = (await A("POST", "/admin/packages", { body: { applicationId: app.id, version: "2.0.0", file: "b.msi", installerType: "msi", sha256: sha("b"), size: 1, detection: { type: "registry", key: "HKLM\\X" } } })).json;
    assert.equal((await A("POST", `/admin/packages/${unverified.id}/rollout`, { body: {} })).json.error.code, "package_not_verified");
    const help = kc.mint({ sub: "h", roles: ["config-helpdesk"], azp: "config-admin" });
    assert.equal((await A("POST", `/admin/packages/${pkg.id}/rollout/control`, { token: help, body: { action: "resume" } })).status, 403);
  });

  test("rollback withdraws the package and offers the previous package of the same application instead", async () => {
    const { d } = await newDevice(20);
    const app = await newApp();
    const v1 = await newPackage(app, "1.0.0");
    const v2 = await newPackage(app, "2.0.0");
    await assign(v1.id, { targetType: "all" });
    await assign(v2.id, { targetType: "all", required: true });
    const other = await newPackage(await newApp(), "1.0.0");
    assert.equal((await A("POST", `/admin/packages/${v2.id}/rollout`, { body: { strategy: { type: "percentage", percent: 100 }, previousPackageId: other.id } })).json.error.code, "previous_package_mismatch");
    await A("POST", `/admin/packages/${v2.id}/rollout`, { body: { strategy: { type: "percentage", percent: 100 }, previousPackageId: v1.id } });
    assert.ok((await assignedIds(d)).includes(v2.id));
    const rb = await A("POST", `/admin/packages/${v2.id}/rollout/control`, { body: { action: "rollback", reason: "TEST bad build" } });
    assert.equal(rb.json.state, "rolled-back");
    const ids = await assignedIds(d);
    assert.ok(!ids.includes(v2.id) && ids.includes(v1.id));
    assert.equal((await A("POST", `/admin/packages/${v2.id}/rollout/control`, { body: { action: "advance" } })).json.error.code, "invalid_rollout_action");
  });

  test("rollback without a previous package simply withdraws the package", async () => {
    const { d } = await newDevice(30);
    const pkg = await newPackage(await newApp());
    await assign(pkg.id, { targetType: "all", required: true });
    await A("POST", `/admin/packages/${pkg.id}/rollout`, { body: { strategy: { type: "percentage", percent: 100 } } });
    assert.ok((await assignedIds(d)).includes(pkg.id));
    assert.equal((await A("POST", `/admin/packages/${pkg.id}/rollout/control`, { body: { action: "rollback", reason: "TEST" } })).json.state, "rolled-back");
    assert.ok(!(await assignedIds(d)).includes(pkg.id));
  });
});
