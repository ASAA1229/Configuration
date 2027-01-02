// Contract adapter: the backend's OpenAPI contract (platform/contracts/openapi.v1.json) is the source of truth; the admin
// views keep a small view model. This maps both ways, and is a no-op for fields that are already in the view shape
// (so the TEMPORARY / TEST DATA mock keeps working). Covered by test/web/real-backend.test.mjs against the real server.
//
// Areas: employees (+department names, devices, direct assignments), devices, applications, packages, policies (the
// backend addresses policies by name and versions by number), rollouts (= agent releases) and assignment routes.
// Application lifecycle, availability rules, soft delete, the "os" assignment target and per-package rollouts are real backend
// features (migration 003); rollouts in the view are agent releases, package rollouts (ids "pkg:<packageId>")
// and policy rollouts (ids "pol:<policy>@<version>").

import { ApiError } from "./api.mjs";
import { fmtDuration } from "./dom.mjs";
import { ringLabel } from "./wording.mjs";

const EMP = /^\/admin\/employees(\/[^/]+)?$/;
const EMP_ASSIGN = /^\/admin\/employees\/([^/]+)\/assignments(?:\/([^/]+))?$/;
const DEV = /^\/admin\/devices(\/[^/]+)?$/;
const APP = /^\/admin\/applications(\/[^/]+)?$/;
const PKG = /^\/admin\/packages(\/[^/]+)?(\/(?:content|revoke|assign))?$/;
const POL = /^\/admin\/policies(\/[^/]+)?$/;
const POL_SUB = /^\/admin\/policies\/([^/]+)\/(versions|rollback|diff|conflicts|assign)$/;
const ROLL = /^\/admin\/rollouts(?:\/([^/]+)(?:\/(pause|resume|rollback|advance))?)?$/;

const enc = encodeURIComponent;

// ---------------------------------------------------------------- request mapping
export function adaptRequest(method, path, query, body) {
  let m = method, p = path, q = query, b = body;
  const isObj = (x) => x && typeof x === "object" && !Array.isArray(x);

  if (EMP.test(p) && isObj(b) && ["POST", "PUT", "PATCH"].includes(m)) {
    const { name, title, ...rest } = b; void title; // no job-title field; role labels are assignments
    b = { ...rest, ...(name !== undefined && rest.displayName === undefined ? { displayName: name } : {}) };
    if (m === "PUT") m = "PATCH";
  }
  if (DEV.test(p) && q?.status === "pending") q = { ...q, status: "pending_approval" };

  if (APP.test(p) && isObj(b) && ["POST", "PUT", "PATCH"].includes(m)) {
    const { vendor, lifecycle, ...rest } = b;
    // The console says "Create (as draft)": new applications start as drafts; lifecycle changes use the lifecycle route.
    b = { ...rest, ...(vendor !== undefined && rest.publisher === undefined ? { publisher: vendor } : {}), ...(m === "POST" && !/^\/admin\/applications\/[^/]+/.test(p) ? { lifecycle: lifecycle ?? "draft" } : {}) };
    if (m === "PUT") m = "PATCH";
  }
  if (p === "/admin/audit" && q) { const { actor, action, ...r } = q; q = { ...r, actorContains: actor, actionPrefix: action }; }

  const pk = PKG.exec(p);
  if (pk && m === "POST" && !pk[1] && isObj(b) && (b.fileName || b.sizeBytes)) {
    const { fileName, sizeBytes, detectionKey, detection, ...rest } = b;
    const file = fileName ?? rest.file;
    const installerType = rest.installerType ?? ((/\.(msi|exe|msix|zip)$/i.exec(file ?? "")?.[1] ?? "").toLowerCase() || undefined);
    const key = typeof detectionKey === "string" ? detectionKey.trim() : "";
    const det = detection ?? (/^\{[0-9A-Fa-f-]{36}\}$/.test(key) ? { type: "product-code", productCode: key } : key ? { type: "registry", key } : undefined);
    b = { ...rest, file, size: sizeBytes ?? rest.size, installerType, ...(det ? { detection: det } : {}) };
  }
  if (pk && pk[2] === "/assign" && m === "POST" && isObj(b?.target)) {
    b = { targetType: b.target.type, ...(b.target.id && b.target.id !== "*" ? { targetId: b.target.id } : {}), required: true };
  }
  if (pk && !pk[1] && q?.signatureStatus !== undefined) {
    const { signatureStatus, ...r } = q;
    q = { ...r, ...(signatureStatus ? { status: { verified: "verified", pending: "awaiting_upload", invalid: "rejected", revoked: "revoked" }[signatureStatus] } : {}) };
    if (!q.status) delete q.status;
  }

  if (POL.test(p) || POL_SUB.test(p)) {
    if (p === "/admin/policies" && m === "POST" && isObj(b) && "content" in b) {
      const { content, description, ...r } = b;
      b = { ...r, document: description && isObj(content) && content.description === undefined ? { ...content, description } : content };
    }
    if (p === "/admin/policies/validate" && isObj(b) && "content" in b) { b = { document: b.content }; }
    const sub = POL_SUB.exec(p);
    if (sub?.[2] === "versions" && m === "POST" && isObj(b) && "content" in b) { const { content, ...r } = b; b = { ...r, document: content }; }
    if (sub?.[2] === "rollback" && isObj(b) && b.versionId !== undefined) b = { toVersion: Number(b.versionId), reason: b.reason ?? "Rollback from admin console" };
  }

  return { method: m, path: p, query: q, body: b };
}

// ---------------------------------------------------------------- view models
const employee = (e, deptName) => (e && typeof e === "object" ? { ...e, name: e.name ?? e.displayName, department: e.department ?? (e.departmentId ? deptName?.get(e.departmentId) ?? null : null) } : e);

function device(d) {
  if (!d || typeof d !== "object") return d;
  const status = d.status === "pending_approval" ? "pending" : d.status;
  return {
    ...d, status,
    name: d.name ?? d.hostname, os: d.os ?? d.osName, ownerId: d.ownerId ?? d.employeeId, ownerName: d.ownerName ?? d.employeeName ?? d.ownerEmail ?? "",
    compliance: typeof d.compliance === "string" ? d.compliance : d.health?.compliance ?? d.compliance?.overall ?? "unknown",
    complianceIssues: d.complianceIssues ?? (d.compliance && typeof d.compliance === "object" ? (d.compliance.checks ?? []).filter((c) => !["pass", "passed", "ok"].includes(c.status)).map((c) => ({ code: c.id, message: c.detail ?? c.id })) : []),
    lastCheckInAt: d.lastCheckInAt ?? d.lastSeenAt ?? d.health?.lastCheckIn ?? null,
  };
}

function application(a) {
  if (!a || typeof a !== "object") return a;
  const versions = (a.versions ?? []).map((v) => ({ ...v, status: v.status ?? "published", releasedAt: v.releasedAt ?? v.createdAt, packageId: v.packageId ?? null }));
  return { ...a, vendor: a.vendor ?? a.publisher ?? "", category: a.category ?? "General", description: a.description ?? "", versions, lifecycle: a.lifecycle ?? (versions.length ? "published" : "draft"), platforms: a.platforms ?? ["windows", "macos", "linux"], availability: a.availability ?? { all: true, departments: [], platforms: ["windows", "macos", "linux"] } };
}

const PKG_STATUS = { verified: "verified", awaiting_upload: "pending", rejected: "invalid", revoked: "revoked" };
function pkg(p, depNames) {
  if (!p || typeof p !== "object") return p;
  if (p.signatureStatus && p.fileName) return p; // already a view model (mock)
  return {
    ...p,
    name: `${p.application ?? "Package"} ${p.version ?? ""}`.trim(), applicationName: p.application, fileName: p.file,
    sizeBytes: p.size ?? p.declaredSize ?? 0, sha256: p.sha256 ?? p.declaredSha256, signatureStatus: PKG_STATUS[p.status] ?? p.status, signer: p.expectedPublisher ?? null,
    contentReceived: p.status === "verified", installStatus: p.installStatus ?? (p.installSummary ? { installed: p.installSummary.installed, pending: p.installSummary.pending, failed: p.installSummary.failed } : { installed: 0, pending: 0, failed: 0 }),
    assignments: (p.assignments ?? []).map((a) => ({ id: a.id, type: a.targetType, targetId: a.targetId, required: a.required, label: a.targetName && a.targetType !== "department" ? `${a.targetType}: ${a.targetName}` : targetText(a.targetType, a.targetId, depNames) })),
  };
}
const targetText = (type, id, depNames) => (type === "all" ? "All devices" : type === "department" ? depNames?.get(id) ?? `department: ${id}` : `${type}: ${id}`);

const policyVersion = (v) => ({ ...v, id: String(v.version), number: v.version, content: v.document, createdBy: v.createdBy ?? "" });
function policyAssign(a, depNames) { return { id: a.id, type: a.targetType, targetId: a.targetId, label: a.targetName && a.targetType !== "department" ? `${a.targetType}: ${a.targetName}` : targetText(a.targetType, a.targetId, depNames), policyName: a.policyName }; }

const ROLL_STATE = { active: "running", paused: "paused", completed: "completed", "rolled-back": "rolled_back", rolled_back: "rolled_back", halted: "halted" };
function release(r) {
  const results = Object.values(r.rollout?.results ?? {}); // device id -> "success" | "failure"
  const succeeded = results.filter((x) => x === "success").length, failed = results.filter((x) => x === "failure").length;
  const state = r.rollout?.state ?? "active";
  return {
    id: r.version, name: `Agent ${r.version}`, applicationName: "Configuration agent", version: r.version, status: ROLL_STATE[state] ?? state, rawState: state, releaseStatus: r.status,
    strategyType: r.rollout?.strategy?.type ?? null, percent: r.rollout?.strategy?.percent ?? null, startedAt: r.createdAt, total: Math.max(results.length, 1), succeeded, failed, pending: Math.max(results.length - succeeded - failed, 0), stage: r.rollout?.strategy?.stage ?? null,
  };
}
// Per-package rollout (backend /admin/package-rollouts) as a rollout row; progress comes from the agents' install reports.
function packageRollout(r, pkgInfo) {
  const i = r.install ?? { targeted: 0, installed: 0, failed: 0, pending: 0 };
  return {
    id: `pkg:${r.packageId}`, name: `${pkgInfo?.application ?? "Package"} ${r.version}`, applicationName: pkgInfo?.application ?? "Package", version: r.version, status: ROLL_STATE[r.state] ?? r.state, rawState: r.state,
    strategyType: r.strategy?.type ?? null, percent: r.strategy?.percent ?? null, startedAt: r.createdAt, total: i.targeted, succeeded: i.installed, failed: i.failed, pending: i.pending, stage: r.strategy?.type === "percentage" ? `${r.strategy.percent}%` : r.strategy?.stage ?? null, packageId: r.packageId,
  };
}

// Staged rollout of a policy version. "Installed" means: the device received the new version and has no new problem.
function policyRollout(r) {
  const d = r.devices ?? { targeted: 0, delivered: 0, withProblems: 0 };
  return {
    id: `pol:${r.policyName}@${r.version}`, kind: "policy", name: r.policyName, applicationName: "Policy", version: `version ${r.version}`, previousVersion: r.previousVersion, status: ROLL_STATE[r.state] ?? r.state, rawState: r.state, strategyType: r.strategy?.type ?? null, percent: r.strategy?.percent ?? null,
    lastStage: r.strategy?.type === "percentage" ? r.strategy.percent >= 100 : r.strategy?.stage === "all", startedAt: r.createdAt, total: d.targeted, succeeded: d.delivered - d.withProblems, failed: d.withProblems, pending: d.targeted - d.delivered, stage: r.strategy?.type === "percentage" ? `${r.strategy.percent}%` : ringLabel(r.strategy?.stage), rings: d.rings ?? null,
  };
}

// ---------------------------------------------------------------- supporting lookups (raw backend calls)
const DEPARTMENTS = ["/admin/departments", { pageSize: 500 }], POLICY_ASSIGNMENTS = ["/admin/policy-assignments", { pageSize: 500 }];
// Department names by id. The list may be up to 30 seconds old; an id it does not know (added elsewhere) reads it again.
async function lookups(ctx, ids = []) {
  const names = (r) => new Map((r?.items ?? []).map((d) => [d.id, d.name]));
  const known = names(await ctx.lookup(...DEPARTMENTS));
  return ids.every((id) => known.has(id)) ? known : names(await ctx.lookup(...DEPARTMENTS, 0));
}
const departmentIds = (data) => [...JSON.stringify(data).matchAll(/"departmentId":"([^"]+)"|"targetType":"department","targetId":"([^"]+)"/g)].map((m) => m[1] ?? m[2]);

// Starts the extra lists a page needs next to its own request instead of after it.
export function warm(path, ctx) {
  const start = (l, age) => { ctx.lookup(...l, age).catch(() => {}); };
  if (EMP.test(path) || PKG.test(path) || POL.test(path)) start(DEPARTMENTS);
  if (POL.test(path)) start(POLICY_ASSIGNMENTS, 2000);
}

async function employeeAssignments(ctx, empId) {
  const out = [];
  const [roles, pa, pk] = await Promise.all([ctx.call("GET", "/admin/assignments", { query: { employeeId: empId } }), ctx.lookup(...POLICY_ASSIGNMENTS, 2000), ctx.call("GET", "/admin/packages", { query: { pageSize: 500 } })]);
  for (const a of roles?.items ?? []) if (!a.employeeId || a.employeeId === empId) out.push({ id: `asg:${a.id}`, type: a.kind, name: a.value });
  for (const a of pa?.items ?? []) if (a.targetType === "employee" && a.targetId === empId) out.push({ id: `pol:${a.id}`, type: "policy", name: a.policyName });
  for (const p of pk?.items ?? []) { // the list carries each package's assignments
    if (p.revokedAt) continue;
    for (const a of p.assignments ?? []) if (a.targetType === "employee" && a.targetId === empId) out.push({ id: `pkg:${a.id}`, type: "application", name: `${p.application} ${p.version}` });
  }
  return out;
}

async function rolloutCall(method, ro, query, reqBody, ctx) {
  const [, id, verb] = ro;
  const isPkg = id?.startsWith("pkg:");
  if (method === "GET" && !id) {
    const [rel, prs, pk, pol] = await Promise.all([ctx.call("GET", "/admin/agent-releases", { query: { pageSize: 200 } }), ctx.call("GET", "/admin/package-rollouts", { query: { pageSize: 200 } }), ctx.call("GET", "/admin/packages", { query: { pageSize: 500 } }), ctx.call("GET", "/admin/policy-rollouts", { query: { pageSize: 200 } })]);
    const info = new Map((pk?.items ?? []).map((p) => [p.id, p]));
    let rows = [...(rel?.items ?? []).map(release), ...(prs?.items ?? []).map((r) => packageRollout(r, info.get(r.packageId))), ...(pol?.items ?? []).map(policyRollout)];
    if (query?.status) rows = rows.filter((r) => r.status === query.status);
    if (query?.q) rows = rows.filter((r) => `${r.name} ${r.applicationName}`.toLowerCase().includes(String(query.q).toLowerCase()));
    rows.sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
    const size = Number(query?.pageSize) || 20, page = Number(query?.page) || 1;
    return { items: rows.slice((page - 1) * size, page * size), total: rows.length, page, pageSize: size };
  }
  const policy = /^pol:([^@]+)@/.exec(id ?? "")?.[1];
  if (method === "GET" && id) {
    if (policy) return policyRollout(await ctx.call("GET", `/admin/policies/${enc(policy)}/rollout`));
    if (!isPkg) return release(await ctx.call("GET", `/admin/agent-releases/${enc(id)}`));
    const pid = id.slice(4);
    return packageRollout(await ctx.call("GET", `/admin/packages/${enc(pid)}/rollout`), await ctx.call("GET", `/admin/packages/${enc(pid)}`).then((p) => ({ application: p.application })));
  }
  if (method === "POST" && id && verb) {
    const body = { action: verb, ...(verb === "advance" && reqBody?.percent !== undefined ? { percent: reqBody.percent } : {}), ...(verb === "rollback" ? { reason: "Rolled back from admin console" } : {}) };
    if (policy) return policyRollout(await ctx.call("POST", `/admin/policies/${enc(policy)}/rollout/control`, { body }));
    if (!isPkg) return release(await ctx.call("POST", `/admin/agent-releases/${enc(id)}/rollout`, { body }));
    const pid = id.slice(4);
    const r = await ctx.call("POST", `/admin/packages/${enc(pid)}/rollout/control`, { body });
    return packageRollout(r, await ctx.call("GET", `/admin/packages/${enc(pid)}`).then((p) => ({ application: p.application })));
  }
  throw new ApiError({ status: 405, code: "method_not_allowed", message: "Unsupported rollout request." });
}

// ---------------------------------------------------------------- employee portal
const INSTALL_OK = ["installed", "success", "succeeded", "updated"], INSTALL_BAD = ["failed", "failure", "error", "rolled_back"];
const byVersion = (a, b) => a.version.localeCompare(b.version, undefined, { numeric: true });

// The backend's flat list of packages offered to one device, as one card per application (a version id is a package id).
async function portalCatalog(ctx, deviceId) {
  const devices = ((await ctx.call("GET", "/portal/me"))?.devices ?? []).filter((d) => d.status === "approved");
  const wanted = devices.find((d) => d.id === deviceId) ?? devices[0];
  const [cat, hist] = await Promise.all([ctx.call("GET", "/portal/catalog", { query: { deviceId: wanted?.id } }), portalHistory(ctx, devices)]);
  const reason = !wanted ? "You need an approved device." : cat.deviceCompliance === "non_compliant" ? cat.note : null;
  const apps = new Map();
  for (const p of cat.items ?? []) {
    const app = apps.get(p.applicationId) ?? { id: p.applicationId, name: p.name, vendor: p.publisher ?? "", category: p.category ?? "General", description: p.description ?? "", deprecated: Boolean(p.deprecated), versions: [], installedVersionId: null, pendingRequestId: null, blockedReason: p.installable ? null : reason };
    apps.set(p.applicationId, app);
    app.versions.push({ id: p.packageId, version: p.version, compatible: true, reason: null }); // the backend lists only packages for this device's platform
    app.pendingRequestId ??= hist.items.find((r) => r.packageId === p.packageId && r.deviceId === wanted?.id && ["requested", "in_progress"].includes(r.status))?.id ?? null;
  }
  const installed = new Set((cat.items ?? []).filter((p) => INSTALL_OK.includes(p.installStatus)).map((p) => p.packageId));
  for (const app of apps.values()) {
    app.versions.sort(byVersion);
    app.installedVersionId = app.versions.findLast((v) => installed.has(v.id))?.id ?? null;
    app.latestVersionId = app.versions.at(-1).id;
    app.compatible = true;
  }
  return { device: wanted ? { id: wanted.id, name: wanted.name, os: wanted.os } : null, devices, notice: reason, items: [...apps.values()].sort((a, b) => a.name.localeCompare(b.name)) };
}

// Requests and the agents' install reports (newest first) as one list; an approved request takes its progress from the report.
async function portalHistory(ctx, known) {
  const [h, devices] = await Promise.all([ctx.call("GET", "/portal/history"), known ?? ctx.call("GET", "/portal/me").then((m) => m?.devices ?? [])]);
  const deviceName = (id) => devices.find((d) => d.id === id)?.name ?? null;
  const same = (a, b) => a.packageId === b.packageId && a.deviceId === b.deviceId;
  const requests = h?.requests ?? [], installs = h?.installs ?? [];
  const state = (s) => (INSTALL_OK.includes(s) ? "succeeded" : INSTALL_BAD.includes(s) ? "failed" : s === "uninstalled" ? s : "in_progress");
  const items = requests.map((r) => {
    const report = installs.find((i) => same(i, r) && i.reportedAt >= r.createdAt);
    const base = { id: r.id, packageId: r.packageId, deviceId: r.deviceId, applicationName: r.application, version: r.version, action: "install", deviceName: deviceName(r.deviceId), requestedAt: r.createdAt };
    if (r.status !== "approved") return { ...base, status: r.status, message: r.reason };
    return { ...base, status: report ? state(report.status) : "requested", message: report ? report.detail : "Waiting for your device to pick this up." };
  });
  return { items, total: items.length };
}

// Requests that need more than one backend call. Returns { handled: true, value } or { handled: false }.
export async function intercept(method, path, query, body, ctx) {
  const ro = ROLL.exec(path);
  if (ro) return { handled: true, value: await rolloutCall(method, ro, query, body, ctx) };
  if (path === "/portal/catalog" && method === "GET") return { handled: true, value: await portalCatalog(ctx, query?.deviceId) };
  if (path === "/portal/history" && method === "GET") return { handled: true, value: await portalHistory(ctx) };
  const ea = EMP_ASSIGN.exec(path);
  if (ea) {
    const [, empId, aid] = ea;
    if (method === "GET" && !aid) return { handled: true, value: { items: await employeeAssignments(ctx, empId) } };
    if (method === "POST" && !aid) {
      if (body?.type === "policy") await ctx.call("POST", "/admin/policy-assignments", { body: { policyName: body.id, targetType: "employee", targetId: empId } });
      else if (body?.type === "application") {
        const list = await ctx.call("GET", "/admin/packages", { query: { applicationId: body.id, status: "verified", pageSize: 100 } });
        const latest = (list?.items ?? []).filter((p) => !p.revokedAt && p.applicationId === body.id).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))[0];
        if (!latest) throw new ApiError({ status: 409, code: "no_verified_package", message: "This application has no verified package to assign yet. Upload and verify a package first." });
        await ctx.call("POST", `/admin/packages/${enc(latest.id)}/assignments`, { body: { targetType: "employee", targetId: empId, required: false } });
      } else throw new ApiError({ status: 422, code: "invalid_request", message: "Choose an application or a policy to assign." });
      return { handled: true, value: { items: await employeeAssignments(ctx, empId) } };
    }
    if (method === "DELETE" && aid) {
      const [kind, id] = [aid.slice(0, 3), aid.slice(4)];
      const route = kind === "pkg" ? "package-assignments" : kind === "pol" ? "policy-assignments" : "assignments";
      await ctx.call("DELETE", `/admin/${route}/${enc(id)}`);
      return { handled: true, value: null };
    }
  }
  const ps = POL_SUB.exec(path);
  if (ps?.[2] === "assign" && method === "POST") {
    const t = body?.target;
    await ctx.call("POST", "/admin/policy-assignments", { body: { policyName: decodeURIComponent(ps[1]), targetType: t?.type, ...(t?.id && t.id !== "*" ? { targetId: t.id } : {}) } });
    return { handled: true, value: await ctx.get(`/admin/policies/${ps[1]}`) };
  }
  return { handled: false };
}

// ---------------------------------------------------------------- response mapping
// Backend /admin/monitoring/health { status: ok|degraded, database, auditChain, readiness, ... } as the view model
// { status: healthy|degraded, checkedAt, components: [{ name, status: up|down, detail }] } the Monitoring view renders.
export function healthView(d) {
  if (Array.isArray(d?.components)) return d;
  const up = (ok) => (ok ? "up" : "down");
  const rd = d?.readiness ?? {};
  const components = [
    { name: "API", status: "up", detail: d?.uptimeSeconds !== undefined ? `Running for ${fmtDuration(d.uptimeSeconds)}` : null },
    { name: "Database", status: up(d?.database?.ok === true), detail: d?.database?.schemaVersion !== undefined ? `Schema version ${d.database.schemaVersion}` : null },
    { name: "Audit chain", status: up(d?.auditChain?.ok === true), detail: d?.auditChain?.ok === false ? "Verification failed" : null },
  ];
  if (rd.signingKey !== undefined) components.push({ name: "Signing key", status: up(rd.signingKey === "ok"), detail: null });
  if (rd.userAuth !== undefined) components.push({ name: "Identity provider", status: rd.userAuth === "not_configured" ? "down" : "up", detail: rd.userAuth });
  // Scheduled backups: shown only where the server checks them.
  if (d?.backup && d.backup.state !== "not_monitored") components.push({ name: "Backups", status: up(d.backup.ok === true), detail: d.backup.message ?? null });
  // Alerts to another system: shown only where a webhook is set up.
  if (d?.webhook && d.webhook.state !== "off") components.push({ name: "Alerts", status: up(d.webhook.state === "on" && !d.webhook.failed), detail: d.webhook.problem ?? (d.webhook.failed ? `Deliveries that failed: ${d.webhook.failed}` : null) });
  const healthy = d?.status === "ok" && components.every((c) => c.status === "up");
  return { status: healthy ? "healthy" : "degraded", checkedAt: d?.checkedAt ?? null, components, ...(d?.security ? { security: d.security } : {}) };
}

const detailText = (d) => (d && typeof d === "object" ? Object.entries(d).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ") : String(d ?? ""));
const auditRow = (r) => (r.ts === undefined ? r : { id: r.id, at: r.ts, actor: r.actor_name ?? r.actor_id ?? r.actor_type, action: r.action, target: r.target_type ? `${r.target_type} ${r.target_name ?? r.target_id ?? ""}`.trim() : "—", outcome: r.outcome, detail: detailText(r.detail), requestId: r.request_id,
  actorId: r.actor_id, actorType: r.actor_type, actorName: r.actor_name ?? null, targetType: r.target_type, targetId: r.target_id, targetName: r.target_name ?? null, fields: r.detail, ip: r.ip });
const eventRow = (e) => ({ ...e, at: e.at ?? e.occurredAt, message: e.message ?? [e.hostname, detailText(e.data)].filter(Boolean).join(" · ") });

export async function adaptResponse(path, data, ctx, query) {
  if (!data || typeof data !== "object") return data;
  if (path === "/admin/audit" && Array.isArray(data.items)) return { ...data, items: data.items.map(auditRow) };
  if (path === "/admin/monitoring/security-events" && Array.isArray(data.items)) return { ...data, items: data.items.map(eventRow) };
  if (path === "/portal/me" && Array.isArray(data.devices)) {
    return { ...data, devices: data.devices.map((d) => ({ ...device(d), complianceIssues: (d.complianceIssues ?? []).map((i) => ({ ...i, code: i.code ?? i.id })) })) };
  }
  if (path === "/admin/monitoring/health") return healthView(data);
  const many = Array.isArray(data.items) ? (fn) => ({ ...data, items: data.items.map(fn) }) : null;
  const map = (fn) => (many ? many(fn) : fn(data));

  const needs = (re) => ctx && re.test(JSON.stringify(data));
  if (EMP.test(path)) {
    const dep = needs(/"departmentId":"/) ? await lookups(ctx, departmentIds(data)) : null;
    const out = map((e) => employee(e, dep));
    if (!many && EMP.exec(path)[1] && ctx) {
      const id = data.id;
      const [assignments, devs] = await Promise.all([employeeAssignments(ctx, id), ctx.call("GET", "/admin/devices", { query: { employeeId: id, pageSize: 100 } })]);
      out.assignments = assignments;
      out.devices = (devs?.items ?? []).map(device);
    }
    return out;
  }
  if (DEV.test(path)) {
    const out = map(device);
    if (!many && data.compliance && typeof data.compliance === "object") {
      out.complianceIssues = (data.compliance.checks ?? []).filter((c) => !["pass", "passed", "ok"].includes(c.status)).map((c) => ({ code: c.id, message: c.detail ?? c.id }));
      out.compliance = data.compliance.overall ?? "unknown";
    }
    return out;
  }
  if (APP.test(path)) return map(application);

  const pk = PKG.exec(path);
  if (pk) {
    const dep = needs(/"targetType":"department"/) ? await lookups(ctx, departmentIds(data)) : null;
    if (pk[2] === "/assign" && data.packageId) return { assignment: data, rollout: { ...data.rollout, total: undefined } };
    return map((p) => pkg(p, dep));
  }

  if (path === "/admin/policies/validate") return data;
  const ps = POL_SUB.exec(path);
  if (ps) {
    if (ps[2] === "versions" && data.version !== undefined) return policyVersion(data);
    if (ps[2] === "rollback" && data.version !== undefined) return policyVersion(data);
    if (ps[2] === "diff" && Array.isArray(data.changes)) {
      return { ...data, changes: data.changes.map((c) => ({ ...c, type: c.type ?? ({ add: "added", remove: "removed" }[c.op] ?? "changed") })) };
    }
    return data;
  }
  const pm = POL.exec(path);
  if (pm) {
    const pa = ctx ? (await ctx.lookup(...POLICY_ASSIGNMENTS, 2000))?.items ?? [] : [];
    const dep = pa.some((a) => a.targetType === "department") ? await lookups(ctx, departmentIds(pa)) : null;
    const assignmentsOf = (name) => pa.filter((a) => a.policyName === name).map((a) => policyAssign(a, dep));
    if (many) return many((p) => ({ ...p, id: p.name, activeVersionId: String(p.activeVersion), versionCount: typeof p.versions === "number" ? p.versions : (p.versions ?? []).length, versions: [], assignments: assignmentsOf(p.name), description: p.description ?? "" }));
    if (data.activeVersion !== undefined && Array.isArray(data.versions)) {
      return { ...data, id: data.name, description: data.versions.at(-1)?.description ?? "", activeVersionId: String(data.activeVersion), versions: data.versions.map(policyVersion).sort((a, b) => b.number - a.number), versionCount: data.versions.length, assignments: assignmentsOf(data.name) };
    }
    if (data.version !== undefined && data.document) return { ...policyVersion(data), id: data.name, activeVersionId: String(data.version) }; // POST /admin/policies
    return data;
  }

  return data;
}
