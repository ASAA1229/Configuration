// Contract adapter: the backend's OpenAPI contract (platform/contracts/openapi.v1.json) is the source of truth; the admin
// views keep a small view model. This maps both ways, and is a no-op for fields that are already in the view shape
// (so the TEMPORARY / TEST DATA mock keeps working). Covered by test/web/real-backend.test.mjs against the real server.
//
// Areas: employees (+department names, devices, direct assignments), devices, applications, packages, policies (the
// backend addresses policies by name and versions by number), rollouts (= agent releases) and assignment routes.
// Capabilities the backend does not have (application lifecycle and availability rules, per-package rollouts, the "os"
// assignment target) answer a clear 501 NOT_YET_AVAILABLE instead of pretending.

import { ApiError } from "./api.mjs";

const EMP = /^\/admin\/employees(\/[^/]+)?$/;
const EMP_ASSIGN = /^\/admin\/employees\/([^/]+)\/assignments(?:\/([^/]+))?$/;
const DEV = /^\/admin\/devices(\/[^/]+)?$/;
const APP = /^\/admin\/applications(\/[^/]+)?$/;
const APP_UNSUPPORTED = /^\/admin\/applications\/[^/]+\/(lifecycle|availability)$/;
const PKG = /^\/admin\/packages(\/[^/]+)?(\/(?:content|revoke|assign))?$/;
const POL = /^\/admin\/policies(\/[^/]+)?$/;
const POL_SUB = /^\/admin\/policies\/([^/]+)\/(versions|rollback|diff|conflicts|assign)$/;
const ROLL = /^\/admin\/rollouts(?:\/([^/]+)(?:\/(pause|resume|rollback))?)?$/;

const notAvailable = (what) => new ApiError({ status: 501, code: "not_yet_available", message: `${what} is not supported by the backend yet (NOT_YET_AVAILABLE).` });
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
  if (DEV.test(p) && q?.compliance) { const { compliance, ...r } = q; void compliance; q = r; }

  if (APP.test(p) && isObj(b) && ["POST", "PUT", "PATCH"].includes(m)) {
    const { vendor, lifecycle, ...rest } = b; void lifecycle;
    b = { ...rest, ...(vendor !== undefined && rest.publisher === undefined ? { publisher: vendor } : {}) };
    if (m === "PUT") m = "PATCH";
  }
  if (APP.test(p) && q?.lifecycle !== undefined) { const { lifecycle, ...r } = q; void lifecycle; q = r; }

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
    if (b.target.type === "os") throw notAvailable("Assigning by operating system");
    b = { targetType: b.target.type, ...(b.target.id && b.target.id !== "*" ? { targetId: b.target.id } : {}), required: true };
  }
  if (pk && !pk[1] && q?.signatureStatus !== undefined) {
    const { signatureStatus, ...r } = q;
    q = { ...r, ...(signatureStatus ? { status: { verified: "verified", pending: "awaiting_upload", invalid: "rejected", revoked: "revoked" }[signatureStatus] } : {}) };
    if (!q.status) delete q.status;
  }

  if (POL.test(p) || POL_SUB.test(p)) {
    if (p === "/admin/policies" && m === "POST" && isObj(b) && "content" in b) { const { content, ...r } = b; b = { ...r, document: content }; }
    if (p === "/admin/policies/validate" && isObj(b) && "content" in b) { b = { document: b.content }; }
    const sub = POL_SUB.exec(p);
    if (sub?.[2] === "versions" && m === "POST" && isObj(b) && "content" in b) { const { content, ...r } = b; b = { ...r, document: content }; }
    if (sub?.[2] === "rollback" && isObj(b) && b.versionId !== undefined) b = { toVersion: Number(b.versionId), reason: b.reason ?? "Rollback from admin console" };
  }

  const ro = ROLL.exec(p);
  if (ro) {
    if (!ro[1]) p = "/admin/agent-releases";
    else if (!ro[2]) p = `/admin/agent-releases/${ro[1]}`;
    else { p = `/admin/agent-releases/${ro[1]}/rollout`; b = { action: ro[2], ...(ro[2] === "rollback" ? { reason: "Rolled back from admin console" } : {}) }; }
    if (q) { const { status, q: _q, ...r } = q; void status; void _q; q = r; }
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
  return { ...a, vendor: a.vendor ?? a.publisher ?? "", category: a.category ?? "General", description: a.description ?? "", versions, lifecycle: a.lifecycle ?? (versions.length ? "published" : "draft"), platforms: a.platforms ?? ["windows"], availability: a.availability ?? { all: false, departments: [], platforms: ["windows"] } };
}

const PKG_STATUS = { verified: "verified", awaiting_upload: "pending", rejected: "invalid", revoked: "revoked" };
function pkg(p, depNames) {
  if (!p || typeof p !== "object") return p;
  if (p.signatureStatus && p.fileName) return p; // already a view model (mock)
  return {
    ...p,
    name: `${p.application ?? "Package"} ${p.version ?? ""}`.trim(), applicationName: p.application, fileName: p.file,
    sizeBytes: p.size ?? p.declaredSize ?? 0, sha256: p.sha256 ?? p.declaredSha256, signatureStatus: PKG_STATUS[p.status] ?? p.status, signer: p.expectedPublisher ?? null,
    contentReceived: p.status === "verified", installStatus: p.installStatus ?? { installed: 0, pending: 0, failed: 0 },
    assignments: (p.assignments ?? []).map((a) => ({ id: a.id, type: a.targetType, targetId: a.targetId, required: a.required, label: targetText(a.targetType, a.targetId, depNames) })),
  };
}
const targetText = (type, id, depNames) => (type === "all" ? "All devices" : type === "department" ? depNames?.get(id) ?? `department: ${id}` : `${type}: ${id}`);

const policyVersion = (v) => ({ ...v, id: String(v.version), number: v.version, content: v.document, createdBy: v.createdBy ?? "" });
function policyAssign(a, depNames) { return { id: a.id, type: a.targetType, targetId: a.targetId, label: targetText(a.targetType, a.targetId, depNames), policyName: a.policyName }; }

const ROLL_STATE = { active: "running", paused: "paused", completed: "completed", "rolled-back": "rolled_back", rolled_back: "rolled_back", halted: "paused" };
function release(r) {
  const results = Object.values(r.rollout?.results ?? {});
  const succeeded = results.filter((x) => x.status === "success").length, failed = results.filter((x) => x.status === "failure").length;
  const state = r.rollout?.state ?? "active";
  return {
    id: r.version, name: `Agent ${r.version}`, applicationName: "Configuration agent", version: r.version, status: ROLL_STATE[state] ?? state, rawState: state, releaseStatus: r.status,
    startedAt: r.createdAt, total: Math.max(results.length, 1), succeeded, failed, pending: Math.max(results.length - succeeded - failed, 0), stage: r.rollout?.strategy?.stage ?? null,
  };
}

// ---------------------------------------------------------------- supporting lookups (raw backend calls)
async function lookups(ctx) {
  // Always fresh: departments change rarely but a stale name next to a just-created department is worse than one extra GET.
  const r = await ctx.call("GET", "/admin/departments", { query: { pageSize: 200 } });
  return new Map((r?.items ?? []).map((d) => [d.id, d.name]));
}

async function employeeAssignments(ctx, empId) {
  const dep = await lookups(ctx);
  const out = [];
  const roles = await ctx.call("GET", "/admin/assignments", { query: { employeeId: empId } });
  for (const a of roles?.items ?? []) if (!a.employeeId || a.employeeId === empId) out.push({ id: `asg:${a.id}`, type: a.kind, name: a.value });
  const pa = await ctx.call("GET", "/admin/policy-assignments", { query: { pageSize: 500 } });
  for (const a of pa?.items ?? []) if (a.targetType === "employee" && a.targetId === empId) out.push({ id: `pol:${a.id}`, type: "policy", name: a.policyName });
  const pk = await ctx.call("GET", "/admin/packages", { query: { pageSize: 200 } });
  for (const p of pk?.items ?? []) {
    if (p.revokedAt) continue;
    const d = await ctx.call("GET", `/admin/packages/${enc(p.id)}`);
    for (const a of d?.assignments ?? []) if (a.targetType === "employee" && a.targetId === empId) out.push({ id: `pkg:${a.id}`, type: "application", name: `${p.application} ${p.version}` });
  }
  void dep;
  return out;
}

// Requests that need more than one backend call. Returns { handled: true, value } or { handled: false }.
export async function intercept(method, path, query, body, ctx) {
  if (APP_UNSUPPORTED.test(path)) throw notAvailable("Application lifecycle and availability rules");
  if (/^\/admin\/applications\/[^/]+$/.test(path) && method === "DELETE") throw notAvailable("Deleting applications");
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
    if (t?.type === "os") throw notAvailable("Assigning by operating system");
    await ctx.call("POST", "/admin/policy-assignments", { body: { policyName: decodeURIComponent(ps[1]), targetType: t?.type, ...(t?.id && t.id !== "*" ? { targetId: t.id } : {}) } });
    return { handled: true, value: await ctx.get(`/admin/policies/${ps[1]}`) };
  }
  return { handled: false };
}

// ---------------------------------------------------------------- response mapping
export async function adaptResponse(path, data, ctx, query) {
  if (!data || typeof data !== "object") return data;
  const many = Array.isArray(data.items) ? (fn) => ({ ...data, items: data.items.map(fn) }) : null;
  const map = (fn) => (many ? many(fn) : fn(data));

  const needs = (re) => ctx && re.test(JSON.stringify(data));
  if (EMP.test(path)) {
    const dep = needs(/"departmentId":"/) ? await lookups(ctx) : null;
    const out = map((e) => employee(e, dep));
    if (!many && EMP.exec(path)[1] && ctx) {
      const id = data.id;
      out.assignments = await employeeAssignments(ctx, id);
      const devs = await ctx.call("GET", "/admin/devices", { query: { employeeId: id, pageSize: 100 } });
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
    const dep = needs(/"targetType":"department"/) ? await lookups(ctx) : null;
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
    const pa = ctx ? (await ctx.call("GET", "/admin/policy-assignments", { query: { pageSize: 500 } }))?.items ?? [] : [];
    const dep = pa.some((a) => a.targetType === "department") ? await lookups(ctx) : null;
    const assignmentsOf = (name) => pa.filter((a) => a.policyName === name).map((a) => policyAssign(a, dep));
    if (many) return many((p) => ({ ...p, id: p.name, activeVersionId: String(p.activeVersion), versionCount: typeof p.versions === "number" ? p.versions : (p.versions ?? []).length, versions: [], assignments: assignmentsOf(p.name), description: p.description ?? "" }));
    if (data.activeVersion !== undefined && Array.isArray(data.versions)) {
      return { ...data, id: data.name, description: data.versions.at(-1)?.description ?? "", activeVersionId: String(data.activeVersion), versions: data.versions.map(policyVersion).sort((a, b) => b.number - a.number), versionCount: data.versions.length, assignments: assignmentsOf(data.name) };
    }
    if (data.version !== undefined && data.document) return { ...policyVersion(data), id: data.name, activeVersionId: String(data.version) }; // POST /admin/policies
    return data;
  }

  // rollouts = agent releases (path here is the view's original path)
  const ro = ROLL.exec(path);
  if (ro) {
    const rows = many ? many(release) : release(data);
    if (many && query?.status) rows.items = rows.items.filter((r) => r.status === query.status);
    return rows;
  }
  return data;
}
