// Contract adapter: the backend's OpenAPI contract (platform/contracts/openapi.v1.json) is the source of truth; the admin
// views keep a small view model. This maps both ways, and is a no-op for fields that are already in the view shape
// (so the TEMPORARY / TEST DATA mock keeps working). Covered by test/web/real-backend.test.mjs against the real server.

const EMP = /^\/admin\/employees(\/[^/]+)?$/;
const DEV = /^\/admin\/devices(\/[^/]+)?$/;

export function adaptRequest(method, path, query, body) {
  let m = method, q = query, b = body;
  if (EMP.test(path) && b && typeof b === "object" && !Array.isArray(b) && (m === "POST" || m === "PUT" || m === "PATCH")) {
    const { name, title, ...rest } = b;
    void title; // the platform has no job-title field; role labels are assignments
    b = { ...rest, ...(name !== undefined && rest.displayName === undefined ? { displayName: name } : {}) };
    if (m === "PUT") m = "PATCH";
  }
  if (DEV.test(path) && q?.status === "pending") q = { ...q, status: "pending_approval" };
  if (DEV.test(path) && q?.compliance) { const { compliance, ...r } = q; void compliance; q = r; } // computed from the latest report; filtered client side by the view
  return { method: m, query: q, body: b };
}

function employee(e) {
  if (!e || typeof e !== "object") return e;
  return { ...e, name: e.name ?? e.displayName };
}

function device(d) {
  if (!d || typeof d !== "object") return d;
  const status = d.status === "pending_approval" ? "pending" : d.status;
  return {
    ...d, status,
    name: d.name ?? d.hostname,
    os: d.os ?? d.osName,
    ownerId: d.ownerId ?? d.employeeId,
    ownerName: d.ownerName ?? d.employeeName ?? d.ownerEmail ?? "",
    compliance: d.compliance ?? d.health?.compliance ?? "unknown",
    complianceIssues: d.complianceIssues ?? (d.compliance && typeof d.compliance === "object" ? (d.compliance.checks ?? []).filter((c) => c.status !== "pass").map((c) => ({ code: c.id, message: c.detail ?? c.id })) : []),
    lastCheckInAt: d.lastCheckInAt ?? d.lastSeenAt ?? d.health?.lastCheckIn ?? null,
  };
}

export function adaptResponse(path, data) {
  if (!data || typeof data !== "object") return data;
  const map = (fn) => (Array.isArray(data.items) ? { ...data, items: data.items.map(fn) } : Array.isArray(data) ? data.map(fn) : fn(data));
  if (EMP.test(path)) return map(employee);
  if (DEV.test(path)) {
    const out = map(device);
    // detail: backend `compliance` is an object {overall, checks}; flatten for the view
    if (!Array.isArray(data.items) && !Array.isArray(data) && data.compliance && typeof data.compliance === "object") {
      out.complianceIssues = (data.compliance.checks ?? []).filter((c) => !["pass", "passed", "ok"].includes(c.status)).map((c) => ({ code: c.id, message: c.detail ?? c.id }));
      out.compliance = data.compliance.overall ?? "unknown";
    }
    return out;
  }
  return data;
}
