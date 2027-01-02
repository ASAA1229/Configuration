// Route table for API v1. Each entry carries the metadata used both at runtime (auth, roles, body mode) and by
// scripts/gen-openapi.mjs to produce platform/contracts/openapi.v1.json, so the contract cannot drift from the code.
//
// auth: "public" | "user" (Keycloak bearer JWT) | "device" (signed, trusted device) | "device-any" (signed device, any status)
// body: "json" (default for POST/PUT/PATCH) | "stream" (raw upload, handler reads the request) | "none"

import { parseLimit, parseOffset } from "./validate.mjs";

export const ADMIN = ["config-admin"];
export const STAFF = ["config-admin", "config-helpdesk"];
const EMPLOYEE = ["employee"];
const ANY_USER = ["config-admin", "config-helpdesk", "employee"];

// Shorthand request-schema builder: { field: "string!" } (the ! marks required) -> JSON schema.
export const obj = (fields) => ({
  type: "object",
  properties: Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, typeof v === "string" ? { type: v.replace("!", "") } : v])),
  required: Object.entries(fields).filter(([, v]) => typeof v === "string" && v.endsWith("!")).map(([k]) => k),
  additionalProperties: true,
});

// Paging: ?limit&offset, or ?page&pageSize (1-based page). Lists answer { items, total }.
const q = (c) => {
  const pageSize = Number.parseInt(c.query.pageSize ?? "", 10);
  const page = Number.parseInt(c.query.page ?? "", 10);
  if (pageSize > 0) {
    const limit = Math.min(pageSize, 500);
    return { limit, offset: page > 1 ? (page - 1) * limit : 0 };
  }
  return { limit: parseLimit(c.query), offset: parseOffset(c.query) };
};
// For small in-memory lists: ?q filters on any string field, then page.
const listOf = (items, c) => {
  const needle = (c.query.q ?? "").toLowerCase();
  const filtered = needle ? items.filter((i) => Object.values(i).some((v) => typeof v === "string" && v.toLowerCase().includes(needle))) : items;
  const { limit, offset } = q(c);
  return { items: filtered.slice(offset, offset + limit), total: filtered.length };
};
const file = (f) => ({ file: f });

export const routes = [];
const route = (method, path, meta, handler) => routes.push({ method, path, body: ["POST", "PUT", "PATCH"].includes(method) ? "json" : "none", ...meta, handler });

// ---- public
route("GET", "/health", { auth: "public", tag: "System", summary: "Liveness probe" }, () => ({ body: { status: "ok" } }));
route("GET", "/ready", { auth: "public", tag: "System", summary: "Readiness probe: 200 when the database answers and the signing key is loaded, otherwise 503" }, (c) => {
  const r = c.svc.readiness();
  return { status: r.ready ? 200 : 503, body: { status: r.ready ? "ready" : "not_ready", checks: r.checks } };
});

// ---- identity of the caller
route("GET", "/me", { auth: "user", roles: ANY_USER, tag: "Me", summary: "Signed-in user, linked employee record and own devices" }, (c) => ({
  body: {
    sub: c.principal.sub, email: c.principal.email, roles: c.principal.roles,
    employee: c.principal.employee ? c.svc.employees.employees.get(c.principal.employee.id) : null,
    devices: c.principal.employee ? c.svc.devices.list({ employeeId: c.principal.employee.id }).items : [],
  },
}));
route("GET", "/me/mfa", { auth: "user", roles: ANY_USER, mfaExempt: true, tag: "MFA", summary: "Own MFA (TOTP) status; step says what this sign-in still has to do: enroll, verify, provider, session or null" }, (c) => ({ body: { ...c.svc.mfa.status(c.principal.mfaOwner), step: c.principal.step, source: c.config.mfaSource, idpAssertsOtp: c.principal.amr.includes("otp") } }));
route("POST", "/me/mfa/enroll", { auth: "user", roles: ANY_USER, mfaExempt: true, tag: "MFA", summary: "Start TOTP enrollment (RFC 6238, Google Authenticator); returns the secret and otpauth URI once" }, (c) => ({ status: 201, body: c.svc.mfa.enroll(c.principal.mfaOwner, c.actor) }));
route("POST", "/me/mfa/confirm", { auth: "user", roles: ANY_USER, mfaExempt: true, tag: "MFA", summary: "Confirm enrollment with a current code; returns one-time recovery codes", req: obj({ code: "string!" }) }, (c) => ({ body: c.svc.mfa.confirm(c.principal.mfaOwner, c.body, c.principal.sid, c.actor) }));
route("POST", "/me/mfa/verify", { auth: "user", roles: ANY_USER, mfaExempt: true, tag: "MFA", summary: "Verify a TOTP code and mark this session MFA-verified (replay-protected, locks after repeated failures)", req: obj({ code: "string!" }) }, (c) => ({ body: c.svc.mfa.verify(c.principal.mfaOwner, c.body, c.principal.sid, c.actor) }));
route("POST", "/me/mfa/recover", { auth: "user", roles: ANY_USER, mfaExempt: true, tag: "MFA", summary: "Lost authenticator: use a one-time recovery code; the old factor is invalidated and re-enrollment is required", req: obj({ recoveryCode: "string!" }) }, (c) => ({ body: c.svc.mfa.recover(c.principal.mfaOwner, c.body, c.principal.sid, c.actor) }));
route("GET", "/me/sessions", { auth: "user", roles: ANY_USER, tag: "Me", summary: "List the user's own sessions (via Keycloak when configured)" }, async (c) => ({ body: await c.svc.employees.sessions.list(c.principal) }));
route("DELETE", "/me/sessions/{id}", { auth: "user", roles: ANY_USER, tag: "Me", summary: "Revoke one of the user's own sessions" }, async (c) => ({ body: await c.svc.employees.sessions.revoke(c.principal, c.params.id, c.actor) }));

// ---- device enrollment and agent
route("POST", "/agent/enroll", { auth: "public", rateLimit: true, tag: "Agent", summary: "Enroll a device with a one-time token; the device stays pending until approved",
  req: obj({ enrollmentToken: "string!", publicKeyPem: "string!", hardware: obj({ serial: "string!", hostname: "string!", osName: "string", osVersion: "string", tpmPresent: "boolean", manufacturer: "string", model: "string" }), agentVersion: "string" }) },
(c) => ({ status: 201, body: c.svc.devices.enroll(c.body, c.actor) }));
route("GET", "/agent/status", { auth: "device-any", tag: "Agent", summary: "Trust status of the calling device (works while pending, revoked, etc.)" }, (c) => ({ body: { deviceId: c.device.id, status: c.device.status, policyRevision: c.svc.policies.revision() } }));
route("GET", "/agent/keys", { auth: "device-any", tag: "Agent", summary: "Signed server key set {current, next{activatesAt}, issuedAt, signature}: the signing key roll-over announcement. Signed by the key active now; an agent only accepts a next key from a key set verified with a key it already trusts" }, (c) => ({ body: c.svc.signingKeys.keySet() }));
route("GET", "/agent/policy", { auth: "device", tag: "Agent", summary: "Signed policy envelope {version, issuedAt, policies, signature}; Ed25519 over canonical JSON of {version, issuedAt, policies}. Pending devices get 409 device_pending_approval; revoked/suspended get 403" }, (c) => ({ body: c.svc.policies.bundleFor(c.device, c.config) }));
route("POST", "/agent/report", { auth: "device", tag: "Agent", summary: "Inventory and compliance report", req: obj({ inventory: "object", compliance: "object", agentVersion: "string" }) }, (c) => ({ body: c.svc.devices.ingestReport(c.device, c.body) }));
route("POST", "/agent/events", { auth: "device", tag: "Agent", summary: "Batch of agent events", req: obj({ events: "array!" }) }, (c) => ({ status: 202, body: c.svc.devices.ingestEvents(c.device, c.body) }));
route("GET", "/agent/packages/assigned", { auth: "device", tag: "Agent", summary: "Verified packages assigned to this device, with signed manifests" }, (c) => ({ body: { items: c.svc.packages.assignedFor(c.device) } }));
route("GET", "/agent/packages/{id}/download", { auth: "device", tag: "Agent", summary: "Artifact bytes; headers X-Package-Sha256, X-Package-Signature (and X-Package-Manifest, base64url JSON)", binary: true }, async (c) => file(await c.svc.packages.downloadFor(c.device, c.params.id, c.actor)));
route("POST", "/agent/install-status", { auth: "device", tag: "Agent", summary: "Report package install status", req: obj({ packageId: "string!", version: "string", status: "string!", detail: "string" }) }, (c) => ({ status: 202, body: c.svc.packages.recordInstallStatus(c.device, c.body, c.actor) }));
route("GET", "/agent/update", { auth: "device", tag: "Agent", summary: "Signed agent update manifest {version,url,sha256,signature,rollout}; 204 when nothing is offered" }, (c) => {
  const m = c.svc.packages.releases.manifestFor(c.device);
  return m ? { body: m } : { status: 204 };
});
route("GET", "/agent/update/{version}/download", { auth: "device", tag: "Agent", summary: "Agent update artifact bytes", binary: true }, async (c) => file(await c.svc.packages.releases.downloadFor(c.device, c.params.version, c.actor)));

// ---- admin: employees, departments, assignments
route("GET", "/admin/employees", { auth: "user", roles: STAFF, tag: "Employees", summary: "List employees" }, (c) => ({ body: c.svc.employees.employees.list({ status: c.query.status, departmentId: c.query.departmentId, q: c.query.q, ...q(c) }) }));
route("POST", "/admin/employees/{id}/onboard", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Onboard a created employee: activate, optional departmentId/role, one-time enrollment token" }, async (c) => ({ body: await c.svc.lifecycle.onboard(c.params.id, c.body, c.actor) }));
route("POST", "/admin/employees/{id}/offboard", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Offboard: deactivate, revoke all devices and sessions, reset MFA", req: obj({ reason: "string" }) }, async (c) => ({ body: await c.svc.lifecycle.offboard(c.params.id, c.body, c.actor) }));
route("POST", "/admin/employees/{id}/mfa/reset", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Emergency/lost-device MFA reset: removes the factor and recovery codes; the employee must re-enroll" }, (c) => { c.svc.employees.employees.getRow(c.params.id); return { body: c.svc.mfa.adminReset(c.params.id, c.actor) }; });
route("GET", "/admin/employees/{id}/mfa", { auth: "user", roles: STAFF, tag: "Employees", summary: "MFA enrollment status of an employee" }, (c) => ({ body: c.svc.mfa.status(c.svc.mfa.employeeOwner(c.svc.employees.employees.getRow(c.params.id))) }));
route("POST", "/admin/employees/{id}/sessions/revoke", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Revoke all sessions of an employee" }, async (c) => ({ body: await c.svc.employees.sessions.revokeAllForEmployee(c.params.id, c.actor) }));
route("POST", "/admin/employees", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Create an employee (status: created)", req: obj({ email: "string!", displayName: "string!", departmentId: "string", keycloakUserId: "string", asaaRef: "string" }) }, (c) => ({ status: 201, body: c.svc.employees.employees.create(c.body, c.actor) }));
route("GET", "/admin/employees/{id}", { auth: "user", roles: STAFF, tag: "Employees", summary: "Employee detail" }, (c) => ({ body: c.svc.employees.employees.get(c.params.id) }));
route("PATCH", "/admin/employees/{id}", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Update an employee", req: obj({ displayName: "string", departmentId: "string", keycloakUserId: "string" }) }, (c) => ({ body: c.svc.employees.employees.update(c.params.id, c.body, c.actor) }));
route("DELETE", "/admin/employees/{id}", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Delete a created or deactivated employee without devices" }, (c) => { c.svc.employees.employees.remove(c.params.id, c.actor); return { status: 204 }; });
for (const verb of ["activate", "suspend", "deactivate"]) {
  route("POST", `/admin/employees/{id}/${verb}`, { auth: "user", roles: ADMIN, tag: "Employees", summary: `Lifecycle: ${verb}. Returns the employee and the identity-provider outcome (applied, queued, failed or not_linked)` }, async (c) => ({ body: await c.svc.employees.employees.transition(c.params.id, verb, c.actor) }));
}
route("GET", "/admin/departments", { auth: "user", roles: STAFF, tag: "Departments", summary: "List departments" }, (c) => ({ body: listOf(c.svc.employees.departments.list(), c) }));
route("POST", "/admin/departments", { auth: "user", roles: ADMIN, tag: "Departments", summary: "Create a department", req: obj({ name: "string!", asaaRef: "string" }) }, (c) => ({ status: 201, body: c.svc.employees.departments.create(c.body, c.actor) }));
route("GET", "/admin/departments/{id}", { auth: "user", roles: STAFF, tag: "Departments", summary: "Department detail" }, (c) => ({ body: c.svc.employees.departments.get(c.params.id) }));
route("PATCH", "/admin/departments/{id}", { auth: "user", roles: ADMIN, tag: "Departments", summary: "Update a department", req: obj({ name: "string", asaaRef: "string" }) }, (c) => ({ body: c.svc.employees.departments.update(c.params.id, c.body, c.actor) }));
route("DELETE", "/admin/departments/{id}", { auth: "user", roles: ADMIN, tag: "Departments", summary: "Delete an empty department" }, (c) => { c.svc.employees.departments.remove(c.params.id, c.actor); return { status: 204 }; });
route("GET", "/admin/assignments", { auth: "user", roles: STAFF, tag: "Employees", summary: "List employee role and department assignments" }, (c) => ({ body: { items: c.svc.employees.assignments.list(c.query.employeeId) } }));
route("POST", "/admin/assignments", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Assign a role label or secondary department to an employee", req: obj({ employeeId: "string!", kind: "string!", value: "string!" }) }, (c) => ({ status: 201, body: c.svc.employees.assignments.create(c.body, c.actor) }));
route("DELETE", "/admin/assignments/{id}", { auth: "user", roles: ADMIN, tag: "Employees", summary: "Remove an assignment" }, (c) => { c.svc.employees.assignments.remove(c.params.id, c.actor); return { status: 204 }; });

// ---- admin: devices and enrollment
route("POST", "/admin/enrollment-tokens", { auth: "user", roles: STAFF, tag: "Devices", summary: "Issue a one-time enrollment token (returned once, stored hashed)", req: obj({ employeeId: "string!", expiresInMinutes: "integer" }) }, (c) => ({ status: 201, body: c.svc.devices.createEnrollmentToken(c.body, c.actor) }));
route("GET", "/admin/devices", { auth: "user", roles: STAFF, tag: "Devices", summary: "List devices with owner name and health (?status&employeeId&compliance&os&q)" }, (c) => ({ body: c.svc.devices.list({ status: c.query.status, employeeId: c.query.employeeId, compliance: c.query.compliance, os: c.query.os, q: c.query.q, ...q(c) }) }));
route("GET", "/admin/devices/{id}", { auth: "user", roles: STAFF, tag: "Devices", summary: "Device detail with inventory, compliance, install status and events" }, (c) => ({ body: c.svc.devices.detail(c.params.id) }));
route("PATCH", "/admin/devices/{id}", { auth: "user", roles: ADMIN, tag: "Devices", summary: "Set the update ring of a device", req: obj({ ring: "string" }) }, (c) => ({ body: c.svc.devices.update(c.params.id, c.body, c.actor) }));
for (const [verb, roles] of [["approve", ADMIN], ["reject", ADMIN], ["revoke", ADMIN], ["suspend", STAFF]]) {
  route("POST", `/admin/devices/{id}/${verb}`, { auth: "user", roles, tag: "Devices", summary: `Device ${verb}`, req: obj({ reason: "string" }) }, (c) => ({ body: c.svc.devices[verb](c.params.id, c.actor, c.body?.reason) }));
}

// ---- admin: applications and packages
route("GET", "/admin/applications", { auth: "user", roles: STAFF, tag: "Catalog", summary: "Application catalog (?lifecycle&q)" }, (c) => ({ body: listOf(c.svc.packages.applications.list().filter((a) => !c.query.lifecycle || a.lifecycle === c.query.lifecycle), c) }));
route("POST", "/admin/applications", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Add an application (lifecycle draft or published; default published)", req: obj({ name: "string!", publisher: "string", description: "string", category: "string", lifecycle: "string" }) }, (c) => ({ status: 201, body: c.svc.packages.applications.create(c.body, c.actor) }));
route("GET", "/admin/applications/{id}", { auth: "user", roles: STAFF, tag: "Catalog", summary: "Application with versions" }, (c) => ({ body: c.svc.packages.applications.get(c.params.id) }));
route("PATCH", "/admin/applications/{id}", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Update an application" }, (c) => ({ body: c.svc.packages.applications.update(c.params.id, c.body, c.actor) }));
route("POST", "/admin/applications/{id}/lifecycle", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Move an application through draft, published, deprecated and retired (publishing needs a version; retired is final). Draft and retired applications are not offered to devices", req: obj({ lifecycle: "string!" }) }, (c) => ({ body: c.svc.packages.applications.setLifecycle(c.params.id, c.body, c.actor) }));
route("PUT", "/admin/applications/{id}/availability", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Availability rules: departments (unless all) and platforms (windows, macos, linux) that are offered the application", req: obj({ all: "boolean", departments: "array", platforms: "array" }) }, (c) => ({ body: c.svc.packages.applications.setAvailability(c.params.id, c.body, c.actor) }));
route("DELETE", "/admin/applications/{id}", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Soft-delete an application; refused (409 APPLICATION_ASSIGNED) while any of its packages is assigned" }, (c) => { c.svc.packages.applications.remove(c.params.id, c.actor); return { status: 204 }; });
route("POST", "/admin/applications/{id}/versions", { auth: "user", roles: ADMIN, tag: "Catalog", summary: "Add an application version", req: obj({ version: "string!", releaseNotes: "string" }) }, (c) => ({ status: 201, body: c.svc.packages.applications.addVersion(c.params.id, c.body, c.actor) }));
route("GET", "/admin/packages", { auth: "user", roles: STAFF, tag: "Packages", summary: "List packages" }, (c) => ({ body: listOf(c.svc.packages.packages.list({ applicationId: c.query.applicationId, status: c.query.status }), c) }));
route("POST", "/admin/packages", { auth: "user", roles: ADMIN, tag: "Packages", summary: "Register package metadata with the expected sha256 and size (validated by platform/core)", req: obj({ applicationId: "string!", version: "string!", file: "string!", installerType: "string!", sha256: "string!", size: "integer!", detection: "object!", silentInstallArgs: "array", silentUninstallArgs: "array", expectedPublisher: "string" }) }, (c) => ({ status: 201, body: c.svc.packages.packages.create(c.body, c.actor) }));
route("GET", "/admin/packages/{id}", { auth: "user", roles: STAFF, tag: "Packages", summary: "Package detail with assignments" }, (c) => ({ body: c.svc.packages.packages.get(c.params.id) }));
route("PUT", "/admin/packages/{id}/artifact", { auth: "user", roles: ADMIN, body: "stream", tag: "Packages", summary: "Upload artifact bytes (application/octet-stream). Refused with HASH_MISMATCH unless sha256 and size match; on success the manifest is signed", binaryRequest: true }, async (c) => ({ body: await c.svc.packages.packages.upload(c.params.id, c.req, c.actor) }));
route("PUT", "/admin/packages/{id}/content", { auth: "user", roles: ADMIN, body: "stream", tag: "Packages", summary: "Alias of PUT /admin/packages/{id}/artifact (raw bytes)", binaryRequest: true }, async (c) => ({ body: await c.svc.packages.packages.upload(c.params.id, c.req, c.actor) }));
route("GET", "/admin/packages/{id}/rollout", { auth: "user", roles: STAFF, tag: "Package rollouts", summary: "Staged rollout of a package with install progress from agent reports" }, (c) => ({ body: c.svc.packages.rollouts.get(c.params.id) }));
route("POST", "/admin/packages/{id}/rollout", { auth: "user", roles: ADMIN, tag: "Package rollouts", summary: "Start a staged rollout (percentage or rings) of a verified package; optional previousPackageId is offered after a rollback", req: obj({ strategy: "object", previousPackageId: "string", failureThreshold: "object" }) }, (c) => ({ status: 201, body: c.svc.packages.rollouts.start(c.params.id, c.body, c.actor) }));
route("POST", "/admin/packages/{id}/rollout/control", { auth: "user", roles: ADMIN, tag: "Package rollouts", summary: "Rollout control: advance, pause, resume or rollback", req: obj({ action: "string!", percent: "integer", reason: "string" }) }, (c) => ({ body: c.svc.packages.rollouts.control(c.params.id, c.body, c.actor) }));
route("GET", "/admin/package-rollouts", { auth: "user", roles: STAFF, tag: "Package rollouts", summary: "All package rollouts with state and install progress" }, (c) => ({ body: listOf(c.svc.packages.rollouts.list(), c) }));
route("POST", "/admin/packages/{id}/revoke", { auth: "user", roles: ADMIN, tag: "Packages", summary: "Revoke a package: removed from catalogs and assigned lists, downloads refused", req: obj({ reason: "string!" }) }, (c) => ({ body: c.svc.packages.packages.revoke(c.params.id, c.body, c.actor) }));
route("POST", "/admin/packages/{id}/assign", { auth: "user", roles: ADMIN, tag: "Packages", summary: "Alias of POST /admin/packages/{id}/assignments; answers the assignment together with the package rollout summary", req: obj({ targetType: "string!", targetId: "string", required: "boolean" }) }, (c) => {
  const a = c.svc.packages.packages.assignments.create(c.params.id, c.body, c.actor);
  return { status: 201, body: { ...a, rollout: { packageId: a.packageId, status: "assigned", targetType: a.targetType, targetId: a.targetId, required: a.required } } };
});
route("POST", "/admin/packages/{id}/assignments", { auth: "user", roles: ADMIN, tag: "Packages", summary: "Assign a package to all/employee/department/role/device", req: obj({ targetType: "string!", targetId: "string", required: "boolean" }) }, (c) => ({ status: 201, body: c.svc.packages.packages.assignments.create(c.params.id, c.body, c.actor) }));
route("DELETE", "/admin/package-assignments/{id}", { auth: "user", roles: ADMIN, tag: "Packages", summary: "Remove a package assignment" }, (c) => { c.svc.packages.packages.assignments.remove(c.params.id, c.actor); return { status: 204 }; });

// ---- admin: agent releases
route("GET", "/admin/agent-releases", { auth: "user", roles: STAFF, tag: "Agent updates", summary: "List agent releases and rollout state" }, (c) => ({ body: listOf(c.svc.packages.releases.list(), c) }));
route("POST", "/admin/agent-releases", { auth: "user", roles: ADMIN, tag: "Agent updates", summary: "Register an agent release with a staged rollout strategy (rings or percentage)", req: obj({ version: "string!", file: "string!", installerType: "string!", sha256: "string!", size: "integer!", strategy: "object", previousVersion: "string" }) }, (c) => ({ status: 201, body: c.svc.packages.releases.create(c.body, c.actor) }));
route("GET", "/admin/agent-releases/{version}", { auth: "user", roles: STAFF, tag: "Agent updates", summary: "Agent release detail" }, (c) => ({ body: c.svc.packages.releases.get(c.params.version) }));
route("PUT", "/admin/agent-releases/{version}/artifact", { auth: "user", roles: ADMIN, body: "stream", tag: "Agent updates", summary: "Upload the agent artifact; verified against the declared hash, then signed", binaryRequest: true }, async (c) => ({ body: await c.svc.packages.releases.upload(c.params.version, c.req, c.actor) }));
route("POST", "/admin/agent-releases/{version}/rollout", { auth: "user", roles: ADMIN, tag: "Agent updates", summary: "Rollout control: advance, pause, resume or rollback", req: obj({ action: "string!", percent: "integer", reason: "string" }) }, (c) => ({ body: c.svc.packages.releases.control(c.params.version, c.body, c.actor) }));

// ---- admin: policies
route("GET", "/admin/policies", { auth: "user", roles: STAFF, tag: "Policies", summary: "List policies with their active version" }, (c) => ({ body: { ...listOf(c.svc.policies.policies.list(), c), revision: c.svc.policies.revision() } }));
route("POST", "/admin/policies", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Create a policy (version 1); the document is validated by platform/core. With POLICY_APPROVAL_REQUIRED=true answers 202 with a pending change request instead", req: obj({ name: "string!", document: "object!", note: "string" }) }, (c) => (c.svc.policies.approvalRequired
  ? { status: 202, body: c.svc.policies.changes.request({ kind: "create", policyName: c.body?.name, document: c.body?.document ?? c.body?.content, note: c.body?.note }, c.actor) }
  : { status: 201, body: c.svc.policies.policies.create(c.body, c.actor) }));
route("POST", "/admin/policies/validate", { auth: "user", roles: STAFF, tag: "Policies", summary: "Validate a policy document without saving it ({document} or {content})", req: obj({ document: "object" }) }, (c) => ({ body: c.svc.policies.validateDocument(c.body) }));
route("POST", "/admin/policies/{name}/conflicts", { auth: "user", roles: STAFF, tag: "Policies", summary: "Conflicts a proposed {content} would create with the other assigned policies", req: obj({ content: "object!" }) }, (c) => ({ body: c.svc.policies.conflictsFor(c.params.name, c.body) }));
route("GET", "/admin/policies/{name}", { auth: "user", roles: STAFF, tag: "Policies", summary: "Policy with all versions" }, (c) => ({ body: c.svc.policies.policies.get(c.params.name) }));
route("POST", "/admin/policies/{name}/versions", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Publish a new version (202 with a pending change request when POLICY_APPROVAL_REQUIRED=true). With rollout ({} for the defaults) it reaches the devices in stages and the previous version stays active until the rollout is finished", req: obj({ document: "object!", note: "string", rollout: "object" }) }, (c) => (c.svc.policies.approvalRequired
  ? { status: 202, body: c.svc.policies.changes.request({ kind: "publish", policyName: c.params.name, document: c.body?.document ?? c.body?.content, note: c.body?.note, rollout: c.body?.rollout }, c.actor) }
  : { status: 201, body: c.svc.policies.policies.publish(c.params.name, c.body, c.actor) }));
route("GET", "/admin/policies/{name}/versions/{version}", { auth: "user", roles: STAFF, tag: "Policies", summary: "One policy version" }, (c) => ({ body: c.svc.policies.policies.version(c.params.name, c.params.version) }));
route("GET", "/admin/policy-rollouts", { auth: "user", roles: STAFF, tag: "Policies", summary: "Staged rollouts of policy versions with state and progress, newest first" }, (c) => ({ body: listOf(c.svc.policies.rollouts.list(), c) }));
route("GET", "/admin/policies/{name}/rollout", { auth: "user", roles: STAFF, tag: "Policies", summary: "The open rollout of a policy, or the latest one: stage, devices per ring, how many have the new version and how many have problems with it" }, (c) => ({ body: c.svc.policies.rollouts.get(c.params.name) }));
route("POST", "/admin/policies/{name}/rollout/control", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Rollout control: advance (next ring, or a higher percent; at the last stage it finishes and the version becomes active), pause, resume, or rollback with a reason (all devices return to the previous version)", req: obj({ action: "string!", percent: "integer", reason: "string" }) }, (c) => ({ body: c.svc.policies.rollouts.control(c.params.name, c.body, c.actor) }));
route("GET", "/admin/policies/{name}/diff", { auth: "user", roles: STAFF, tag: "Policies", summary: "Diff two versions (?from=&to=)" }, (c) => ({ body: c.svc.policies.policies.diff(c.params.name, c.query.from, c.query.to) }));
route("POST", "/admin/policies/{name}/rollback", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Roll back by publishing a previous version's content as a new active version (202 with a pending change request when POLICY_APPROVAL_REQUIRED=true)", req: obj({ toVersion: "integer!", reason: "string!" }) }, (c) => (c.svc.policies.approvalRequired
  ? { status: 202, body: c.svc.policies.changes.request({ kind: "rollback", policyName: c.params.name, toVersion: c.body?.toVersion, note: c.body?.reason }, c.actor) }
  : { status: 201, body: c.svc.policies.policies.rollback(c.params.name, c.body, c.actor) }));
// ---- four-eyes policy change control
route("GET", "/admin/policy-changes", { auth: "user", roles: STAFF, tag: "Policies", summary: "Policy change requests (?status=pending|approved|rejected|withdrawn&policyName=)" }, (c) => ({ body: { ...listOf(c.svc.policies.changes.list({ status: c.query.status, policyName: c.query.policyName }), c), approvalRequired: c.svc.policies.approvalRequired } }));
route("POST", "/admin/policy-changes", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Request a policy change {kind: create|publish|rollback, policyName, document?, toVersion?, rollout?, note?}; it is applied only when a different administrator approves it", req: obj({ kind: "string!", policyName: "string!", document: "object", toVersion: "integer", rollout: "object", note: "string" }) }, (c) => ({ status: 201, body: c.svc.policies.changes.request(c.body, c.actor) }));
route("GET", "/admin/policy-changes/{id}", { auth: "user", roles: STAFF, tag: "Policies", summary: "One change request with the diff against the current active version and a stale flag" }, (c) => ({ body: c.svc.policies.changes.get(c.params.id) }));
route("POST", "/admin/policy-changes/{id}/approve", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Approve and apply a pending change (approver must differ from the requester; refused when stale)", req: obj({ note: "string" }) }, (c) => ({ body: c.svc.policies.changes.approve(c.params.id, c.body, c.actor) }));
route("POST", "/admin/policy-changes/{id}/reject", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Reject a pending change with a reason", req: obj({ reason: "string!" }) }, (c) => ({ body: c.svc.policies.changes.reject(c.params.id, c.body, c.actor) }));
route("POST", "/admin/policy-changes/{id}/withdraw", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Withdraw your own pending change request" }, (c) => ({ body: c.svc.policies.changes.withdraw(c.params.id, c.actor) }));
route("GET", "/admin/policy-assignments", { auth: "user", roles: STAFF, tag: "Policies", summary: "List policy assignments" }, (c) => ({ body: listOf(c.svc.policies.assignments.list(c.query.policyName), c) }));
route("POST", "/admin/policy-assignments", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Target a policy at all/employee/department/role/device", req: obj({ policyName: "string!", targetType: "string!", targetId: "string" }) }, (c) => ({ status: 201, body: c.svc.policies.assignments.create(c.body, c.actor) }));
route("DELETE", "/admin/policy-assignments/{id}", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Remove a policy assignment" }, (c) => { c.svc.policies.assignments.remove(c.params.id, c.actor); return { status: 204 }; });

route("GET", "/admin/overrides", { auth: "user", roles: STAFF, tag: "Policies", summary: "Emergency overrides" }, (c) => ({ body: listOf(c.svc.policies.overrides.list(), c) }));
route("POST", "/admin/overrides", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Issue a signed emergency override (max 72 hours) that forces agents to audit mode", req: obj({ scope: "string!", deviceId: "string", reason: "string!", ttlMinutes: "integer" }) }, (c) => ({ status: 201, body: c.svc.policies.overrides.create(c.body, c.actor) }));
route("POST", "/admin/overrides/{id}/revoke", { auth: "user", roles: ADMIN, tag: "Policies", summary: "Stop including an override in new bundles (agents drop a cached one at its expiry)" }, (c) => { c.svc.policies.overrides.revoke(c.params.id, c.actor); return { status: 204 }; });

// ---- application access decisions and operator backups
route("POST", "/admin/access/evaluate", { auth: "user", roles: STAFF, tag: "Access", summary: "What-if application access decision for an employee/device (audited)", req: obj({ app: "string!", employeeId: "string", deviceId: "string" }) }, (c) => ({ body: c.svc.access.evaluate(c.body, c.actor) }));
route("GET", "/agent/access", { auth: "device", tag: "Agent", summary: "Application access decision for the device's employee (?app=)" }, (c) => ({ body: c.svc.access.forDevice(c.device, String(c.query.app ?? ""), c.actor) }));
route("GET", "/portal/access", { auth: "user", roles: EMPLOYEE, portal: true, tag: "Portal", summary: "Application access decision for my own device (?app=&deviceId=)" }, (c) => ({ body: c.svc.access.forEmployee(c.principal.employee, { app: String(c.query.app ?? ""), deviceId: String(c.query.deviceId ?? "") }, c.actor) }));
route("GET", "/admin/backups", { auth: "user", roles: ADMIN, tag: "Operations", summary: "Database backups in the backup directory" }, (c) => ({ body: { items: c.svc.backups.list() } }));
route("POST", "/admin/backups", { auth: "user", roles: ADMIN, tag: "Operations", summary: "Create a consistent database backup (restore is an offline operator action)" }, (c) => ({ status: 201, body: c.svc.backups.create(c.actor) }));

// ---- admin: monitoring, audit, identity, ASAA
// Operational status plus the readiness checks (database, signing key): "ok" only when every critical check passes.
route("GET", "/admin/monitoring/health", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Operational health (as /admin/status) plus readiness checks; status is degraded unless the database, audit chain, signing key and (in production) the scheduled backups are all ok" }, (c) => {
  const op = c.svc.monitoring.operationalStatus();
  const r = c.svc.readiness();
  return { body: { ...op, status: op.status === "ok" && r.ready ? "ok" : "degraded", checkedAt: new Date().toISOString(), readiness: r.checks } };
});
route("GET", "/admin/monitoring/connectivity", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Approved device connectivity: total, online, stale, offline" }, (c) => ({ body: c.svc.monitoring.connectivity() }));
route("GET", "/admin/monitoring/compliance", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Compliance counts and top failing checks" }, (c) => ({ body: c.svc.monitoring.complianceSummary() }));
route("GET", "/admin/monitoring/security-events", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Warning-or-worse device events (?severity&q&page&pageSize)" }, (c) => ({ body: c.svc.devices.listEvents({ deviceId: c.query.deviceId, severity: c.query.severity, minSeverity: "warning", type: c.query.type, q: c.query.q, ...q(c) }) }));
route("GET", "/admin/monitoring/activity", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Recent platform activity feed from the audit log" }, (c) => ({ body: c.svc.monitoring.activity(c.svc.audit, { ...q(c), q: c.query.q }) }));
route("GET", "/admin/reports/summary", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Fleet summary: devices, connectivity, sync, compliance, events" }, (c) => ({ body: c.svc.monitoring.fleetSummary() }));
route("GET", "/admin/reports/non-compliant", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Approved devices that are not compliant: failing, missing a required check, stale or never reported" }, (c) => ({ body: { items: c.svc.monitoring.nonCompliantDevices() } }));
route("GET", "/admin/events", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Search device events" }, (c) => ({ body: c.svc.devices.listEvents({ deviceId: c.query.deviceId, severity: c.query.severity, type: c.query.type, ...q(c) }) }));
route("GET", "/admin/status", { auth: "user", roles: STAFF, tag: "Monitoring", summary: "Operational status: database, audit chain, security settings, scheduled backups, integrations, core; degraded when the database, the audit chain or the backups need attention" }, (c) => ({ body: c.svc.monitoring.operationalStatus() }));
route("GET", "/admin/audit", { auth: "user", roles: ADMIN, tag: "Audit", summary: "Search the audit log (actor, actorContains, action, actionPrefix, targetType, targetId, outcome, q, from, to)" }, (c) => ({ body: c.svc.audit.search({ actor: c.query.actor, actorContains: c.query.actorContains, outcome: c.query.outcome, q: c.query.q, action: c.query.action, actionPrefix: c.query.actionPrefix, targetType: c.query.targetType, targetId: c.query.targetId, from: c.query.from, to: c.query.to, ...q(c) }) }));
route("GET", "/admin/webhook", { auth: "user", roles: ADMIN, tag: "Webhook", summary: "Outbound webhook: off, misconfigured or on, the receiver's host name, what it sends and the delivery counts. Never the address or the secret" }, (c) => ({ body: c.svc.webhook.status() }));
route("GET", "/admin/webhook/deliveries", { auth: "user", roles: ADMIN, tag: "Webhook", summary: "Delivery log without content (?status=pending|delivered|failed)" }, (c) => ({ body: c.svc.webhook.list({ status: c.query.status, ...q(c) }) }));
route("POST", "/admin/webhook/test", { auth: "user", roles: ADMIN, rateLimit: true, tag: "Webhook", summary: "Send one signed test message now and answer how it went" }, async (c) => ({ body: await c.svc.webhook.test(c.actor) }));
route("POST", "/admin/webhook/deliveries/{id}/retry", { auth: "user", roles: ADMIN, rateLimit: true, tag: "Webhook", summary: "Try a waiting or failed delivery again now" }, async (c) => ({ body: await c.svc.webhook.retry(c.params.id, c.actor) }));
route("GET", "/admin/audit/verify", { auth: "user", roles: ADMIN, tag: "Audit", summary: "Verify the audit hash chain" }, (c) => ({ body: c.svc.audit.verify() }));
route("GET", "/admin/identity/actions", { auth: "user", roles: ADMIN, tag: "Identity", summary: "Identity-provider changes that are queued or failed" }, (c) => ({ body: { items: c.svc.employees.pendingIdpActions() } }));
route("POST", "/admin/identity/actions/flush", { auth: "user", roles: ADMIN, tag: "Identity", summary: "Apply queued identity actions (requires Keycloak admin credentials)" }, async (c) => ({ body: { items: await c.svc.employees.flushIdpQueue(c.actor) } }));
route("GET", "/admin/asaa/status", { auth: "user", roles: ADMIN, tag: "ASAA", summary: "ASAA integration status" }, (c) => ({ body: { configured: c.svc.asaa.configured, apiVersion: c.svc.asaa.apiVersion, mode: "read-only" } }));
route("GET", "/admin/asaa/employees", { auth: "user", roles: ADMIN, tag: "ASAA", summary: "Read employees from the ASAA API (NOT_YET_AVAILABLE when not configured)" }, async (c) => ({ body: { items: await c.svc.asaa.listEmployees() } }));
route("GET", "/admin/asaa/departments", { auth: "user", roles: ADMIN, tag: "ASAA", summary: "Read departments from the ASAA API (NOT_YET_AVAILABLE when not configured)" }, async (c) => ({ body: { items: await c.svc.asaa.listDepartments() } }));
route("POST", "/admin/asaa/sync", { auth: "user", roles: ADMIN, tag: "ASAA", summary: "Upsert departments and employees from ASAA into this platform (never writes to ASAA)" }, async (c) => ({ body: await c.svc.asaaSync(c.actor) }));

// ---- portal (employee)
route("GET", "/portal/me", { auth: "user", roles: EMPLOYEE, portal: true, tag: "Portal", summary: "My employee record and devices" }, (c) => ({ body: c.svc.monitoring.portalMe(c.principal.employee) }));
route("GET", "/portal/catalog", { auth: "user", roles: EMPLOYEE, portal: true, tag: "Portal", summary: "Apps available to me and my device (?deviceId=). Installs need an enrolled, approved device" }, (c) => ({ body: c.svc.packages.portalCatalog(c.principal.employee, c.query.deviceId) }));
route("POST", "/portal/install-requests", { auth: "user", roles: EMPLOYEE, portal: true, tag: "Portal", summary: "Request an install; refused with DEVICE_NOT_TRUSTED unless the device is approved", req: obj({ packageId: "string!", deviceId: "string!" }) }, (c) => ({ status: 201, body: c.svc.packages.requestInstall(c.principal.employee, c.body, c.actor) }));
route("GET", "/portal/history", { auth: "user", roles: EMPLOYEE, portal: true, tag: "Portal", summary: "My install requests and install results" }, (c) => ({ body: c.svc.packages.history(c.principal.employee) }));
