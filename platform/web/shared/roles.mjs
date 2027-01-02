// Role gating helpers. These only decide what the UI shows; the backend enforces every permission.

export const ROLE_ADMIN = "config-admin";
export const ROLE_HELPDESK = "config-helpdesk";
export const ROLE_EMPLOYEE = "employee";

const A = [ROLE_ADMIN];
const AH = [ROLE_ADMIN, ROLE_HELPDESK];

export const ACTIONS = Object.freeze({
  "admin.view": AH, "audit.view": A, "identity.view": A,
  "employee.create": A, "employee.update": A, "employee.delete": A,
  "employee.onboard": A, "employee.offboard": A, "employee.mfa_reset": A, "employee.sessions_revoke": A,
  "employee.activate": A, "employee.deactivate": A, "employee.suspend": A,
  "department.manage": A, "assignment.manage": A,
  "device.approve": A, "device.suspend": AH, "device.reject": A, "device.revoke": A,
  "enrollment.issue": A,
  "application.write": A, "application.lifecycle": A,
  "package.upload": A, "package.revoke": A, "package.assign": A,
  "policy.write": A, "policy.assign": A, "policy.rollback": A,
  "rollout.control": A, "webhook.manage": A, "device.ring": A,
  "portal.view": [ROLE_EMPLOYEE],
});

// Reads roles from Keycloak-style claims: realm_access.roles, resource_access[clientId].roles and a flat "roles" claim,
// plus an optional named claim (rolesClaim, e.g. a namespaced Auth0 claim set by an Auth0 Action).
export function extractRoles(claims, clientId, rolesClaim) {
  const out = new Set();
  const add = (list) => { if (Array.isArray(list)) for (const r of list) if (typeof r === "string") out.add(r); };
  if (!claims || typeof claims !== "object") return [];
  add(claims.realm_access?.roles);
  if (clientId) add(claims.resource_access?.[clientId]?.roles);
  add(claims.roles);
  if (rolesClaim) add(claims[rolesClaim]);
  return [...out];
}

// Unknown actions are denied.
export function can(roles, action) {
  const allowed = ACTIONS[action];
  if (!allowed || !Array.isArray(roles)) return false;
  return allowed.some((r) => roles.includes(r));
}

export const canViewAdmin = (roles) => can(roles, "admin.view");
export const canUsePortal = (roles) => can(roles, "portal.view");
export const isReadOnly = (roles) => canViewAdmin(roles) && !roles.includes(ROLE_ADMIN);

const ROLE_NAMES = { [ROLE_ADMIN]: "administrator", [ROLE_HELPDESK]: "helpdesk", [ROLE_EMPLOYEE]: "employee" };
// Plain name of a role; a role this platform does not know keeps its own name.
export const roleName = (role) => (Object.hasOwn(ROLE_NAMES, role) ? ROLE_NAMES[role] : role);

export function primaryRoleLabel(roles) {
  if (roles.includes(ROLE_ADMIN)) return "Administrator";
  if (roles.includes(ROLE_HELPDESK)) return "Helpdesk (limited)";
  if (roles.includes(ROLE_EMPLOYEE)) return "Employee";
  return "No role";
}
