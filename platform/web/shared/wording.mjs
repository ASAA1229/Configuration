// Plain words for the codes the server and the Windows agent use: audit actions, security event types, compliance
// checks and the reasons a device is not compliant. No DOM. An unknown code is shown as readable text, never hidden.

export const ACTIONS = {
  "access.allow": "App access allowed", "access.deny": "App access refused",
  "agent_release.advance": "Agent rollout widened", "agent_release.auto_halted": "Agent rollout stopped after failures", "agent_release.create": "Agent release added", "agent_release.download": "Agent release downloaded",
  "agent_release.pause": "Agent rollout paused", "agent_release.rejected": "Agent release file refused", "agent_release.resume": "Agent rollout resumed", "agent_release.rollback": "Agent rollout rolled back",
  "agent_release.upload.failed": "Agent release upload failed", "agent_release.verified": "Agent release file verified",
  "application.availability": "App availability changed", "application.create": "App added", "application.delete": "App deleted", "application.lifecycle": "App status changed", "application.update": "App details changed", "application.version.add": "App version added",
  "asaa.sync": "People synced from ASAA", "assignment.create": "Role or department label added", "assignment.delete": "Role or department label removed",
  "auth.break_glass.ended": "Emergency access ended", "auth.break_glass.granted": "Emergency access opened on the server", "auth.break_glass.used": "Emergency access used", "auth.denied": "Access refused", "auth.session.started": "Signed in", "backup.create": "Database backup created",
  "department.create": "Department added", "department.delete": "Department deleted", "department.update": "Department renamed",
  "device.approve": "Device approved", "device.auth.bad_signature": "Device request refused: wrong signature", "device.auth.nonce_replay": "Device request refused: sent twice", "device.enroll": "Device registered", "device.enroll.rejected": "Device registration refused",
  "device.reject": "Device rejected", "device.revoke": "Device access removed", "device.suspend": "Device suspended", "device.update": "Device settings changed",
  "employee.activate": "Employee activated", "employee.create": "Employee added", "employee.deactivate": "Employee deactivated", "employee.delete": "Employee deleted", "employee.identity_linked": "Sign-in account linked", "employee.offboard": "Employee offboarded", "employee.onboard": "Employee onboarded", "employee.suspend": "Employee suspended", "employee.update": "Employee details changed",
  "enrollment_token.create": "Enrollment token issued", "identity.queue.flush": "Waiting sign-in changes sent",
  "install.status": "Install result reported", "install_request.approved": "Install requested", "install_request.denied": "Install request refused",
  "mfa.enroll.confirmed": "Authenticator turned on", "mfa.enroll.started": "Authenticator setup started", "mfa.recovery.used": "Recovery code used", "mfa.reset": "Authenticator reset", "mfa.verify.failed": "Wrong authenticator code", "mfa.verify.ok": "Authenticator code accepted",
  "package.assign": "Package assigned", "package.create": "Package added", "package.download": "Package downloaded", "package.integrity_failure": "Package file damaged or changed", "package.rejected": "Package file refused", "package.revoke": "Package revoked", "package.unassign": "Package assignment removed", "package.upload.failed": "Package upload failed", "package.verified": "Package file verified",
  "package_rollout.advance": "Rollout widened", "package_rollout.auto_halted": "Rollout stopped after failures", "package_rollout.pause": "Rollout paused", "package_rollout.resume": "Rollout resumed", "package_rollout.rollback": "Rollout rolled back", "package_rollout.start": "Rollout started",
  "policy.assign": "Policy assigned", "policy.change.approve": "Policy change approved", "policy.change.reject": "Policy change rejected", "policy.change.request": "Policy change sent for approval", "policy.change.withdraw": "Policy change withdrawn", "policy.create": "Policy created", "policy.override.create": "Emergency override issued", "policy.override.revoke": "Emergency override ended",
  "policy.publish": "New policy version published", "policy.rollback": "Policy rolled back", "policy.unassign": "Policy assignment removed",
  "policy_rollout.advance": "Policy rollout widened", "policy_rollout.auto_halted": "Policy rollout stopped after failures", "policy_rollout.complete": "Policy rollout finished", "policy_rollout.pause": "Policy rollout paused", "policy_rollout.resume": "Policy rollout resumed", "policy_rollout.rollback": "Policy rollout rolled back", "policy_rollout.start": "Policy rollout started",
  "session.expired": "Session ended after no activity", "session.revoke": "Session ended by an administrator", "session.revoke_all": "Signed out everywhere",
  "webhook.retry": "Alert delivery tried again", "webhook.test": "Test alert sent",
};
const IDENTITY = { disable_user: "Turn off sign-in account", enable_user: "Turn on sign-in account", logout_user: "Sign out of the sign-in service" };
const IDENTITY_STATE = { queued: "waiting", failed: "failed", done: "done" };

export function readable(code) {
  const raw = String(code ?? "").trim();
  const s = /\s/.test(raw) ? raw : raw.replace(/[._-]+/g, " ").trim(); // text that already has spaces is a sentence, not a code
  return s ? s[0].toUpperCase() + s.slice(1) : "Unknown";
}

export function actionLabel(action) {
  if (Object.hasOwn(ACTIONS, action)) return ACTIONS[action];
  const m = /^identity\.([a-z_]+)\.([a-z_]+)$/.exec(action ?? "");
  if (m) return `${IDENTITY[m[1]] ?? readable(m[1])}: ${IDENTITY_STATE[m[2]] ?? readable(m[2]).toLowerCase()}`;
  return readable(action);
}

// Filter choices for the Audit page. The value is the start of the action code, which is what the server filters on.
export const AUDIT_CATEGORIES = [
  { value: "auth.", label: "Sign-in and refused access" }, { value: "employee.", label: "Employees" }, { value: "department.", label: "Departments" }, { value: "device.", label: "Devices" }, { value: "enrollment_token.", label: "Enrollment tokens" },
  { value: "policy", label: "Policies" }, { value: "application.", label: "Applications" }, { value: "package", label: "Packages and rollouts" }, { value: "install", label: "Installs" }, { value: "agent_release.", label: "Agent releases" },
  { value: "mfa.", label: "Authenticator" }, { value: "session.", label: "Sessions" }, { value: "access.", label: "App access decisions" }, { value: "identity.", label: "Sign-in service changes" }, { value: "backup.", label: "Backups" }, { value: "webhook.", label: "Alert deliveries" },
];

const FIELD = { client: "Using", idpActionId: "Change id", deviceId: "Device id", employeeId: "Employee id", requestId: "Request", tokenId: "Token id", expiresAt: "Expires", toVersion: "Back to version", newVersion: "New version", baseVersion: "Based on version", targetType: "Applies to", targetId: "Target id", devicesRevoked: "Devices removed", displayName: "Name", departmentId: "Department id", keycloakUserId: "Sign-in id", why: "Reason", idleMinutes: "Idle minutes", hadFactor: "Had an authenticator", sha256: "File fingerprint (SHA-256)" };
export const fieldLabel = (key) => FIELD[key] ?? readable(String(key).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase());

const CLIENTS = { "config-admin": "administrator dashboard", "config-portal": "company portal" };
const isId = (v) => /^[0-9a-f]{8}-[0-9a-f]{4}-|^[0-9a-f]{40,}$/i.test(String(v));
const empty = (v) => v === null || v === undefined || v === "";
const plain = (v) => (typeof v === "boolean" ? (v ? "yes" : "no") : Array.isArray(v) && v.every((x) => typeof x !== "object") ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : /^[A-Z]+(_[A-Z]+)+$/.test(v) ? readable(v.toLowerCase()) : CLIENTS[v] ?? String(v));

// One short line for a table row: what changed, without ids (they stay in the details window).
export function detailSummary(fields, fallback = "") {
  if (!fields || typeof fields !== "object") return String(fallback ?? "");
  const { from, to, ...rest } = fields;
  const parts = [];
  if (!empty(from) && !empty(to)) parts.push(`${readable(from)} to ${readable(to).toLowerCase()}`);
  else if (!empty(to)) parts.push(`To ${readable(to).toLowerCase()}`);
  for (const [k, v] of Object.entries(rest)) {
    if (parts.length >= 3) break;
    if (empty(v) || typeof v === "object" || v === "*" || isId(v) || /id$/i.test(k)) continue;
    parts.push(`${k === "detail" ? "" : `${fieldLabel(k)}: `}${/At$/.test(k) && !Number.isNaN(Date.parse(v)) ? new Date(v).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : plain(v)}`);
  }
  return parts.join(" · ");
}
export const detailPairs = (fields) => Object.entries(fields && typeof fields === "object" ? fields : {}).filter(([, v]) => !empty(v)).map(([k, v]) => [fieldLabel(k), plain(v)]);

// ---------- Security events reported by the Windows agent: [title, what it means and what to do]
const EVENTS = {
  "key.rotation_rejected": ["New server key was not trusted", "The device refused a change of the server's signing key. Check that the key change was planned."],
  "app.blocked": ["Blocked app was stopped", "The policy does not allow this app, so it was closed. Ask the owner whether they need an approved alternative."],
  "app.blocklisted_running": ["Blocked app is running", "The policy lists this app as not allowed, but the policy only reports for now. Ask the owner to close and remove it."],
  "app.blocklisted": ["Blocked app is installed", "The policy does not allow this app. Ask the owner to uninstall it."],
  "app.unauthorized": ["App not on the approved list", "This app is not approved. Add it to Applications if it is needed, or ask the owner to uninstall it."],
  "app.unmanaged-install": ["App installed outside the portal", "Someone installed this app without the company portal. Check that it is safe, then approve it or ask for it to be removed."],
  "enforcement.mode": ["Policy enforcement changed", "The device switched between only reporting and applying the policy."],
  "registry.mode": ["Settings enforcement changed", "The device switched between only reporting and applying its Windows settings policy."],
  "registry.drift": ["A Windows setting was changed", "A setting no longer matches the policy. Find out who or what changed it."],
  "registry.rule_rejected": ["A settings rule was refused", "The agent will not apply this rule. Review it under Policies."],
  "registry.remediation_failed": ["A Windows setting could not be corrected", "The agent tried to restore the setting and failed. Check the device."],
  "policy.rejected": ["Policy was not trusted", "The device received a policy it could not verify and ignored it. Check the server's signing key and the device."],
  "policy.rollback_rejected": ["Older policy was refused", "The device was offered a policy older than the one it has and ignored it."],
  "session.logon": ["Sign-in to Windows outside company management", "The Windows account is not managed by the company. Check who is using the device."],
  "session.unmanaged": ["Unmanaged Windows account used", "Someone used the device with an account the company does not manage. Check who is using it."],
  "tamper.acl": ["Agent folder permissions were changed", "Someone gave other accounts write access to the agent. The agent restored the permissions. Check the device."],
  "tamper.integrity": ["Agent files were changed", "Files of the management agent do not match. Suspend the device if this was not planned, then reinstall the agent."],
  "tamper.service_config": ["Agent service settings were changed", "Someone changed how the management agent starts. Suspend the device if this was not planned."],
  "package.failed": ["App could not be installed", "The installer failed on this device. Open the details for the reason, then try again or check the package."],
  "update.failed": ["Agent update failed", "The device may still run the older agent. Check that it is online."],
  "update.rolled_back": ["Agent update was undone", "The new version did not start correctly, so the device went back to the older one. Check the agent release."],
  "update.rejected": ["Agent update was refused", "The update did not pass its safety checks and was not installed. Check the agent release."],
};
export const eventLabel = (type) => (Object.hasOwn(EVENTS, type) ? EVENTS[type][0] : readable(type));
export const eventAdvice = (type) => (Object.hasOwn(EVENTS, type) ? EVENTS[type][1] : null);

// ---------- Compliance checks: [name, how to fix]
const CHECKS = {
  "disk-encryption": ["Disk encryption", "Turn on BitLocker for the system drive."],
  "defender-realtime": ["Virus protection", "Turn on real-time protection in Windows Security and update its definitions."],
  firewall: ["Firewall", "Turn on the Windows firewall for all networks."],
  "os-min-version": ["Windows version", "Install the latest Windows updates and restart."],
  "screen-lock": ["Screen lock", "Set the screen to lock after the time the policy allows."],
  "local-admin": ["Administrator accounts on the device", "Remove accounts that should not be administrators."],
  "registry-baseline": ["Windows settings", "Compare the settings with the policy and correct them."],
  "report-age": ["Recent report", "Turn the device on and connect it to the internet."],
  report: ["Device report", "Make sure the agent is installed and the device is online."],
};
export const checkLabel = (id) => (Object.hasOwn(CHECKS, id) ? CHECKS[id][0] : readable(id));
export const checkFix = (id) => (Object.hasOwn(CHECKS, id) ? CHECKS[id][1] : null);

const REASONS = { missing: "was not reported", failed: "failed", "unknown-status": "could not be checked", "below-minimum": "is older than the policy allows" };
export function failureText(f) {
  if (f?.reason === "no-report") return "No report has been received from this device";
  if (f?.reason === "stale-report") return "The last report is too old";
  const why = REASONS[f?.reason] ?? readable(f?.reason).toLowerCase();
  return `${checkLabel(f?.id)} ${why}${f?.detail ? ` (${f.detail})` : ""}`;
}

// ---------- Staged rollouts: the groups in the order a change reaches them
export const RINGS = { pilot: "test group", broad: "wider group", all: "all devices" };
export const ringLabel = (ring) => (Object.hasOwn(RINGS, ring) ? RINGS[ring] : readable(ring).toLowerCase());

// ---------- Why a webhook delivery failed
const DELIVERY = {
  address_not_allowed: "The address does not lead to the public internet, so nothing was sent", name_not_found: "The receiver's name could not be found", redirect_refused: "The receiver tried to send us to another address. Use its final address",
  timeout: "The receiver did not answer in time", econnrefused: "The receiver refused the connection", econnreset: "The connection was cut", cert_has_expired: "The receiver's certificate has expired", err_tls_cert_altname_invalid: "The receiver's certificate belongs to another name", depth_zero_self_signed_cert: "The receiver's certificate is not from a trusted authority", self_signed_cert_in_chain: "The receiver's certificate is not from a trusted authority", unable_to_verify_leaf_signature: "The receiver's certificate could not be verified",
};
export function deliveryError(code) {
  if (!code) return null;
  const http = /^http_(\d+)$/.exec(code)?.[1];
  return http ? `The receiver answered with error ${http}` : Object.hasOwn(DELIVERY, code) ? DELIVERY[code] : `The connection failed (${readable(code).toLowerCase()})`;
}

// "1 device", "3 devices"
export const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
