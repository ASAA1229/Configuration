// Pure portal logic (unit tested): which button to show for an app, catalog filtering, and fix-it hints.

// Versions arrive oldest to newest. Returns { label, disabled, reason, kind }.
export function actionFor(app, versionId) {
  const v = app.versions.find((x) => x.id === versionId);
  if (!v) return { label: "Install", disabled: true, reason: "Choose a version.", kind: "install" };
  if (app.pendingRequestId) return { label: "Request pending", disabled: true, reason: "An install is already in progress.", kind: "pending" };
  if (app.blockedReason && app.installedVersionId !== v.id) return { label: "Unavailable", disabled: true, reason: app.blockedReason, kind: "blocked" };
  if (!v.compatible) return { label: "Not compatible", disabled: true, reason: v.reason ?? "This version does not work on your device.", kind: "incompatible" };
  if (!app.installedVersionId) return { label: "Install", disabled: false, reason: null, kind: "install" };
  if (app.installedVersionId === v.id) return { label: "Installed", disabled: true, reason: "This version is already installed.", kind: "installed" };
  const installedIdx = app.versions.findIndex((x) => x.id === app.installedVersionId);
  const idx = app.versions.indexOf(v);
  if (installedIdx >= 0 && idx < installedIdx) return { label: "Newer installed", disabled: true, reason: "A newer version is already installed.", kind: "installed" };
  return { label: "Update", disabled: false, reason: null, kind: "update" };
}

export function filterCatalog(items, { q = "", category = "", compatibleOnly = false } = {}) {
  const needle = q.trim().toLowerCase();
  return items.filter((a) => (!category || a.category === category)
    && (!compatibleOnly || a.compatible)
    && (!needle || [a.name, a.vendor, a.description, a.category].some((s) => String(s ?? "").toLowerCase().includes(needle))));
}

export function defaultVersionId(app) {
  return app.latestVersionId ?? app.versions.at(-1)?.id ?? null;
}

const HINTS = {
  // check ids the Windows agent reports
  "disk-encryption": "Turn on BitLocker disk encryption in Windows settings, then restart.",
  "defender-realtime": "Turn on real-time protection in Windows Security.",
  firewall: "Turn the firewall on in Windows Security.",
  "os-min-version": "Install the latest Windows updates and restart your device.",
  "screen-lock": "Set your screen to lock automatically in system settings.",
  disk_encryption_off: "Turn on disk encryption (BitLocker on Windows, FileVault on Mac), then restart.",
  os_outdated: "Install the latest system updates and restart your device.",
  screen_lock_missing: "Set your screen to lock after 10 minutes or less in system settings.",
  agent_unreachable: "Connect to the internet or the company VPN and leave your device on for a few minutes.",
  firewall_off: "Turn the firewall on in your system security settings.",
};

// Plain-language fix for a compliance issue; prefers the server's hint.
export function hintFor(issue) {
  return issue?.hint || HINTS[issue?.code] || "Contact the service desk and quote the issue name above.";
}

export function complianceSummary(device) {
  if (device.status !== "approved") return { tone: "warn", text: device.status === "pending" ? "Waiting for approval by the service desk." : `This device is ${device.status}. Contact the service desk.` };
  if (device.compliance === "compliant") return { tone: "ok", text: "Your device meets company requirements." };
  if (device.compliance === "non_compliant") return { tone: "bad", text: "Your device needs attention. Follow the steps below." };
  return { tone: "warn", text: "We have not checked this device yet. Keep it connected and check back soon." };
}
