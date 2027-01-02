// Monitoring: server health, devices that need attention, security events and recent activity.
import { h, fmtAgo, fmtExact, timeEl, replaceChildren } from "/shared/dom.mjs";
import { describeError } from "/shared/api.mjs";
import { dataTable, badge, tabs, simpleTable, openDialog, toast } from "/shared/ui.mjs";
import { actionLabel, checkFix, checkLabel, count, deliveryError, detailPairs, detailSummary, eventAdvice, eventLabel, failureText, readable } from "/shared/wording.mjs";
import { pageHead, btn, run, kv, stat } from "./util.mjs";
import { pollHealth, HEALTH_POLL_MS, HEALTH_TIMEOUT_MS } from "/shared/poll.mjs";

// What each part does, in plain words. The keys are the component names from shared/adapt.mjs healthView.
const PARTS = {
  API: ["Server", "Answers this console, the company portal and the devices."],
  Database: ["Database", "Stores employees, devices, policies and packages."],
  "Audit chain": ["Audit record", "Checks that no past audit entry was changed or removed."],
  "Signing key": ["Signing key", "Signs policies so that devices can trust them."],
  Backups: ["Backups", "Copies the database and keys every day, encrypted, to a place off this server."],
  Alerts: ["Alerts to another system", "Sends problems and the audit record to the address set on the server."],
  "Identity provider": ["Sign-in service", "Signs people in."],
};
const SETTINGS = [
  ["requirePlatformMfa", "Second factor required", "REQUIRE_PLATFORM_MFA"],
  ["policyApprovalRequired", "Policy changes need a second administrator", "POLICY_APPROVAL_REQUIRED"],
  ["autoSuspendOnTamper", "Suspend a device that reports tampering", "AUTO_SUSPEND_ON_TAMPER"],
];
const PROVIDERS = { keycloak: "Keycloak is configured", oidc: "Company sign-in is configured", not_configured: "No sign-in service is configured" };

export function healthBody(d) {
  const parts = d.components ?? [], bad = parts.filter((c) => c.status !== "up"), good = d.status === "healthy";
  const names = bad.map((c) => (PARTS[c.name] ?? [c.name])[0]).join(", ");
  return h("div", { class: "stack" },
    h("div", { class: `alert ${good ? "ok" : "bad"} row between` }, h("div", {}, h("strong", {}, good ? "Everything is working." : names ? `Needs attention: ${names}.` : "The server reports a problem."), h("div", { class: "small" }, d.checkedAt ? ["Checked ", timeEl(d.checkedAt)] : "")), badge(d.status)),
    simpleTable("Parts of the platform", ["Part", "Status", "Detail"], parts.map((c) => { const [name, about] = PARTS[c.name] ?? [c.name, null]; return [h("div", {}, h("strong", {}, name), about ? h("div", { class: "small muted" }, about) : null), badge(c.status), PROVIDERS[c.detail] ?? c.detail ?? (c.status === "up" ? "No problem found" : "Not working")]; })),
    d.security ? securitySettings(d.security) : null);
}

// The switches are set in the server's environment, so this only shows them.
function securitySettings(s) {
  const why = (setting) => (s.warnings ?? []).find((w) => w.setting === setting)?.message;
  const rows = SETTINGS.map(([key, label, setting]) => [h("strong", {}, label), badge(s[key] ? "on" : "off", s[key] ? "ok" : "warn"), why(setting) ?? "No problem found"]);
  const source = why("MFA_SOURCE");
  if (source) rows.push([h("strong", {}, "Where the second factor is checked"), badge("problem", "bad"), source]);
  return simpleTable("Security settings", ["Setting", "Status", "Detail"], rows);
}

export const TABS = ["health", "devices", "security", "activity", "alerts"];

export async function render(ctx) {
  const { api } = ctx;
  const mock = Boolean(ctx.config?.mock);
  let poller = null;
  ctx.onLeave?.(() => poller?.stop());
  const health = async () => {
    poller?.stop();
    const load = () => api.request("GET", "/admin/monitoring/health", { timeoutMs: HEALTH_TIMEOUT_MS });
    const body = h("div", {}, healthBody(await load()));
    const errBox = h("div", { role: "status" });
    const show = (d) => { replaceChildren(errBox); replaceChildren(body, healthBody(d)); };
    const fail = (err) => replaceChildren(errBox, h("div", { class: "alert bad", role: "alert" }, `Health check failed: ${describeError(err)}. Status below may be out of date.`));
    const now = btn("Check now", async () => { now.disabled = true; now.textContent = "Checking…"; try { show(await load()); } catch (err) { fail(err); } finally { now.disabled = false; now.textContent = "Check now"; } });
    const wrap = h("div", { class: "stack" }, errBox, body, h("div", { class: "row" }, now, h("span", { class: "muted small" }, `Checked again every ${HEALTH_POLL_MS / 1000} seconds while this page is open.`)));
    poller = pollHealth({ load, onData: show, onError: fail, isActive: () => wrap.isConnected !== false, isHidden: () => Boolean(globalThis.document?.hidden) });
    return wrap;
  };

  const devices = async () => {
    const [c, k, report] = await Promise.all([api.get("/admin/monitoring/connectivity"), api.get("/admin/monitoring/compliance"), api.get("/admin/reports/non-compliant")]);
    const rows = report?.items ?? [];
    return h("div", { class: "stack" },
      h("h2", {}, "Contact with devices"), h("div", { class: "grid stats" }, stat("Online", c.online, { note: "Checked in during the last 15 minutes" }), stat("Quiet", c.stale, { note: "Last checked in 15 minutes to 24 hours ago", tone: c.stale ? "warn" : "" }), stat("Offline", c.offline, { note: "No contact for more than 24 hours", tone: c.offline ? "bad" : "" })),
      h("h2", {}, "Company requirements"), h("div", { class: "grid stats" }, stat("Meet the requirements", k.compliant, { href: "#/devices?compliance=compliant", note: "Compliant in their last report" }), stat("Do not meet them", k.nonCompliant, { href: "#/devices?compliance=non_compliant", note: "Not compliant in their last report", tone: k.nonCompliant ? "bad" : "" }), stat("Not known", k.unknown, { href: "#/devices?compliance=unknown", note: "No complete report yet", tone: k.unknown ? "warn" : "" })),
      k.topIssues?.length ? h("div", {}, h("h3", {}, "Most common problems"), h("ul", {}, k.topIssues.map((i) => h("li", {}, `${checkLabel(i.message).replace(/\.$/, "")}: ${count(i.count, "device")}`)))) : null,
      h("div", {}, h("h2", {}, "Devices that need attention"), h("p", { class: "muted" }, "Approved devices that fail a requirement, or whose last report is missing or too old. Access rules treat these as not compliant.")),
      simpleTable(count(rows.length, "device"), ["Device", "What is wrong", "How to fix it", "Last report"], rows.map((d) => {
        const fixes = [...new Set((d.failures ?? []).map((f) => checkFix(f.id)).filter(Boolean))];
        return [h("strong", { class: "nowrap" }, d.hostname), h("ul", { class: "plain" }, (d.failures ?? []).map((f) => h("li", {}, failureText(f)))), fixes.length ? h("ul", { class: "plain" }, fixes.map((f) => h("li", {}, f))) : "Review the device under Devices.", d.reportedAt ? timeEl(d.reportedAt) : "Never"];
      }), "Every approved device meets the requirements."));
  };

  const eventDetails = (r) => openDialog({ title: eventLabel(r.type), wide: true, body: h("div", { class: "stack" },
    eventAdvice(r.type) ? h("div", { class: "alert" }, eventAdvice(r.type)) : null,
    kv([["Severity", badge(r.severity)], ["Device", r.hostname], ["When", `${fmtExact(r.at)} (${fmtAgo(r.at)})`], ...(r.data ? detailPairs(r.data) : [["Message", r.message]]), ["Event code", h("code", {}, r.type)]])) });
  const events = () => dataTable({
    caption: "Warnings and problems, latest report first", searchLabel: "Search events", filters: [{ name: "severity", label: "Severity", options: mock ? ["high", "medium", "low"] : ["critical", "error", "warning"] }],
    columns: [{ label: "When", render: (r) => h("div", { class: "nowrap" }, timeEl(r.at), h("div", { class: "small muted" }, fmtAgo(r.at))) }, { label: "What happened", render: (r) => h("div", {}, h("strong", {}, eventLabel(r.type)), h("div", { class: "small muted break" }, r.data ? detailSummary(r.data) : r.message)) }, { label: "Device", render: (r) => h("span", { class: "nowrap" }, r.hostname ?? "—") }, { label: "Severity", render: (r) => badge(r.severity) }],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/monitoring/security-events", { q, severity: filters.severity, page, pageSize }),
    rowActions: (r) => [h("button", { type: "button", class: "btn sm", "aria-label": `Details of ${eventLabel(r.type)}, ${r.at}`, onclick: () => eventDetails(r) }, "Details")],
    emptyText: "No warnings. Events appear here when a device reports a blocked app, a changed setting or tampering.",
  }).el;
  const activity = () => dataTable({
    caption: "Newest first", searchLabel: "Search activity",
    columns: [{ label: "When", render: (r) => h("div", { class: "nowrap" }, timeEl(r.at), h("div", { class: "small muted" }, fmtAgo(r.at))) }, { label: "What happened", render: (r) => h("strong", {}, actionLabel(r.kind)) },
      { label: "About", render: (r) => (mock ? r.message : r.targetType && r.targetType !== "session" ? h("div", { class: "clip" }, h("div", {}, r.targetName ?? r.targetId ?? "—"), h("div", { class: "small muted" }, readable(r.targetType))) : "—") }, { label: "Result", render: (r) => badge(r.status) }],
    load: ({ q, page, pageSize }) => api.list("/admin/monitoring/activity", { q, page, pageSize }),
    emptyText: "Nothing has happened yet.",
  }).el;
  // The webhook is set up in the server's environment; here it is shown, tested and its deliveries are tried again.
  const KIND = { audit: "Audit entries", events: "Device events", alerts: "Alerts", test: "Test" };
  const told = (d) => (d.status === "delivered" ? toast("It arrived.") : toast(`It did not arrive. ${deliveryError(d.lastError)}.`, "error"));
  const alerts = async () => {
    const box = h("div");
    const table = dataTable({
      caption: "Deliveries, newest first", searchable: false, filters: [{ name: "status", label: "Status", options: ["pending", "delivered", "failed"] }],
      columns: [{ label: "When", render: (r) => h("div", { class: "nowrap" }, timeEl(r.createdAt), h("div", { class: "small muted" }, fmtAgo(r.createdAt))) }, { label: "What", render: (r) => h("div", {}, h("strong", {}, KIND[r.kind] ?? readable(r.kind)), h("div", { class: "small muted" }, count(r.items, "entry", "entries"))) },
        { label: "Status", render: (r) => badge(r.status, r.status === "delivered" ? "ok" : undefined) }, { label: "Detail", render: (r) => h("div", {}, deliveryError(r.lastError) ?? (r.status === "delivered" ? "Arrived" : "Not sent yet"), r.status === "pending" && r.attempts ? h("div", { class: "small muted" }, `Tried ${count(r.attempts, "time")}. Next: ${fmtExact(r.nextAttemptAt)}`) : null) }],
      load: ({ filters, page, pageSize }) => api.list("/admin/webhook/deliveries", { status: filters.status, page, pageSize }),
      rowActions: (r, reload) => r.status === "delivered" ? [] : [btn("Try now", () => run(() => api.post(`/admin/webhook/deliveries/${r.id}/retry`), { after: (d) => { told(d); reload(); return draw(); } }))],
      emptyText: "Nothing was sent yet.",
    });
    async function draw() {
      const s = await api.get("/admin/webhook");
      const on = s.state === "on", bad = s.state === "misconfigured" || s.failed > 0;
      replaceChildren(box, h("div", { class: `alert ${bad ? "bad" : on ? "ok" : ""} row between` }, h("div", {}, h("strong", {}, on ? `Sending to ${s.host}.` : s.state === "off" ? "Alerts to another system are off." : "The webhook is not used."),
        h("div", { class: "small" }, on ? `${s.sends.map((k) => KIND[k]).join(", ")}. ${s.lastDeliveredAt ? `Last delivery: ${fmtExact(s.lastDeliveredAt)}.` : "Nothing was delivered yet."} ${s.pending} waiting, ${s.failed} failed.` : s.problem ? `${s.problem}.` : "Set ALERT_WEBHOOK_URL and ALERT_WEBHOOK_SECRET on the server to turn them on.")),
        on ? btn("Send a test", () => run(() => api.post("/admin/webhook/test"), { after: (d) => { told(d); table.reload(); return draw(); } }), { sm: false }) : null));
      return s;
    }
    const s = await draw();
    return h("div", { class: "stack" }, box, s.state === "on" || s.pending + s.failed + s.delivered > 0 ? table.el : null);
  };
  return h("div", {}, pageHead("Monitoring", "Is the platform working, and do any devices need attention?"), tabs([
    { label: "Health", render: health }, { label: "Devices", render: devices }, { label: "Security events", render: events }, { label: "Activity", render: activity }, ...(!mock && ctx.can?.("webhook.manage") ? [{ label: "Alerts", render: alerts }] : [])], { initial: !mock && ctx.can?.("webhook.manage") || ctx.params?.tab !== "alerts" ? Math.max(0, TABS.indexOf(ctx.params?.tab)) : 0 }));
}
