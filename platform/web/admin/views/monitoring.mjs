// Monitoring: health, connectivity, compliance summary, security events, install/update activity.
import { h, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge, tabs } from "/shared/ui.mjs";
import { pageHead, card } from "./util.mjs";

const stat = (label, value, kind) => h("div", { class: "card" }, h("div", { class: "muted small" }, label), h("div", { class: "stat" }, String(value ?? "—")), kind ? badge(kind) : null);

export async function render(ctx) {
  const { api } = ctx;
  const health = async () => {
    const d = await api.get("/admin/monitoring/health");
    return h("div", { class: "stack" }, h("p", {}, "Overall: ", badge(d.status), " ", h("span", { class: "muted small" }, `checked ${fmtDate(d.checkedAt)}`)),
      h("div", { class: "table-wrap" }, h("table", {}, h("caption", {}, "Components"), h("thead", {}, h("tr", {}, ["Component", "Status", "Detail"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, d.components.map((c) => h("tr", {}, h("td", {}, c.name), h("td", {}, badge(c.status)), h("td", {}, c.detail ?? "—")))))));
  };
  const posture = async () => {
    const [c, k] = await Promise.all([api.get("/admin/monitoring/connectivity"), api.get("/admin/monitoring/compliance")]);
    return h("div", { class: "stack" },
      h("h2", {}, "Connectivity"), h("div", { class: "grid cols-3" }, stat("Online (under 15 min)", c.online, "online"), stat("Stale (under 24 h)", c.stale, "stale"), stat("Offline", c.offline, "offline")),
      h("h2", {}, "Compliance"), h("div", { class: "grid cols-3" }, stat("Compliant", k.compliant, "compliant"), stat("Non-compliant", k.nonCompliant, "non_compliant"), stat("Unknown", k.unknown, "unknown")),
      h("h3", {}, "Most common issues"), k.topIssues?.length ? h("ul", {}, k.topIssues.map((i) => h("li", {}, `${i.message} (${i.count})`))) : h("p", { class: "muted" }, "No issues reported."));
  };
  const events = () => dataTable({
    caption: "Security events", searchLabel: "Search events", filters: [{ name: "severity", label: "Severity", options: ["high", "medium", "low"] }],
    columns: [{ label: "When", render: (r) => fmtDate(r.at) }, { label: "Severity", render: (r) => badge(r.severity) }, { label: "Type", key: "type" }, { label: "Message", key: "message" }],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/monitoring/security-events", { q, severity: filters.severity, page, pageSize }),
  }).el;
  const activity = () => dataTable({
    caption: "Install and update activity", searchLabel: "Search activity",
    columns: [{ label: "When", render: (r) => fmtDate(r.at) }, { label: "Event", key: "kind" }, { label: "Detail", key: "message" }, { label: "Status", render: (r) => badge(r.status) }],
    load: ({ q, page, pageSize }) => api.list("/admin/monitoring/activity", { q, page, pageSize }),
  }).el;
  return h("div", {}, pageHead("Monitoring", "Platform health and fleet posture."), tabs([
    { label: "Health", render: health }, { label: "Connectivity and compliance", render: posture }, { label: "Security events", render: events }, { label: "Install activity", render: activity }]));
}
