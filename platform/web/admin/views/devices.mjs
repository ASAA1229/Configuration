// Devices: inventory with compliance and check-in, plus approve / reject / suspend / revoke.
import { h, fmtAgo, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge, openDialog } from "/shared/ui.mjs";
import { RINGS, checkFix, checkLabel, count } from "/shared/wording.mjs";
import { pageHead, btn, run, kv, historyButton } from "./util.mjs";

export const DEVICE_ACTIONS = [
  // verb, role action, statuses where it applies, danger, confirm text
  { verb: "approve", action: "device.approve", from: ["pending", "suspended"], label: "Approve", danger: false },
  { verb: "reject", action: "device.reject", from: ["pending"], label: "Reject", danger: true, text: "The device will not be allowed to enroll." },
  { verb: "suspend", action: "device.suspend", from: ["approved"], label: "Suspend", danger: true, text: "The device will stop receiving software and be flagged until it is approved again." },
  { verb: "revoke", action: "device.revoke", from: ["approved", "suspended"], label: "Revoke", danger: true, text: "The device loses its credentials and must enroll again with a new token." },
];

// Builds the action buttons for a device row; shared with the enrollment view.
export function deviceActionButtons(ctx, row, after) {
  return DEVICE_ACTIONS.filter((a) => ctx.can(a.action) && a.from.includes(row.status)).map((a) => btn(a.label, async () => {
    if (a.danger && !(await ctx.confirm({ title: `${a.label} ${row.name}?`, message: a.text, danger: true, confirmLabel: a.label }))) return;
    await run(() => ctx.api.post(`/admin/devices/${row.id}/${a.verb}`), { ok: `${row.name}: ${a.verb} done.`, after });
  }, { kind: a.danger ? "danger" : "primary" }));
}

export function complianceCell(r) {
  return h("div", {}, badge(r.compliance), r.complianceIssues?.length ? h("div", { class: "small muted" }, count(r.complianceIssues.length, "problem")) : null);
}

export async function render(ctx) {
  const { api } = ctx;
  const showDetail = async (row) => {
    const d = await api.get(`/admin/devices/${row.id}`);
    const ring = ctx.can("device.ring") && !ctx.config?.mock ? h("select", { id: "device-ring", "aria-label": "Rollout group", onchange: (e) => run(() => api.patch(`/admin/devices/${d.id}`, { ring: e.target.value }), { ok: "Rollout group saved." }) },
      [["auto", "Chosen automatically"], ...Object.entries(RINGS)].map(([v, t]) => h("option", { value: v, selected: (d.ring ?? "auto") === v }, v === "all" ? "last (all devices)" : t))) : null;
    const handle = openDialog({ title: d.name, wide: true, actions: [historyButton(ctx, d.id, () => handle.close())].filter(Boolean), body: h("div", { class: "stack" }, kv([
      ["Owner", d.ownerName], ["Operating system", `${d.os} ${d.osVersion}`], ["Status", badge(d.status)], ["Compliance", badge(d.compliance)],
      ["Last check-in", d.lastCheckInAt ? `${fmtDate(d.lastCheckInAt)} (${fmtAgo(d.lastCheckInAt)})` : "never"], ["Enrolled", fmtDate(d.enrolledAt)],
      ...(ring ? [["Rollout group", ring]] : []),
      ["Flagged", d.flagged ? `Yes: ${d.flagReason ?? ""}` : "No"],
    ]), h("h3", {}, "Problems found"), d.complianceIssues?.length ? h("ul", {}, d.complianceIssues.map((i) => h("li", {}, h("strong", {}, i.code ? checkLabel(i.code) : i.message), i.code && i.message !== i.code ? `: ${i.message}` : "", checkFix(i.code) ? h("div", { class: "small muted" }, checkFix(i.code)) : null))) : h("p", { class: "muted" }, "None reported.")) });
  };
  const table = dataTable({
    caption: "Devices", searchLabel: "Search devices",
    filters: [{ name: "status", label: "Status", options: ["pending", "approved", "suspended", "revoked", "rejected"], value: ctx.params?.status }, { name: "compliance", label: "Compliance", options: ["compliant", "non_compliant", "unknown"], value: ctx.params?.compliance }, { name: "os", label: "OS", options: ["windows", "macos", "linux"] }],
    columns: [
      { label: "Device", render: (r) => h("div", {}, h("strong", {}, r.name), r.flagged ? [" ", badge("flagged", "bad")] : null) },
      { label: "Owner", render: (r) => r.ownerName || "—" }, { label: "OS", render: (r) => `${r.os} ${r.osVersion}` },
      { label: "Compliance", render: complianceCell }, { label: "Last check-in", render: (r) => fmtAgo(r.lastCheckInAt) }, { label: "Status", render: (r) => badge(r.status) },
    ],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/devices", { q, ...filters, page, pageSize }),
    rowActions: (row, reload) => [btn("Details", () => run(() => showDetail(row))), ...deviceActionButtons(ctx, row, reload)],
    emptyText: "No devices yet. Issue a token under Enrollment so an employee can register one.",
  });
  return h("div", {}, pageHead("Devices", "Every enrolled device: compliance, last check-in and approval."), table.el);
}
