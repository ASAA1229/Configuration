// Rollouts: live progress with pause, resume and rollback.
import { h, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge } from "/shared/ui.mjs";
import { pageHead, btn, run } from "./util.mjs";

export function progressCell(r) {
  const done = r.succeeded + r.failed;
  return h("div", { class: "progress-row" }, h("progress", { max: Math.max(1, r.total), value: done, "aria-label": `${r.name} progress` }, `${done} of ${r.total}`), h("span", { class: "small" }, `${r.succeeded} ok, ${r.failed} failed, ${r.pending} pending`));
}

export async function render(ctx) {
  const { api, can } = ctx;
  let hasActive = false;
  const control = (row, verb, label, danger, text) => btn(label, async () => {
    if (danger && !(await ctx.confirm({ title: `${label} "${row.name}"?`, danger: true, confirmLabel: label, message: text }))) return;
    await run(() => api.post(`/admin/rollouts/${row.id}/${verb}`), { ok: `Rollout ${verb === "rollback" ? "rolled back" : verb + "d"}.`, after: () => table.reload() });
  }, { kind: danger ? "danger" : "" });
  const table = dataTable({
    caption: "Rollouts (refreshes every 5 seconds while something is running)", searchLabel: "Search rollouts", pageSize: 8,
    filters: [{ name: "status", label: "Status", options: ["running", "paused", "halted", "completed", "rolled_back"] }],
    columns: [{ label: "Rollout", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, `${r.applicationName} ${r.version} · started ${fmtDate(r.startedAt)}`)) }, { label: "Progress", render: progressCell }, { label: "Status", render: (r) => badge(r.status) }],
    load: async (p) => { const res = await api.list("/admin/rollouts", { q: p.q, status: p.filters.status, page: p.page, pageSize: p.pageSize }); hasActive = res.items.some((r) => r.status === "running"); return res; },
    rowActions: (row) => can("rollout.control") ? [
      row.status === "running" ? control(row, "pause", "Pause", false) : null,
      row.status === "paused" ? control(row, "resume", "Resume", false) : null,
      ["running", "paused", "halted", "completed"].includes(row.status) ? control(row, "rollback", "Roll back", true, "Devices that already installed this package are asked to return to the previous version. This cannot be undone.") : null,
    ] : [],
    emptyText: "No rollouts yet. Assigning a verified package from Packages starts one.",
  });
  const timer = setInterval(() => { if (hasActive && !document.hidden) table.reload(); }, 5000);
  ctx.onLeave(() => clearInterval(timer));
  return h("div", {}, pageHead("Rollouts", "Watch package deployments and stop or undo them.", btn("Refresh", () => table.reload(), { sm: false })), table.el);
}
