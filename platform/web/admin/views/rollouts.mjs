// Rollouts: live progress with pause, resume and rollback.
import { h, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, toast } from "/shared/ui.mjs";
import { ringLabel } from "/shared/wording.mjs";
import { pageHead, btn, run } from "./util.mjs";

export function progressCell(r) {
  const done = r.succeeded + r.failed;
  return h("div", { class: "progress-row" }, h("progress", { max: Math.max(1, r.total), value: done, "aria-label": `${r.name} progress` }, `${done} of ${r.total}`), h("span", { class: "small" }, r.kind === "policy" ? `${r.succeeded + r.failed} received it, ${r.failed} with problems, ${r.pending} waiting` : `${r.succeeded} installed, ${r.failed} failed, ${r.pending} waiting`));
}

export async function render(ctx) {
  const { api, can } = ctx;
  let hasActive = false;
  const control = (row, verb, label, danger, text) => btn(label, async () => {
    if (danger && !(await ctx.confirm({ title: `${label} "${row.name}"?`, danger: true, confirmLabel: label, message: text }))) return;
    await run(() => api.post(`/admin/rollouts/${row.id}/${verb}`), { ok: `Rollout ${verb === "rollback" ? "rolled back" : verb + "d"}.`, after: () => table.reload() });
  }, { kind: danger ? "danger" : "" });
  // A percentage rollout grows to the percentage entered here; a ring rollout moves to its next ring.
  const finish = (row) => btn("Finish", async () => {
    if (!(await ctx.confirm({ title: `Finish the rollout of ${row.name}?`, confirmLabel: "Finish", message: `${row.version[0].toUpperCase()}${row.version.slice(1)} becomes the active version for every assigned device.` }))) return;
    await run(() => api.post(`/admin/rollouts/${row.id}/advance`), { ok: "Rollout finished.", after: () => table.reload() });
  }, { kind: "primary" });
  const groups = (row) => row.rings && row.strategyType === "rings" ? h("div", { class: "small muted" }, Object.entries(row.rings).map(([k, n]) => `${ringLabel(k)}: ${n}`).join(", ")) : null;
  const advance = (row) => (row.strategyType === "percentage"
    ? formDialog({ title: `Advance ${row.name}`, submitLabel: "Advance", intro: `Currently offered to ${row.percent}% of targeted devices.`, fields: [{ name: "percent", label: "New percentage", type: "number", required: true, min: row.percent, max: 100, value: String(Math.min(100, Math.max(row.percent * 2, 10))) }],
      onSubmit: (v) => api.post(`/admin/rollouts/${row.id}/advance`, { percent: Number(v.percent) }) }).then((r) => { if (r) { toast("Rollout advanced."); table.reload(); } })
    : run(() => api.post(`/admin/rollouts/${row.id}/advance`), { ok: "Rollout advanced.", after: () => table.reload() }));
  const table = dataTable({
    caption: "Updates every 5 seconds while something is running", searchLabel: "Search rollouts", pageSize: 8,
    filters: [{ name: "status", label: "Status", options: ["running", "paused", "halted", "completed", "rolled_back"] }],
    columns: [{ label: "Rollout", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, `${r.applicationName} ${r.version} · started ${fmtDate(r.startedAt)}`)) }, { label: "Progress", render: (r) => h("div", {}, progressCell(r), groups(r)) }, { label: "Status", render: (r) => h("div", {}, badge(r.status), r.stage ? h("div", { class: "small muted" }, /%$/.test(r.stage) ? `offered to ${r.stage} of devices` : r.kind === "policy" ? `reached: ${r.stage}` : `stage: ${r.stage}`) : null) }],
    load: async (p) => { const res = await api.list("/admin/rollouts", { q: p.q, status: p.filters.status, page: p.page, pageSize: p.pageSize }); hasActive = res.items.some((r) => r.status === "running"); return res; },
    rowActions: (row) => can("rollout.control") ? [
      row.status === "running" && row.kind === "policy" && row.lastStage ? finish(row) : row.status === "running" && row.strategyType && !(row.strategyType === "percentage" && row.percent >= 100) ? btn("Advance", () => advance(row), { kind: "primary" }) : null,
      row.status === "running" ? control(row, "pause", "Pause", false) : null,
      row.status === "paused" ? control(row, "resume", "Resume", false) : null,
      row.kind === "policy" ? (["running", "paused", "halted"].includes(row.status) ? control(row, "rollback", "Roll back", true, `Every device returns to version ${row.previousVersion}. To try again, publish the version again.`) : null)
        : ["running", "paused", "halted", "completed"].includes(row.status) ? control(row, "rollback", "Roll back", true, "Devices that already installed this package are asked to return to the previous version. This cannot be undone.") : null,
    ] : [],
    emptyText: ctx.config.mock ? "No rollouts yet. Assigning a verified package from Packages starts one." : "No rollouts yet. Start one with Staged rollout on a verified package, or publish a policy in stages.",
  });
  const timer = setInterval(() => { if (hasActive && !document.hidden) table.reload({ quiet: true }); }, 5000);
  ctx.onLeave(() => clearInterval(timer));
  return h("div", {}, pageHead("Rollouts", "Changes that reach devices in stages: watch them, and stop or undo them. Running ones update every 5 seconds.", btn("Refresh", () => table.reload(), { sm: false })), table.el);
}
