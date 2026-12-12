// Audit: search with filters.
import { h, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge, formField, readForm } from "/shared/ui.mjs";
import { pageHead, card } from "./util.mjs";

const toIso = (v) => { if (!v) return undefined; const d = new Date(v); return Number.isNaN(d.getTime()) ? undefined : d.toISOString(); };

export async function render(ctx) {
  const { api } = ctx;
  const extra = {};
  const table = dataTable({
    caption: "Audit events (newest first)", searchLabel: "Search all fields",
    filters: [{ name: "outcome", label: "Outcome", options: ["success", "failure"] }],
    columns: [{ label: "When", render: (r) => fmtDate(r.at) }, { label: "Actor", key: "actor" }, { label: "Action", render: (r) => h("code", {}, r.action) }, { label: "Target", key: "target" },
      { label: "Outcome", render: (r) => badge(r.outcome) }, { label: "Detail", render: (r) => h("span", {}, r.detail || "—", r.requestId ? h("div", { class: "small muted" }, `request ${r.requestId}`) : null) }],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/audit", { q, outcome: filters.outcome, ...extra, page, pageSize }),
    pageSize: 15,
  });
  const form = h("form", { class: "toolbar", "aria-label": "Audit filters", onsubmit: (e) => {
    e.preventDefault(); const v = readForm(form);
    extra.actor = v.actor.trim(); extra.action = v.action.trim(); extra.from = toIso(v.from); extra.to = toIso(v.to); table.reload();
  } },
    formField({ name: "actor", label: "Actor contains" }), formField({ name: "action", label: "Action starts with", placeholder: "device. or policy." }),
    formField({ name: "from", label: "From", type: "datetime-local" }), formField({ name: "to", label: "To", type: "datetime-local" }),
    h("button", { type: "submit", class: "btn primary" }, "Apply filters"),
    h("button", { type: "button", class: "btn", onclick: () => { form.reset(); for (const k of ["actor", "action", "from", "to"]) delete extra[k]; table.reload(); } }, "Clear"));
  return h("div", {}, pageHead("Audit", "Who did what, when, and the request id to trace it."), card("", form), h("div", { class: "stack" }, table.el));
}
