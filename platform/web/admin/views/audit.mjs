// Audit: who did what, to what, and when. Search, filters, details of one event, and a download of what is shown.
import { h, fmtExact, fmtAgo, timeEl } from "/shared/dom.mjs";
import { dataTable, badge, formField, readForm, openDialog, toast, toastError, copyText, downloadText } from "/shared/ui.mjs";
import { actionLabel, detailSummary, detailPairs, AUDIT_CATEGORIES, readable } from "/shared/wording.mjs";
import { toCsv, collectPages } from "/shared/csv.mjs";
import { auditQuery, actorName, targetName, CSV_COLUMNS } from "/shared/audit-view.mjs";
import { pageHead, btn, kv } from "./util.mjs";

const PERIODS = [{ value: "24", label: "Last 24 hours" }, { value: "168", label: "Last 7 days" }, { value: "720", label: "Last 30 days" }];
export const MAX_EXPORT_ROWS = 10_000;
const toIso = (v) => { if (!v) return undefined; const d = new Date(v); return Number.isNaN(d.getTime()) ? undefined : d.toISOString(); };

export async function render(ctx) {
  const { api, me } = ctx;
  const extra = ctx.params?.target ? { targetId: ctx.params.target } : {};
  const only = h("div", { class: extra.targetId ? "alert row between" : "hidden", role: "status" });
  const setOnly = (name) => { only.replaceChildren(h("span", {}, "Showing only events about ", h("strong", {}, name), "."), btn("Show all events", () => ctx.go("#/audit"))); };
  if (extra.targetId) setOnly("one item");

  const who = (r) => h("span", { class: "clip", title: r.actor }, actorName(r, me));
  const about = (r) => h("div", { class: "clip", title: r.targetId ?? "" }, h("div", {}, targetName(r)), r.targetType && r.targetType !== "session" ? h("div", { class: "small muted" }, readable(r.targetType)) : null);

  function details(r) {
    const actions = [
      r.targetId && r.targetType !== "session" && !extra.targetId ? btn(`All events about ${r.targetName ?? "this item"}`, () => { handle.close(); ctx.go(`#/audit?target=${encodeURIComponent(r.targetId)}`); }, { sm: false }) : null,
      btn("Copy request id", async () => { toast((await copyText(r.requestId)) ? "Request id copied." : "Copy failed. Select the text and copy it manually."); }, { sm: false, disabled: !r.requestId }),
    ].filter(Boolean);
    const more = detailPairs(r.fields ?? null);
    const handle = openDialog({ title: actionLabel(r.action), wide: true, actions, body: h("div", { class: "stack" },
      kv([["Result", badge(r.outcome)], ["When", `${fmtExact(r.at)} (${fmtAgo(r.at)})`], ["Done by", actorName(r, me)], ["About", `${targetName(r)}${r.targetType ? ` (${readable(r.targetType).toLowerCase()})` : ""}`]]),
      r.outcome === "waiting" ? h("div", { class: "alert warn" }, "Not finished when this was recorded. The result here does not change later, because audit entries are never edited.") : null,
      h("h3", {}, "What was recorded"), more.length ? kv(more) : h("p", { class: r.detail ? "" : "muted" }, r.detail || "No further details."),
      h("h3", {}, "For support"), kv([["Event code", h("code", {}, r.action)], ["Done by id", r.actorId ? h("code", {}, r.actorId) : null], ["About id", r.targetId ? h("code", {}, r.targetId) : null], ["Network address", r.ip], ["Request id", r.requestId ? h("code", {}, r.requestId) : null]])) });
  }

  const load = ({ page, pageSize, ...view }) => api.list("/admin/audit", { ...auditQuery(view, extra), page, pageSize });
  const download = btn("Download CSV", async () => {
    download.disabled = true; download.textContent = "Preparing…";
    try {
      const view = table.query(), query = auditQuery(view, extra);
      query.to ??= new Date().toISOString(); // events recorded while the pages are read must not shift them
      const all = await collectPages((p) => api.list("/admin/audit", { ...query, ...p }), { max: MAX_EXPORT_ROWS });
      if (!all.items.length) { toast("There is nothing to download for these filters.", "error"); return; }
      downloadText(`audit-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(CSV_COLUMNS, all.items));
      toast(all.truncated ? `Downloaded the newest ${all.items.length} of ${all.total} events. Choose a shorter period to get the rest.` : `Downloaded ${all.items.length} event${all.items.length === 1 ? "" : "s"}.`);
    } catch (e) { toastError(e); } finally { download.disabled = false; download.textContent = "Download CSV"; }
  }, { sm: false, title: "Saves the events that match the search and filters, for a spreadsheet" });

  const table = dataTable({
    caption: "Newest first", searchLabel: "Search", pageSize: 20,
    filters: [{ name: "category", label: "Type of event", options: AUDIT_CATEGORIES }, { name: "outcome", label: "Result", options: [{ value: "success", label: "Success" }, { value: "failure", label: "Failure or refused" }, { value: "waiting", label: "Waiting" }] }, { name: "period", label: "Period", allLabel: "Any time", options: PERIODS }],
    columns: [
      { label: "When", render: (r) => h("div", { class: "nowrap" }, timeEl(r.at), h("div", { class: "small muted" }, fmtAgo(r.at))) },
      { label: "What happened", render: (r) => h("div", {}, h("strong", {}, actionLabel(r.action)), h("div", { class: "small muted" }, r.fields ? detailSummary(r.fields) : r.detail)) },
      { label: "Done by", render: who }, { label: "About", render: about }, { label: "Result", render: (r) => badge(r.outcome) },
    ],
    load: async (p) => {
      const res = await load(p);
      if (extra.targetId) { const named = res.items.find((r) => r.targetName); if (named) setOnly(named.targetName); }
      return res;
    },
    rowActions: (r) => [h("button", { type: "button", class: "btn sm", "aria-label": `Details of ${actionLabel(r.action)}, ${r.at}`, onclick: () => details(r) }, "Details")],
    tools: [download], emptyText: "No events have been recorded yet.",
    isFiltered: () => Boolean(extra.actor || extra.action || extra.from || extra.to),
    onClear: () => { form.reset(); for (const k of ["actor", "action", "from", "to"]) delete extra[k]; err.classList.add("hidden"); },
  });

  const err = h("div", { class: "alert bad hidden", role: "alert" });
  const form = h("form", { class: "toolbar", "aria-label": "More audit filters", onsubmit: (e) => {
    e.preventDefault(); const v = readForm(form);
    const from = toIso(v.from), to = toIso(v.to);
    if (from && to && from > to) { err.textContent = "The From time must be before the To time."; err.classList.remove("hidden"); return; }
    err.classList.add("hidden");
    Object.assign(extra, { actor: v.actor.trim(), action: v.action.trim(), from, to }); table.apply();
  } },
    formField({ name: "actor", label: "Done by", help: "A name or part of it" }), formField({ name: "from", label: "From", type: "datetime-local", help: "Your local time" }), formField({ name: "to", label: "To", type: "datetime-local", help: "Dates replace the period above" }),
    formField({ name: "action", label: "Event code starts with", help: "For example device. or policy." }),
    h("button", { type: "submit", class: "btn primary" }, "Apply"));
  table.el.firstChild.after(h("details", { class: "card more" }, h("summary", {}, "More filters: person, exact dates, event code"), err, form));
  return h("div", {}, pageHead("Audit", "Who did what, and when. Entries cannot be changed or deleted."), only, table.el);
}
