// Applications: catalog CRUD, versions, lifecycle and availability rules.
import { h, fmtDate } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, openDialog, simpleTable, toast } from "/shared/ui.mjs";
import { pageHead, btn, run, kv } from "./util.mjs";

const LIFECYCLE_NEXT = { draft: ["published", "retired"], published: ["deprecated", "retired"], deprecated: ["published", "retired"], retired: [] };
const PLATFORMS = ["windows", "macos", "linux"];

export async function render(ctx) {
  const { api, can } = ctx;
  const canWrite = can("application.write");

  const appFields = (a = {}) => [
    { name: "name", label: "Name", required: true, value: a.name ?? "" }, { name: "vendor", label: "Vendor", value: a.vendor ?? "" },
    { name: "category", label: "Category", value: a.category ?? "General" }, { name: "description", label: "Description", type: "textarea", rows: 3, value: a.description ?? "" },
  ];
  const create = () => formDialog({ title: "Add application", submitLabel: "Create (as draft)", fields: appFields(), onSubmit: (v) => api.post("/admin/applications", v) }).then((r) => { if (r) { toast(`${r.name} added as a draft. Publish it to show it to employees.`); table.reload(); } });
  const edit = (row) => formDialog({ title: `Edit ${row.name}`, fields: appFields(row), onSubmit: (v) => api.put(`/admin/applications/${row.id}`, v) }).then((r) => { if (r) { toast(`${r.name}: changes saved.`); table.reload(); } });

  async function lifecycle(row, to, after) {
    const danger = to === "retired" || to === "deprecated";
    if (danger && !(await ctx.confirm({ title: `${to === "retired" ? "Retire" : "Deprecate"} ${row.name}?`, danger: true, confirmLabel: to === "retired" ? "Retire" : "Deprecate", message: to === "retired" ? "Employees will no longer see this application in the portal. This cannot be undone." : "Employees will see it marked deprecated and are encouraged to move off it." }))) return;
    await run(() => api.post(`/admin/applications/${row.id}/lifecycle`, { lifecycle: to }), { ok: `${row.name} is now ${to}.`, after: async () => { table.reload(); await after?.(); } });
  }
  async function remove(row) {
    if (!(await ctx.confirm({ title: `Delete ${row.name}?`, danger: true, confirmLabel: "Delete", typeToConfirm: row.name, message: "The catalog entry and its versions are removed." }))) return;
    await run(() => api.del(`/admin/applications/${row.id}`), { ok: "Application deleted.", after: () => table.reload() });
  }

  async function detail(row) {
    const [a, { items: departments }] = await Promise.all([api.get(`/admin/applications/${row.id}`), api.lookup("/admin/departments", { pageSize: 500 })]);
    const body = h("div", { class: "stack" });
    const avail = a.availability ?? { all: false, departments: [], platforms: PLATFORMS };
    const allBox = h("input", { type: "checkbox", id: "av-all", checked: Boolean(avail.all), disabled: !canWrite });
    const deptBoxes = departments.map((d) => h("label", { class: "inline-field" }, h("input", { type: "checkbox", value: d.id, checked: avail.departments.includes(d.id), disabled: !canWrite, dataset: { kind: "dept" } }), d.name));
    const platBoxes = PLATFORMS.map((p) => h("label", { class: "inline-field" }, h("input", { type: "checkbox", value: p, checked: (avail.platforms ?? []).includes(p), disabled: !canWrite, dataset: { kind: "plat" } }), p));
    const availBox = h("div", { class: "card" }, h("h3", {}, "Availability rules"),
      h("div", { class: "field" }, h("label", { class: "inline-field", for: "av-all" }, allBox, "Available to every department")),
      h("fieldset", { class: "field" }, h("legend", { class: "label" }, "Or only these departments"), h("div", { class: "checks" }, deptBoxes)),
      h("fieldset", { class: "field" }, h("legend", { class: "label" }, "Platforms"), h("div", { class: "checks" }, platBoxes)),
      canWrite ? btn("Save rules", async () => {
        const pick = (k) => [...availBox.querySelectorAll(`input[data-kind="${k}"]`)].filter((i) => i.checked).map((i) => i.value);
        await run(() => api.put(`/admin/applications/${a.id}/availability`, { all: allBox.checked, departments: pick("dept"), platforms: pick("plat") }), { ok: "Availability rules saved." });
      }, { kind: "primary" }) : null);
    body.append(
      kv([["Vendor", a.vendor], ["Category", a.category], ["Lifecycle", badge(a.lifecycle)], ["Description", a.description]]),
      h("div", { class: "row" }, can("application.lifecycle") ? LIFECYCLE_NEXT[a.lifecycle].map((to) => btn(to === "published" ? (a.lifecycle === "draft" ? "Publish" : "Restore to published") : to === "deprecated" ? "Deprecate" : "Retire", () => lifecycle(a, to, () => { handle.close(); detail(a); }), { kind: to === "retired" ? "danger" : "primary" })) : null),
      h("h3", {}, "Versions"),
      simpleTable(`Versions of ${a.name}`, ["Version", "Status", "Released", "Package"], a.versions.map((v) => [h("strong", {}, v.version), badge(v.status), fmtDate(v.releasedAt), v.packageId ? h("code", { class: "break" }, v.packageId) : "—"]), "No versions yet. Upload a package under Packages to add one."),
      canWrite ? btn("Add version", () => formDialog({ title: `Add version to ${a.name}`, fields: [{ name: "version", label: "Version (for example 1.2.3)", required: true }], onSubmit: (v) => api.post(`/admin/applications/${a.id}/versions`, v) }).then((r) => { if (r) { toast("Version added."); handle.close(); detail(a); table.reload(); } })) : null,
      availBox);
    const handle = openDialog({ title: a.name, body, wide: true });
  }

  const table = dataTable({
    caption: "Application catalog", searchLabel: "Search applications",
    filters: [{ name: "lifecycle", label: "Lifecycle", options: ["draft", "published", "deprecated", "retired"] }],
    columns: [{ label: "Name", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, r.vendor)) }, { label: "Category", key: "category" }, { label: "Lifecycle", render: (r) => badge(r.lifecycle) }, { label: "Versions", render: (r) => r.versions?.map((v) => v.version).join(", ") || "—" }],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/applications", { q, lifecycle: filters.lifecycle, page, pageSize }),
    rowActions: (row) => [btn("Open", () => run(() => detail(row))), canWrite ? btn("Edit", () => edit(row)) : null,
      can("application.lifecycle") && row.lifecycle !== "retired" && row.lifecycle !== "published" ? btn("Publish", () => lifecycle(row, "published")) : null,
      canWrite && row.lifecycle !== "published" ? btn("Delete", () => remove(row), { kind: "danger" }) : null],
    emptyText: canWrite ? "No applications yet. Choose Add application to start the catalog." : "No applications yet.",
  });
  return h("div", {}, pageHead("Applications", "The catalog employees can install from. Draft apps are invisible to them.", canWrite ? btn("Add application", create, { kind: "primary", sm: false }) : null), table.el);
}
