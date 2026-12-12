// Policies: edit -> validate -> check conflicts -> publish a new version -> assign -> roll back.
import { h, fmtDate, replaceChildren } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, openDialog, toast, toastError } from "/shared/ui.mjs";
import { pageHead, btn, card, run, targetLabel, json } from "./util.mjs";

// Parses editor text; returns { value } or { error }.
export function parsePolicyText(text) {
  try { const v = JSON.parse(text); if (!v || typeof v !== "object" || Array.isArray(v)) return { error: "Policy content must be a JSON object, for example {\"screenLockMinutes\": 10}." }; return { value: v }; }
  catch (e) { return { error: `Not valid JSON: ${e.message}` }; }
}

export async function render(ctx) {
  return ctx.rest[0] ? detail(ctx, ctx.rest[0]) : list(ctx);
}

async function list(ctx) {
  const { api, can } = ctx;
  const create = () => formDialog({
    title: "New policy", submitLabel: "Create policy", intro: "Content is JSON, for example {\"diskEncryption\": true, \"screenLockMinutes\": 10}.",
    fields: [{ name: "name", label: "Name", required: true }, { name: "description", label: "Description" }, { name: "content", label: "Initial content (JSON)", type: "textarea", value: "{\n  \"screenLockMinutes\": 10\n}" }],
    onSubmit: (v) => { const p = parsePolicyText(v.content); if (p.error) throw new Error(p.error); return api.post("/admin/policies", { name: v.name, description: v.description, content: p.value }); },
  }).then((r) => r && ctx.go(`#/policies/${r.id}`));
  const table = dataTable({
    caption: "Policies", searchLabel: "Search policies",
    columns: [{ label: "Name", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, r.description)) }, { label: "Versions", key: "versionCount" }, { label: "Assigned to", render: (r) => r.assignments.map((a) => targetLabel(a)).join(", ") || "Nobody" }],
    load: ({ q, page, pageSize }) => api.list("/admin/policies", { q, page, pageSize }),
    rowActions: (row) => [btn("Open", () => ctx.go(`#/policies/${row.id}`), { kind: "primary" })],
  });
  return h("div", {}, pageHead("Policies", "Versioned device settings. Every change is a new version you can roll back to.", can("policy.write") ? btn("New policy", create, { kind: "primary", sm: false }) : null), table.el);
}

async function detail(ctx, id) {
  const { api, can } = ctx;
  let policy = await api.get(`/admin/policies/${id}`);
  const [depts, people] = await Promise.all([api.list("/admin/departments"), api.list("/admin/employees", { status: "active", pageSize: 100 })]);
  const root = h("div", { class: "stack" });

  function draw() {
    const active = policy.versions.find((v) => v.id === policy.activeVersionId) ?? policy.versions.at(-1);
    const canWrite = can("policy.write");

    // ----- editor: validate -> conflicts -> publish -----
    const ta = h("textarea", { id: "policy-editor", rows: 12, "aria-label": "Policy content (JSON)", readonly: !canWrite }, json(active.content));
    const note = h("input", { id: "policy-note", type: "text", placeholder: "What changed and why", "aria-label": "Change note", disabled: !canWrite });
    const result = h("div", { "aria-live": "polite" });
    const publish = h("button", { type: "button", class: "btn primary", disabled: true }, "Publish new version");
    const state = { validatedText: null };
    const stale = () => { state.validatedText = null; publish.disabled = true; };
    ta.addEventListener("input", stale);

    const show = (...nodes) => replaceChildren(result, ...nodes);
    const issueList = (title, items, kind) => items.length ? h("div", { class: `alert ${kind}` }, h("strong", {}, title), h("ul", {}, items.map((i) => h("li", {}, i.path ? h("code", {}, i.path) : null, i.path ? ": " : "", i.message)))) : null;

    async function validateStep() {
      const parsed = parsePolicyText(ta.value);
      if (parsed.error) { stale(); show(h("div", { class: "alert bad", role: "alert" }, parsed.error)); return null; }
      let v;
      try { v = await api.post("/admin/policies/validate", { content: parsed.value }); } catch (e) { toastError(e); return null; }
      if (!v.valid) { stale(); show(issueList("Validation failed", v.errors, "bad"), issueList("Warnings", v.warnings ?? [], "warn")); return null; }
      return { parsed, v };
    }
    async function conflictsStep(parsed) {
      const c = await api.post(`/admin/policies/${policy.id}/conflicts`, { content: parsed.value });
      return c.conflicts ?? [];
    }
    const checkBtn = btn("Validate and check conflicts", async () => {
      const ok = await validateStep(); if (!ok) return;
      let conflicts; try { conflicts = await conflictsStep(ok.parsed); } catch (e) { toastError(e); return; }
      state.validatedText = ta.value; publish.disabled = !canWrite;
      show(h("div", { class: "alert ok", role: "status" }, "Valid. ", conflicts.length ? `${conflicts.length} conflict(s) with other policies. Review before publishing.` : "No conflicts with other policies."),
        issueList("Warnings", ok.v.warnings ?? [], "warn"), issueList("Conflicts", conflicts.map((c) => ({ path: c.path, message: c.message })), "warn"));
    }, { kind: "", sm: false });
    publish.addEventListener("click", async () => {
      if (state.validatedText !== ta.value) { toast("Validate again after editing.", "error"); return; }
      const ok = await ctx.confirm({ title: "Publish new version?", confirmLabel: "Publish", message: `This creates version ${policy.versions.length + 1} of "${policy.name}" and makes it the active version.` });
      if (!ok) return;
      await run(() => api.post(`/admin/policies/${policy.id}/versions`, { content: JSON.parse(ta.value), note: note.value }), { ok: (v) => `Version ${v?.number} published.`, after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
    });

    // ----- versions -----
    const versions = h("div", { class: "table-wrap" }, h("table", {}, h("caption", {}, `Versions of ${policy.name}`),
      h("thead", {}, h("tr", {}, ["Version", "Created", "By", "Note", "State"].map((t) => h("th", { scope: "col" }, t)), h("th", { scope: "col" }, "Actions"))),
      h("tbody", {}, [...policy.versions].reverse().map((v) => h("tr", {},
        h("td", {}, `v${v.number}`), h("td", {}, fmtDate(v.createdAt)), h("td", {}, v.createdBy), h("td", {}, v.note || "—"), h("td", {}, v.id === policy.activeVersionId ? badge("active", "ok") : badge("older")),
        h("td", { class: "actions" }, h("div", { class: "row" },
          btn("View", () => openDialog({ title: `${policy.name} v${v.number}`, body: h("pre", { class: "mono" }, json(v.content)) })),
          v.id !== policy.activeVersionId ? btn("Compare to active", async () => { try { const d = await api.get(`/admin/policies/${policy.id}/diff`, { from: v.id, to: policy.activeVersionId }); showDiff(v, active, d); } catch (e) { toastError(e); } }) : null,
          v.id !== policy.activeVersionId && can("policy.rollback") ? btn("Roll back to this", async () => {
            if (!(await ctx.confirm({ title: `Roll back to v${v.number}?`, danger: true, confirmLabel: "Roll back", message: `Agents will receive the content of v${v.number} as a new active version. Nothing is deleted.` }))) return;
            await run(() => api.post(`/admin/policies/${policy.id}/rollback`, { versionId: v.id }), { ok: (r) => `Rolled back. v${r?.number} is now active.`, after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
          }, { kind: "danger" }) : null)))))));

    function showDiff(from, to, d) {
      const rows = d.changes.length ? d.changes.map((c) => h("div", { class: c.type }, c.type === "added" ? `+ ${c.path}: ${JSON.stringify(c.after)}` : c.type === "removed" ? `- ${c.path}: ${JSON.stringify(c.before)}` : `~ ${c.path}: ${JSON.stringify(c.before)} -> ${JSON.stringify(c.after)}`)) : [h("div", {}, "No differences.")];
      openDialog({ title: `v${from.number} compared to v${to.number}`, body: h("div", { class: "diff", role: "region", "aria-label": "Differences" }, rows) });
    }

    // ----- assignments -----
    const sets = { all: [{ value: "*", label: "Everyone" }], department: depts.items.map((d) => ({ value: d.id, label: d.name })), employee: people.items.map((p) => ({ value: p.id, label: p.name })), os: ["windows", "macos", "linux"].map((o) => ({ value: o, label: o })) };
    const typeSel = h("select", { id: "as-type", "aria-label": "Target type" }, Object.keys(sets).map((k) => h("option", { value: k }, k === "all" ? "All devices" : k)));
    const tSel = h("select", { id: "as-target", "aria-label": "Target" });
    const fill = () => replaceChildren(tSel, sets[typeSel.value].map((o) => h("option", { value: o.value }, o.label)));
    typeSel.addEventListener("change", fill); fill();
    const assignBox = card("Assignments", policy.assignments.length ? h("ul", {}, policy.assignments.map((a) => h("li", {}, targetLabel(a)))) : h("p", { class: "muted" }, "Not assigned to anyone yet."),
      can("policy.assign") ? h("div", { class: "row" }, typeSel, tSel, btn("Assign active version", async () => {
        const t = { type: typeSel.value, id: tSel.value };
        await run(() => api.post(`/admin/policies/${policy.id}/assign`, { versionId: policy.activeVersionId, target: t }), { ok: "Assigned.", after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
      }, { kind: "primary" })) : null);

    replaceChildren(root,
      pageHead(policy.name, policy.description, btn("All policies", () => ctx.go("#/policies"), { sm: false })),
      card(canWrite ? "Edit, validate and publish" : "Current content (read only)",
        h("p", { class: "muted" }, `Editing from active version v${active.number}. Flow: validate, review conflicts, then publish a new version.`),
        h("div", { class: "field" }, h("label", { for: "policy-editor" }, "Policy content (JSON)"), ta),
        canWrite ? h("div", { class: "field" }, h("label", { for: "policy-note" }, "Change note"), note) : null,
        canWrite ? h("div", { class: "row" }, checkBtn, publish) : null, result),
      assignBox, card("Version history", versions));
  }
  draw();
  return root;
}
