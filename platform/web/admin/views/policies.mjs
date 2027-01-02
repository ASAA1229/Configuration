// Policies: edit -> validate -> check conflicts -> publish a new version -> assign -> roll back.
import { h, fmtDate, replaceChildren } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, openDialog, confirmDialog, toast, toastError, simpleTable } from "/shared/ui.mjs";
import { ringLabel } from "/shared/wording.mjs";
import { pageHead, btn, card, run, targetLabel, json } from "./util.mjs";

// Parses editor text; returns { value } or { error }.
export function parsePolicyText(text) {
  try { const v = JSON.parse(text); if (!v || typeof v !== "object" || Array.isArray(v)) return { error: "Policy content must be a JSON object, for example {\"screenLockMinutes\": 10}." }; return { value: v }; }
  catch (e) { return { error: `Not valid JSON: ${e.message}` }; }
}

export async function render(ctx) {
  return ctx.rest[0] ? detail(ctx, ctx.rest[0]) : list(ctx);
}

// True when the server filed a change request instead of applying the change (four-eyes approval).
const filed = (r) => Boolean(r && r.kind && r.status === "pending");
const FILED = "Sent for approval. A different administrator must approve it under Policies before it takes effect.";
const changeLine = (c) => { const kind = c.type ?? ({ add: "added", remove: "removed" }[c.op] ?? "changed"); return h("div", { class: kind }, kind === "added" ? `+ ${c.path}: ${JSON.stringify(c.after)}` : kind === "removed" ? `- ${c.path}: ${JSON.stringify(c.before)}` : `~ ${c.path}: ${JSON.stringify(c.before)} -> ${JSON.stringify(c.after)}`); };

// Change requests: review the difference, then approve or reject (someone else's) or withdraw (your own).
function changeRequests(ctx, onApplied) {
  const { api, can } = ctx;
  const table = dataTable({
    caption: "Policy change requests", searchable: false, pageSize: 5,
    filters: [{ name: "status", label: "Request status", options: ["pending", "approved", "rejected", "withdrawn"] }],
    columns: [{ label: "Policy", key: "policyName" }, { label: "Change", render: (r) => (r.kind === "rollback" ? `Roll back to v${r.rollbackTo}` : r.kind === "create" ? "Create" : r.rollout ? "New version, in stages" : "New version") }, { label: "Requested", render: (r) => h("div", {}, fmtDate(r.requestedAt), h("div", { class: "small muted" }, r.requestedBy === ctx.me ? "by you" : `by ${r.requestedBy}`)) }, { label: "Note", render: (r) => r.note || "—" }, { label: "Status", render: (r) => badge(r.status) }],
    load: ({ filters, page, pageSize }) => api.list("/admin/policy-changes", { status: filters.status, page, pageSize }),
    rowActions: (row, reload) => [btn("Review", () => review(row, reload), { kind: row.status === "pending" ? "primary" : "" })],
    emptyText: "No change requests.",
  });
  async function review(row, reload) {
    let r; try { r = await api.get(`/admin/policy-changes/${row.id}`); } catch (e) { toastError(e); return; }
    const act = (verb, body, ok) => run(() => api.post(`/admin/policy-changes/${r.id}/${verb}`, body), { ok, after: () => { handle.close(); reload(); onApplied(); } });
    const open = r.status === "pending" && can("policy.write"), mine = r.requestedBy === ctx.me;
    const actions = !open ? [] : mine ? [btn("Withdraw request", () => act("withdraw", {}, "Request withdrawn."), { kind: "danger", sm: false })] : [
      btn("Reject", () => formDialog({ title: "Reject this change?", submitLabel: "Reject", fields: [{ name: "reason", label: "Reason", required: true }], onSubmit: (v) => api.post(`/admin/policy-changes/${r.id}/reject`, v) }).then((x) => { if (x) { toast("Change rejected."); handle.close(); reload(); } }), { kind: "danger", sm: false }),
      btn("Approve and apply", async () => { if (await confirmDialog({ title: "Approve this change?", confirmLabel: "Approve", message: r.rollout ? `The new version of ${r.policyName} starts to reach devices in stages.` : `It takes effect on ${r.policyName} immediately.` })) await act("approve", {}, "Change approved and applied."); }, { kind: "primary", sm: false, disabled: r.stale })];
    const handle = openDialog({ title: `${r.policyName}: change request`, wide: true, actions, body: h("div", { class: "stack" },
      r.stale ? h("div", { class: "alert warn", role: "alert" }, "The policy changed after this request was filed, so it can no longer be approved. File a new request.") : null,
      open && mine ? h("div", { class: "alert" }, "You filed this request, so a different administrator must approve it.") : null,
      h("p", {}, badge(r.status), r.decisionNote ? ` ${r.decisionNote}` : ""), h("h3", {}, "What changes compared with the active version"),
      h("div", { class: "diff", role: "region", "aria-label": "Differences" }, r.changes.length ? r.changes.map(changeLine) : h("div", {}, "No differences."))) });
  }
  return table;
}

async function list(ctx) {
  const { api, can } = ctx;
  const mock = Boolean(ctx.config.mock);
  const sample = mock ? { screenLockMinutes: 10 } : { type: "securityBaseline", name: "Security baseline", mode: "audit", settings: { firewall: true, screenLockMinutes: 10 } };
  const create = () => formDialog({
    title: "New policy", submitLabel: "Create policy", intro: mock ? "Content is JSON, for example {\"diskEncryption\": true, \"screenLockMinutes\": 10}." : "The policy reaches no device until you assign it. Mode audit only reports; mode enforce changes settings.",
    fields: [{ name: "name", label: "Name", required: true, help: mock ? undefined : "Lower-case letters, digits, dots, dashes and underscores, for example finance-baseline." }, { name: "description", label: "Description" }, { name: "content", label: "Initial content (JSON)", type: "textarea", value: json(sample) }],
    onSubmit: (v) => { const p = parsePolicyText(v.content); if (p.error) throw new Error(p.error); return api.post("/admin/policies", { name: v.name, description: v.description, content: p.value }); },
  }).then((r) => { if (filed(r)) { toast(FILED); changes?.reload(); } else if (r) ctx.go(`#/policies/${encodeURIComponent(r.id)}`); });
  const table = dataTable({
    caption: "Policies", searchLabel: "Search policies",
    columns: [{ label: "Name", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, r.description)) }, { label: "Versions", render: (r) => h("div", {}, r.versionCount, r.rollout ? [" ", badge("rolling out", "info")] : null) }, { label: "Assigned to", render: (r) => r.assignments.map((a) => targetLabel(a)).join(", ") || "Nobody" }],
    load: ({ q, page, pageSize }) => api.list("/admin/policies", { q, page, pageSize }),
    rowActions: (row) => [btn("Open", () => ctx.go(`#/policies/${row.id}`), { kind: "primary" })],
    emptyText: can("policy.write") ? "No policies yet. Choose New policy to create one." : "No policies yet.",
  });
  const changes = mock ? null : changeRequests(ctx, () => table.reload());
  return h("div", { class: "stack" }, pageHead("Policies", "Versioned device settings. Every change is a new version you can roll back to.", can("policy.write") ? btn("New policy", create, { kind: "primary", sm: false }) : null), table.el, changes ? card("Change requests", changes.el) : null);
}

async function detail(ctx, id) {
  const { api, can } = ctx;
  const mock = Boolean(ctx.config.mock);
  let [policy, depts, people, pending] = await Promise.all([api.get(`/admin/policies/${id}`), api.lookup("/admin/departments", { pageSize: 500 }), api.list("/admin/employees", { status: "active", pageSize: 500 }), mock ? {} : api.get("/admin/policy-changes", { status: "pending", policyName: id, pageSize: 1 })]);
  const gated = Boolean(pending.approvalRequired); // every change needs a second administrator
  const root = h("div", { class: "stack" });

  function draw() {
    const active = policy.versions.find((v) => v.id === policy.activeVersionId) ?? policy.versions.at(-1);
    const canWrite = can("policy.write");
    const moving = policy.rollout ?? null; // an open staged rollout: no other version until it is finished or rolled back

    // ----- editor: validate -> conflicts -> publish -----
    const ta = h("textarea", { id: "policy-editor", rows: Math.min(24, json(active.content).split("\n").length + 2), "aria-label": "Policy content (JSON)", readonly: !canWrite }, json(active.content));
    const note = h("input", { id: "policy-note", type: "text", placeholder: "What changed and why", "aria-label": "Change note", disabled: !canWrite });
    const result = h("div", { class: "policy-result", "aria-live": "polite" });
    const publish = h("button", { type: "button", class: "btn primary", disabled: true }, gated ? "Request approval" : "Publish new version");
    const reach = mock || moving ? null : h("select", { id: "policy-reach", disabled: !canWrite }, h("option", { value: "" }, "All devices at once"), h("option", { value: "rings" }, "In stages: test group first, then the wider group, then all"), h("option", { value: "percentage" }, "In stages: 10% of the devices first"));
    const plan = () => (reach?.value ? { rollout: { strategy: reach.value === "rings" ? { type: "rings" } : { type: "percentage", percent: 10 } } } : {});
    const ask = canWrite && !mock && !gated ? h("button", { type: "button", class: "btn", disabled: true }, "Request approval instead") : null;
    const state = { validatedText: null };
    const stale = () => { state.validatedText = null; publish.disabled = true; if (ask) ask.disabled = true; };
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
      state.validatedText = ta.value; publish.disabled = !canWrite || Boolean(moving); if (ask) ask.disabled = Boolean(moving);
      show(h("div", { class: "alert ok", role: "status" }, "Valid. ", conflicts.length ? `${conflicts.length} conflict(s) with other policies. Review before publishing.` : "No conflicts with other policies."),
        issueList("Warnings", ok.v.warnings ?? [], "warn"), issueList("Conflicts", conflicts.map((c) => ({ path: c.path, message: c.message })), "warn"));
    }, { kind: "", sm: false });
    publish.addEventListener("click", async () => {
      if (state.validatedText !== ta.value) { toast("Validate again after editing.", "error"); return; }
      const ok = await ctx.confirm(gated ? { title: "Request approval?", confirmLabel: "Send request", message: "Nothing changes until a different administrator approves it." } : reach?.value ? { title: "Publish in stages?", confirmLabel: "Publish", message: `Version ${policy.versions.length + 1} of "${policy.name}" reaches the first devices at their next check-in. The others keep version ${active.number} until you continue under Rollouts.` } : { title: "Publish new version?", confirmLabel: "Publish", message: `This creates version ${policy.versions.length + 1} of "${policy.name}" and makes it the active version.` });
      if (!ok) return;
      await run(() => api.post(`/admin/policies/${policy.id}/versions`, { content: JSON.parse(ta.value), note: note.value, ...plan() }), { ok: (v) => (filed(v) ? FILED : `Version ${v?.number} published.`), after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
    });

    ask?.addEventListener("click", () => run(() => api.post("/admin/policy-changes", { kind: "publish", policyName: policy.name, document: JSON.parse(state.validatedText), note: note.value || undefined, ...plan() }), { ok: FILED, after: () => stale() }));

    // ----- versions -----
    const versions = simpleTable(`Versions of ${policy.name}`, ["Version", "Created", "By", "Note", "State", "Actions"], [...policy.versions].sort((a, b) => b.number - a.number).map((v) => [
        h("strong", {}, `v${v.number}`), fmtDate(v.createdAt), h("span", { class: "break" }, v.createdBy === ctx.me ? "You" : v.createdBy || "—"), v.note || "—", v.id === policy.activeVersionId ? badge("active", "ok") : v.number === moving?.version ? badge("rolling out", "info") : badge(v.number > active.number ? "not in use" : "older"),
        h("div", { class: "row" },
          btn("View", () => openDialog({ title: `${policy.name} v${v.number}`, body: h("pre", { class: "mono" }, json(v.content)) })),
          v.id !== policy.activeVersionId ? btn("Compare to active", async () => { try { const d = await api.get(`/admin/policies/${policy.id}/diff`, { from: v.id, to: policy.activeVersionId }); showDiff(v, active, d); } catch (e) { toastError(e); } }) : null,
          v.id !== policy.activeVersionId && !moving && can("policy.rollback") ? btn("Roll back to this", async () => {
            if (!(await ctx.confirm({ title: `Roll back to v${v.number}?`, danger: true, confirmLabel: "Roll back", message: gated ? "This files a request; a different administrator must approve it." : `Agents will receive the content of v${v.number} as a new active version. Nothing is deleted.` }))) return;
            await run(() => api.post(`/admin/policies/${policy.id}/rollback`, { versionId: v.id }), { ok: (r) => (filed(r) ? FILED : `Rolled back. v${r?.number} is now active.`), after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
          }, { kind: "danger" }) : null)]));

    function showDiff(from, to, d) {
      const rows = d.changes.length ? d.changes.map(changeLine) : [h("div", {}, "No differences.")];
      openDialog({ title: `v${from.number} compared to v${to.number}`, body: h("div", { class: "diff", role: "region", "aria-label": "Differences" }, rows) });
    }

    // ----- assignments -----
    const sets = { all: [{ value: "*", label: "Everyone" }], department: depts.items.map((d) => ({ value: d.id, label: d.name })), employee: people.items.map((p) => ({ value: p.id, label: p.name })), os: ["windows", "macos", "linux"].map((o) => ({ value: o, label: o })) };
    const typeSel = h("select", { id: "as-type", "aria-label": "Target type" }, Object.keys(sets).map((k) => h("option", { value: k }, k === "all" ? "All devices" : k)));
    const tSel = h("select", { id: "as-target", "aria-label": "Target" });
    const fill = () => replaceChildren(tSel, sets[typeSel.value].map((o) => h("option", { value: o.value }, o.label)));
    typeSel.addEventListener("change", fill); fill();
    const assignBox = card("Assignments", policy.assignments.length ? h("ul", {}, policy.assignments.map((a) => h("li", {}, targetLabel(a), " ", can("policy.assign") && !mock ? btn("Remove", async () => {
      if (!(await ctx.confirm({ title: `Remove the assignment to ${targetLabel(a)}?`, danger: true, confirmLabel: "Remove", message: "Devices reached only by this assignment stop receiving the policy." }))) return;
      await run(() => api.del(`/admin/policy-assignments/${a.id}`), { ok: "Assignment removed.", after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
    }, { kind: "danger" }) : null))) : h("p", { class: "muted" }, "Not assigned to anyone yet."),
      can("policy.assign") ? h("div", { class: "row" }, typeSel, tSel, btn("Assign active version", async () => {
        const t = { type: typeSel.value, id: tSel.value };
        await run(() => api.post(`/admin/policies/${policy.id}/assign`, { versionId: policy.activeVersionId, target: t }), { ok: "Assigned.", after: async () => { policy = await api.get(`/admin/policies/${policy.id}`); draw(); } });
      }, { kind: "primary" })) : null);

    replaceChildren(root,
      pageHead(policy.name, policy.description, btn("All policies", () => ctx.go("#/policies"), { sm: false })),
      moving ? h("div", { class: "alert row between", role: "status" }, h("div", {}, h("strong", {}, `Version ${moving.version} is reaching devices in stages. `), `${{ active: "Running", paused: "Paused", halted: "Stopped after failures" }[moving.state] ?? moving.state}, ${moving.strategy.type === "percentage" ? `offered to ${moving.strategy.percent}% of the devices` : `reached: ${ringLabel(moving.strategy.stage)}`}. The other devices keep version ${active.number}. Finish or roll back the rollout before you publish again.`), btn("Open rollouts", () => ctx.go("#/rollouts"), { sm: false })) : null,
      card(canWrite ? "Edit, validate and publish" : "Current content (read only)",
        h("p", { class: "muted" }, `Based on the active version v${active.number}. Validate, review conflicts, then publish.`),
        h("div", { class: "field" }, h("label", { for: "policy-editor" }, "Policy content (JSON)"), ta),
        canWrite ? h("div", { class: "field" }, h("label", { for: "policy-note" }, "Change note"), note) : null,
        canWrite && reach ? h("div", { class: "field" }, h("label", { for: "policy-reach" }, "How it reaches the devices"), reach) : null,
        canWrite ? h("div", { class: "row" }, checkBtn, publish, ask) : null, result),
      assignBox, card("Version history", versions));
  }
  draw();
  return root;
}
