// Packages: upload, signature verification, assignment (which starts a rollout) and install status.
import { h, fmtBytes, fmtDate, replaceChildren } from "/shared/dom.mjs";
import { dataTable, badge, formField, formDialog, readForm, openDialog, toast, toastError } from "/shared/ui.mjs";
import { describeError } from "/shared/api.mjs";
import { b64uEncode } from "/shared/oidc.mjs";
import { count } from "/shared/wording.mjs";
import { pageHead, btn, run, kv } from "./util.mjs";

export async function sha256Hex(buffer, c = globalThis.crypto) {
  const d = new Uint8Array(await c.subtle.digest("SHA-256", buffer));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}
export const MAX_PACKAGE_BYTES = 512 * 1024 * 1024;

export async function render(ctx) {
  const { api, can } = ctx;
  const applications = can("package.upload") ? api.list("/admin/applications", { pageSize: 500 }) : null;

  const log = h("ol", { class: "steps", "aria-live": "polite" });
  const step = (text, kind) => log.append(h("li", {}, text, kind ? [" ", badge(kind)] : null));

  async function upload(v) {
    replaceChildren(log);
    const file = v.file;
    if (!file) throw new Error("Choose a package file.");
    if (file.size > MAX_PACKAGE_BYTES) throw new Error("That file is larger than the 512 MB limit.");
    step("Calculating SHA-256 in your browser…");
    const buf = await file.arrayBuffer();
    const sha256 = await sha256Hex(buf);
    step(`Hash ${sha256.slice(0, 16)}…`);
    step("Creating package record…");
    const rec = await api.post("/admin/packages", { applicationId: v.applicationId, version: v.version.trim(), fileName: file.name, sizeBytes: file.size, sha256, detectionKey: (v.detectionKey ?? "").trim() || undefined });
    step("Uploading content…");
    const done = await api.upload(`/admin/packages/${rec.id}/content`, buf);
    step("Signature check finished", done.signatureStatus);
    return done;
  }

  const form = h("form", { class: "form-grid", onsubmit: async (e) => {
    e.preventDefault(); const v = readForm(form); submit.disabled = true; err.classList.add("hidden");
    try { const p = await upload(v); toast(p.signatureStatus === "verified" ? "Package uploaded and signature verified. You can assign it now." : `Package uploaded but its signature is ${p.signatureStatus}. It cannot be assigned.`, p.signatureStatus === "verified" ? "info" : "error"); table.reload(); }
    catch (ex) { err.textContent = describeError(ex); err.classList.remove("hidden"); } finally { submit.disabled = false; }
  } });
  const err = h("div", { class: "alert bad hidden", role: "alert" });
  const submit = h("button", { type: "submit", class: "btn primary" }, "Upload and verify");
  form.append(err,
    formField({ name: "applicationId", label: "Application", type: "select", required: true, options: [] }),
    formField({ name: "version", label: "Version", required: true, help: "For example 1.5.3" }),
    formField({ name: "detectionKey", label: "Install detection", required: !ctx.config.mock, help: "How the agent confirms the install: an MSI product code like {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} or a registry key like HKLM\\SOFTWARE\\Vendor\\App. Required by the server." }),
    formField({ name: "file", label: "Package file", type: "file", required: true, help: "Signed installers only. The signature is checked by the server." }), h("div", {}, submit));
  applications?.then(({ items }) => form.querySelector("select").append(...items.map((a) => h("option", { value: a.id }, a.name))), (e) => { err.textContent = describeError(e); err.classList.remove("hidden"); });

  async function assign(row) {
    const [depts, people] = await Promise.all([api.lookup("/admin/departments", { pageSize: 500 }), api.list("/admin/employees", { status: "active", pageSize: 500 })]);
    const fields = [
      formField({ name: "type", label: "Assign to", type: "select", options: [{ value: "all", label: "All approved devices" }, { value: "department", label: "A department" }, { value: "employee", label: "One employee" }, { value: "os", label: "An operating system" }] }),
      formField({ name: "target", label: "Target", type: "select", options: [] }),
    ];
    const sets = { all: [{ value: "*", label: "Everyone" }], department: depts.items.map((d) => ({ value: d.id, label: d.name })), employee: people.items.map((p) => ({ value: p.id, label: p.name })), os: ["windows", "macos", "linux"].map((o) => ({ value: o, label: o })) };
    const typeSel = fields[0].querySelector("select"), tSel = fields[1].querySelector("select");
    const fill = () => replaceChildren(tSel, sets[typeSel.value].map((o) => h("option", { value: o.value }, o.label)));
    typeSel.addEventListener("change", fill); fill();
    const errBox = h("div", { class: "alert bad hidden", role: "alert" });
    const go = h("button", { type: "button", class: "btn primary", onclick: async () => {
      go.disabled = true; errBox.classList.add("hidden");
      try {
        const res = await api.post(`/admin/packages/${row.id}/assign`, { target: { type: typeSel.value, id: tSel.value } });
        handle.close(); toast(res.rollout?.total != null ? `Rollout started: ${count(res.rollout.total, "device")} targeted.` : "Assigned. Devices pick the package up on their next sync."); table.reload(); if (ctx.config.mock) ctx.go("#/rollouts"); // on the server a rollout is a separate, staged step
      } catch (ex) { errBox.textContent = describeError(ex); errBox.classList.remove("hidden"); go.disabled = false; }
    } }, ctx.config.mock ? "Assign and start rollout" : "Assign");
    const handle = openDialog({ title: `Assign ${row.name}`, body: h("div", {}, errBox, h("p", { class: "muted" }, ctx.config.mock ? "Assigning starts a rollout. You can pause or roll it back from Rollouts." : "Every matching device installs the package on its next sync. To reach only some devices first, start a Staged rollout before you assign."), fields), actions: [btn("Cancel", () => handle.close(), { sm: false }), go] });
  }

  // Staged rollout (real backend only): start with a percentage of devices, then advance, pause or roll back from Rollouts.
  const stage = (row) => formDialog({ title: `Staged rollout of ${row.name}`, submitLabel: "Start rollout", fields: [{ name: "percent", label: "Percentage of devices to start with (0 to 100)", required: true, value: "10" }],
    onSubmit: (v) => api.post(`/admin/packages/${row.id}/rollout`, { strategy: { type: "percentage", percent: Number(v.percent) } }) }).then((r) => { if (r) { toast("Staged rollout started."); ctx.go("#/rollouts"); } });

  async function revoke(row) {
    if (!(await ctx.confirm({ title: `Revoke ${row.name}?`, danger: true, confirmLabel: "Revoke package", message: "The package is removed from catalogs and agent lists and can no longer be downloaded or installed." }))) return;
    await run(() => api.post(`/admin/packages/${row.id}/revoke`, { reason: "Revoked from admin console" }), { ok: `${row.name} revoked.`, after: () => table.reload() });
  }
  const showDetail = async (row) => {
    const p = await api.get(`/admin/packages/${row.id}`);
    openDialog({ title: p.name, wide: true, body: h("div", { class: "stack" }, kv([["Application", p.applicationName], ["Version", p.version], ["File", p.fileName], ["Size", fmtBytes(p.sizeBytes)], ["SHA-256", h("code", {}, p.sha256)], ["Signature", badge(p.signatureStatus)], ["Signer", p.signer ?? "—"], ["Uploaded", fmtDate(p.uploadedAt)],
      ["Install status", `${p.installStatus.installed} installed, ${p.installStatus.pending} pending, ${p.installStatus.failed} failed`], ["Assigned to", p.assignments?.map((a) => a.label).join(", ") || "Nobody yet"]]),
      can("package.assign") && !ctx.config.mock && p.assignments?.length ? h("ul", {}, p.assignments.map((a) => h("li", {}, `${a.label} `, btn("Remove", async (e) => {
        const dlg = e.target.closest("dialog");
        if (!(await ctx.confirm({ title: `Remove the assignment to ${a.label}?`, danger: true, confirmLabel: "Remove", message: "Devices reached only by this assignment are no longer offered the package." }))) return;
        await run(() => api.del(`/admin/package-assignments/${a.id}`), { ok: "Assignment removed.", after: () => { dlg.close(); table.reload(); } });
      }, { kind: "danger" })))) : null) });
  };

  const table = dataTable({
    caption: "Packages", searchLabel: "Search packages",
    filters: [{ name: "signatureStatus", label: "Signature", options: ctx.config.mock ? ["verified", "unsigned", "invalid", "pending"] : ["verified", "invalid", "pending", "revoked"] }],
    columns: [{ label: "Package", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, `${r.fileName} · ${fmtBytes(r.sizeBytes)}`)) }, { label: "Signature", render: (r) => badge(r.signatureStatus) },
      { label: "Install status", render: (r) => h("div", {}, `${r.installStatus.installed} installed, ${r.installStatus.pending} waiting`, r.installStatus.failed ? h("div", {}, badge(`${r.installStatus.failed} failed`, "bad")) : null) }, { label: "Assigned to", render: (r) => r.assignments?.map((a) => a.label).join(", ") || "Nobody yet" }],
    load: ({ q, filters, page, pageSize }) => api.list("/admin/packages", { q, signatureStatus: filters.signatureStatus, page, pageSize }),
    rowActions: (row) => [btn("Details", () => run(() => showDetail(row))),
      can("package.revoke") && row.signatureStatus !== "revoked" ? btn("Revoke", () => revoke(row), { kind: "danger" }) : null,
      can("package.assign") && !ctx.config.mock && row.signatureStatus === "verified" ? btn("Staged rollout", () => stage(row)) : null,
      can("package.assign") ? btn("Assign", () => run(() => assign(row)), { kind: "primary", disabled: row.signatureStatus !== "verified", title: row.signatureStatus !== "verified" ? "Only packages with a verified signature can be assigned." : undefined }) : null],
    emptyText: "No packages yet. Upload a signed installer above.",
  });

  return h("div", { class: "stack" },
    pageHead("Packages", "Upload a signed installer, confirm its signature, assign it, then watch the rollout."),
    can("package.upload") ? h("details", { class: "card more" }, h("summary", {}, "Upload a package"), ctx.config.mock ? h("p", { class: "small muted" }, "Mock mode: a file name containing \"unsigned\" or \"tampered\" simulates a failed signature check.") : null, form, log) : h("div", { class: "alert" }, "Your role can view packages but not upload them."),
    table.el);
}
