// Employees: onboarding, suspension (access revoked, devices flagged), departments, assignments.
import { waitingNotice } from "./identity-queue.mjs";
import { h } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, openDialog, tabs, toast, simpleTable, actionsDialog, copyText, track } from "/shared/ui.mjs";
import { count } from "/shared/wording.mjs";
import { fmtAgo, fmtDate } from "/shared/dom.mjs";
import { pageHead, btn, run, kv, historyButton } from "./util.mjs";

async function departmentOptions(api) {
  const { items } = await api.lookup("/admin/departments", { pageSize: 500 });
  return items.map((d) => ({ value: d.id, label: d.name }));
}

export async function render(ctx) {
  const { api, can } = ctx;
  const mock = Boolean(ctx.config.mock); // the TEST DATA mock also stores a job title and lets the email change; the server does not
  const departments = departmentOptions(api); departments.catch(() => {}); // the list does not wait for it

  const waiting = waitingNotice(ctx); // read again whenever the list is
  const choices = async () => (mock ? await departmentOptions(api) : [{ value: "", label: "No department" }, ...await departmentOptions(api)]);
  const withChoices = (open) => async (row) => { const list = await run(choices); if (list) await open(list, row); };

  const addEmployee = withChoices((departmentChoices) => formDialog({
    title: "Add employee", submitLabel: "Create employee",
    intro: h("span", {}, "This adds the record here. To open the company portal, the person also needs the sign-in role ", h("code", {}, "employee"), " in the sign-in service, on the account with this email address. A role label on the record (for example \"developer\") gives no access. Next you can issue a token to register their device."),
    fields: [
      { name: "name", label: "Full name", required: true }, { name: "email", label: "Work email", type: "email", required: true },
      ...(mock ? [{ name: "title", label: "Job title" }] : []), { name: "departmentId", label: "Department", type: "select", options: departmentChoices },
    ],
    onSubmit: (v) => api.post("/admin/employees", v),
  }).then(async (created) => {
    if (!created) return;
    table.reload();
    if (await ctx.confirm({ title: "Employee created", message: `${created.name} was added. Check that their sign-in account has the role "employee"; without it the portal refuses them. Issue an enrollment token now so they can register a device?`, confirmLabel: "Issue token" })) {
      if (mock) ctx.go(`#/enrollment?employee=${encodeURIComponent(created.id)}`); else await onboard(created); // activates them; tokens need an active employee
    }
  }));

  const editEmployee = withChoices((departmentChoices, row) => formDialog({
    title: `Edit ${row.name}`,
    fields: [
      { name: "name", label: "Full name", required: true, value: row.name },
      ...(mock ? [{ name: "email", label: "Work email", type: "email", required: true, value: row.email }, { name: "title", label: "Job title", value: row.title ?? "" }] : []),
      { name: "departmentId", label: "Department", type: "select", options: departmentChoices, value: row.departmentId ?? "" },
    ],
    intro: mock ? undefined : `${row.email}. The work email links this record to the sign-in account and cannot be changed here.`,
    onSubmit: (v) => api.put(`/admin/employees/${row.id}`, mock ? v : { ...v, departmentId: v.departmentId || null }),
  }).then((r) => { if (r) { toast(`${row.name}: changes saved.`); table.reload(); } }));

  async function suspend(row) {
    const ok = await ctx.confirm({ title: `Suspend ${row.name}?`, danger: true, confirmLabel: "Suspend employee",
      message: `${row.name} will lose access immediately and their ${count(row.deviceCount ?? 0, "device")} will be flagged. You can reactivate them later.` });
    if (!ok) return;
    await run(() => api.post(`/admin/employees/${row.id}/suspend`), {
      ok: (r) => `${row.name} suspended. Access revoked; ${r?.devicesFlagged ?? 0} device(s) flagged.`,
      after: () => table.reload(),
    });
  }
  async function deactivate(row) {
    const ok = await ctx.confirm({ title: `Deactivate ${row.name}?`, danger: true, confirmLabel: "Deactivate", typeToConfirm: row.name,
      message: "Deactivation ends this person's employment record in the platform and blocks all of their devices. Use Offboard to also revoke the devices and remove their authenticator." });
    if (!ok) return;
    await run(() => api.post(`/admin/employees/${row.id}/deactivate`), { ok: (r) => `${row.name} deactivated. ${r?.devicesFlagged ?? 0} device(s) blocked.`, after: () => table.reload() });
  }
  async function onboard(row) {
    const r = await run(() => api.post(`/admin/employees/${row.id}/onboard`), { ok: `${row.name} onboarded and active. Share the one-time enrollment token with them.`, after: () => table.reload() });
    if (r?.enrollmentToken) openDialog({ title: "Enrollment token (shown once)", actions: [btn("Copy token", async () => { toast((await copyText(r.enrollmentToken.token)) ? "Token copied." : "Copy failed. Select the text and copy it manually."); }, { kind: "primary", sm: false })],
      body: h("div", { class: "stack" }, h("p", {}, "Give this one-time token to the employee. It expires at " + fmtDate(r.enrollmentToken.expiresAt) + "."), h("code", { id: "onboard-token", class: "token-box", tabindex: "0" }, r.enrollmentToken.token), h("p", { class: "small muted" }, "At the first visit to the portal the employee sets up an authenticator app. Their sign-in account needs the role \"employee\" for it.")) });
  }
  async function offboard(row) {
    if (!(await ctx.confirm({ title: `Offboard ${row.name}?`, danger: true, confirmLabel: "Offboard", typeToConfirm: row.name,
      message: "Deactivates the employee, revokes all of their devices and sessions, and removes their authenticator." }))) return;
    await run(() => api.post(`/admin/employees/${row.id}/offboard`, { reason: "Offboarding from admin console" }), { ok: (r) => `${row.name} offboarded. ${Array.isArray(r?.devicesRevoked) ? r.devicesRevoked.length : r?.devicesRevoked ?? 0} device(s) revoked.`, after: () => table.reload() });
  }
  async function resetMfa(row) {
    if (!(await ctx.confirm({ title: `Reset the authenticator of ${row.name}?`, danger: true, confirmLabel: "Reset authenticator", message: "Removes their authenticator and recovery codes. They must enroll again before using the portal." }))) return;
    await run(() => api.post(`/admin/employees/${row.id}/mfa/reset`), { ok: `Authenticator reset for ${row.name}. They must enroll a new authenticator.` });
  }
  async function revokeSessions(row) {
    if (!(await ctx.confirm({ title: `Revoke all sessions for ${row.name}?`, danger: true, confirmLabel: "Revoke sessions", message: "Signs this person out everywhere." }))) return;
    await run(() => api.post(`/admin/employees/${row.id}/sessions/revoke`), { ok: `Sessions revoked for ${row.name}.` });
  }
  const activate = (row) => run(() => api.post(`/admin/employees/${row.id}/activate`), { ok: `${row.name} is active again. Their devices stay suspended until a device is approved.`, after: () => table.reload() });
  async function remove(row) {
    if (!(await ctx.confirm({ title: `Delete ${row.name}?`, danger: true, confirmLabel: "Delete", typeToConfirm: row.name, message: "This permanently removes the employee record." }))) return;
    await run(() => api.del(`/admin/employees/${row.id}`), { ok: "Employee deleted.", after: () => table.reload() });
  }

  const tokenStatuses = mock ? ["active", "created"] : ["active"];
  async function detail(row) {
    const assignable = can("assignment.manage") ? Promise.all([api.list("/admin/applications", { pageSize: 500 }), api.list("/admin/policies", { pageSize: 500 })]) : null;
    assignable?.catch(() => {});
    const e = await api.get(`/admin/employees/${row.id}`);
    const body = h("div", { class: "stack" });
    const renderAssignments = (list) => list.length ? h("ul", {}, list.map((a) => h("li", {}, `${a.type}: ${a.name}`, " ", can("assignment.manage") ? btn("Remove", async () => {
      await run(() => api.del(`/admin/employees/${e.id}/assignments/${a.id}`), { ok: "Assignment removed." }); dlg.close(); detail(row);
    }, { kind: "danger" }) : null))) : h("p", { class: "muted" }, "No direct assignments.");
    body.append(
      kv([["Email", e.email], ["Department", e.department], ...(mock ? [["Title", e.title || "—"]] : []), ["Status", badge(e.status)], ["Created", fmtDate(e.createdAt)]]),
      h("h3", {}, "Devices"),
      e.devices.length ? h("ul", {}, e.devices.map((d) => h("li", {}, `${d.name} (${d.os}) `, badge(d.status), d.flagged ? [" ", badge("flagged", "bad"), ` ${d.flagReason ?? ""}`] : null, ` · last check-in ${fmtAgo(d.lastCheckInAt)}`))) : h("p", { class: "muted" }, "No devices enrolled."),
      h("h3", {}, "Assignments"), renderAssignments(e.assignments ?? []),
    );
    if (can("assignment.manage")) {
      const [apps, pols] = await assignable;
      const opts = [...apps.items.map((a) => ({ type: "application", id: a.id, label: `Application: ${a.name}` })), ...pols.items.map((p) => ({ type: "policy", id: p.id, label: `Policy: ${p.name}` }))];
      const sel = h("select", { id: "assign-sel", "aria-label": "Item to assign" }, opts.map((o, i) => h("option", { value: i }, o.label)));
      body.append(h("div", { class: "row" }, sel, btn("Assign", async () => {
        const o = opts[Number(sel.value)]; await run(() => api.post(`/admin/employees/${e.id}/assignments`, { type: o.type, id: o.id }), { ok: "Assigned." }); dlg.close(); detail(row);
      }, { kind: "primary" })));
      if (!mock) {
        const role = h("input", { id: "assign-role", type: "text", maxlength: "120", placeholder: "Role label, for example finance-lead", "aria-label": "Role label" });
        body.append(h("div", { class: "row" }, role, btn("Add role label", async () => {
          if (!role.value.trim()) { toast("Enter a role label.", "error"); return; }
          if (await run(() => api.post("/admin/assignments", { employeeId: e.id, kind: "role", value: role.value.trim() }), { ok: "Role label added." })) { dlg.close(); detail(row); }
        })), h("p", { class: "small muted" }, "A role label only decides which policies and packages apply. It does not let the person sign in anywhere: for the portal their account needs the role ", h("code", {}, "employee"), " in the sign-in service."));
      }
    }
    const actions = [historyButton(ctx, e.id, () => dlg.close())].filter(Boolean);
    if (can("enrollment.issue") && tokenStatuses.includes(e.status)) actions.push(btn("Issue enrollment token", () => { dlg.close(); ctx.go(`#/enrollment?employee=${encodeURIComponent(e.id)}`); }, { kind: "primary", sm: false }));
    const { close, dialog } = openDialog({ title: e.name, body, wide: true, actions });
    const dlg = { close };
    return dialog;
  }

  // Less common and security-related actions, each with what it does.
  function moreButton(row) {
    const items = [
      can("employee.activate") && ["created", ...(mock ? ["deactivated"] : [])].includes(row.status) ? { label: "Activate", help: "Lets the person sign in, without issuing a device token.", run: () => activate(row) } : null,
      can("employee.mfa_reset") ? { label: "Reset authenticator", help: "For a lost or new phone. They set up a new authenticator before using the portal again.", danger: true, run: () => resetMfa(row) } : null,
      can("employee.sessions_revoke") ? { label: "Sign out everywhere", help: "Ends every open session. They can sign in again.", danger: true, run: () => revokeSessions(row) } : null,
      can("employee.suspend") && row.status === "active" ? { label: "Suspend", help: "Blocks access for now. You can activate them again later.", danger: true, run: () => suspend(row) } : null,
      can("employee.offboard") && row.status !== "deactivated" ? { label: "Offboard", help: "For someone who is leaving: ends access, removes their devices and authenticator.", danger: true, run: () => offboard(row) } : null,
      can("employee.deactivate") && row.status !== "deactivated" ? { label: "Deactivate", help: "Closes the record and blocks their devices, but does not remove them.", danger: true, run: () => deactivate(row) } : null,
      can("employee.delete") && row.status === "deactivated" ? { label: "Delete", help: "Permanently removes the record.", danger: true, run: () => remove(row) } : null,
    ].filter(Boolean);
    return items.length ? [h("button", { type: "button", class: "btn sm", "aria-haspopup": "dialog", "aria-label": `More actions for ${row.name}`, onclick: () => actionsDialog(row.name, items) }, "More")] : [];
  }

  const table = dataTable({
    caption: "Employees", searchLabel: "Search employees",
    filters: [{ name: "status", label: "Status", options: ["active", "created", "suspended", "deactivated"] }, { name: "departmentId", label: "Department", options: [], later: departments }],
    columns: [
      { label: "Name", render: (r) => h("div", {}, h("strong", {}, r.name), r.title ? h("div", { class: "small muted" }, r.title) : null) },
      { label: "Email", key: "email" }, { label: "Department", key: "department" },
      { label: "Status", render: (r) => badge(r.status) }, { label: "Devices", key: "deviceCount" },
    ],
    load: ({ q, filters, page, pageSize }) => { track(waiting.refresh()); return api.list("/admin/employees", { q, status: filters.status, departmentId: filters.departmentId, page, pageSize }); },
    rowActions: (row) => [
      btn("View", () => run(() => detail(row))),
      can("employee.update") ? btn("Edit", () => editEmployee(row)) : null,
      can("enrollment.issue") && tokenStatuses.includes(row.status) ? btn("Issue token", () => ctx.go(`#/enrollment?employee=${encodeURIComponent(row.id)}`)) : null,
      can("employee.onboard") && row.status === "created" ? btn("Onboard", () => onboard(row), { kind: "primary" }) : null,
      can("employee.activate") && row.status === "suspended" ? btn("Activate", () => activate(row), { kind: "primary" }) : null,
      ...moreButton(row),
    ],
    emptyText: "No employees yet. Choose Add employee to start.",
  });
  // Deep-link: #/employees?status=suspended is not needed; keep default.

  const deptTab = async () => {
    const { items } = await api.list("/admin/departments", { pageSize: 500 });
    const manage = can("department.manage") && !mock;
    return h("div", { class: "stack" },
      can("department.manage") ? btn("Add department", () => formDialog({ title: "Add department", fields: [{ name: "name", label: "Department name", required: true }], onSubmit: (v) => api.post("/admin/departments", v) }).then((r) => { if (r) { toast("Department added."); ctx.refresh(); } }), { kind: "primary", sm: false }) : null,
      simpleTable("Departments", ["Name", "Employees", ...(manage ? ["Actions"] : [])], items.map((d) => [h("strong", {}, d.name), String(d.employeeCount ?? "—"), ...(manage ? [h("div", { class: "row" },
          btn("Rename", () => formDialog({ title: `Rename ${d.name}`, fields: [{ name: "name", label: "Department name", required: true, value: d.name }], onSubmit: (v) => api.patch(`/admin/departments/${d.id}`, v) }).then((r) => { if (r) { toast("Department renamed."); ctx.refresh(); } })),
          btn("Delete", async () => { if (await ctx.confirm({ title: `Delete ${d.name}?`, danger: true, confirmLabel: "Delete", message: "Only a department without employees can be deleted." })) await run(() => api.del(`/admin/departments/${d.id}`), { ok: "Department deleted.", after: () => ctx.refresh() }); }, { kind: "danger" }))] : [])]), "No departments yet."));
  };

  return h("div", {}, pageHead("Employees", "Add people, give them a device token, and suspend access.", can("employee.create") ? btn("Add employee", addEmployee, { kind: "primary", sm: false }) : null),
    tabs([{ label: "People", render: () => h("div", {}, waiting.el, table.el) }, { label: "Departments", render: deptTab }]));
}
