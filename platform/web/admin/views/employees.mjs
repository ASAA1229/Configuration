// Employees: onboarding, suspension (access revoked, devices flagged), departments, assignments.
import { waitingNotice } from "./identity-queue.mjs";
import { h } from "/shared/dom.mjs";
import { dataTable, badge, formDialog, openDialog, tabs, toast } from "/shared/ui.mjs";
import { fmtAgo, fmtDate } from "/shared/dom.mjs";
import { pageHead, btn, run, kv } from "./util.mjs";

async function departmentOptions(api) {
  const { items } = await api.list("/admin/departments", { pageSize: 500 });
  return items.map((d) => ({ value: d.id, label: d.name }));
}

export async function render(ctx) {
  const { api, can } = ctx;
  const mock = Boolean(ctx.config.mock); // the TEST DATA mock also stores a job title and lets the email change; the server does not
  const departments = await departmentOptions(api);

  const waiting = waitingNotice(ctx); // read again whenever the list is
  const departmentChoices = mock ? departments : [{ value: "", label: "No department" }, ...departments];

  const addEmployee = () => formDialog({
    title: "Add employee", submitLabel: "Create employee",
    intro: "Step 1 of onboarding. Next you can issue an enrollment token so the employee can register their device.",
    fields: [
      { name: "name", label: "Full name", required: true }, { name: "email", label: "Work email", type: "email", required: true },
      ...(mock ? [{ name: "title", label: "Job title" }] : []), { name: "departmentId", label: "Department", type: "select", options: departmentChoices },
    ],
    onSubmit: (v) => api.post("/admin/employees", v),
  }).then(async (created) => {
    if (!created) return;
    table.reload();
    if (await ctx.confirm({ title: "Employee created", message: `${created.name} was added. Issue an enrollment token now so they can register a device?`, confirmLabel: "Issue token" })) {
      if (mock) ctx.go(`#/enrollment?employee=${encodeURIComponent(created.id)}`); else await onboard(created); // activates them; tokens need an active employee
    }
  });

  const editEmployee = (row) => formDialog({
    title: `Edit ${row.name}`,
    fields: [
      { name: "name", label: "Full name", required: true, value: row.name },
      ...(mock ? [{ name: "email", label: "Work email", type: "email", required: true, value: row.email }, { name: "title", label: "Job title", value: row.title ?? "" }] : []),
      { name: "departmentId", label: "Department", type: "select", options: departmentChoices, value: row.departmentId ?? "" },
    ],
    intro: mock ? undefined : `${row.email}. The work email links this record to the sign-in account and cannot be changed here.`,
    onSubmit: (v) => api.put(`/admin/employees/${row.id}`, mock ? v : { ...v, departmentId: v.departmentId || null }),
  }).then((r) => r && table.reload());

  async function suspend(row) {
    const ok = await ctx.confirm({ title: `Suspend ${row.name}?`, danger: true, confirmLabel: "Suspend employee",
      message: `${row.name} will lose access immediately and their ${row.deviceCount} device(s) will be flagged. You can reactivate them later.` });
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
    if (r?.enrollmentToken) openDialog({ title: "Enrollment token (shown once)", body: h("div", { class: "stack" }, h("p", {}, "Give this one-time token to the employee. It expires at " + fmtDate(r.enrollmentToken.expiresAt) + "."), h("code", { id: "onboard-token" }, r.enrollmentToken.token), h("p", { class: "small muted" }, "The employee must also enroll an authenticator app in the portal under Security.")) });
  }
  async function offboard(row) {
    if (!(await ctx.confirm({ title: `Offboard ${row.name}?`, danger: true, confirmLabel: "Offboard", typeToConfirm: row.name,
      message: "Deactivates the employee, revokes all of their devices and sessions, and removes their authenticator." }))) return;
    await run(() => api.post(`/admin/employees/${row.id}/offboard`, { reason: "Offboarding from admin console" }), { ok: (r) => `${row.name} offboarded. ${Array.isArray(r?.devicesRevoked) ? r.devicesRevoked.length : r?.devicesRevoked ?? 0} device(s) revoked.`, after: () => table.reload() });
  }
  async function resetMfa(row) {
    if (!(await ctx.confirm({ title: `Reset MFA for ${row.name}?`, danger: true, confirmLabel: "Reset MFA", message: "Removes their authenticator and recovery codes. They must enroll again before using the portal." }))) return;
    await run(() => api.post(`/admin/employees/${row.id}/mfa/reset`), { ok: `MFA reset for ${row.name}. They must enroll a new authenticator.` });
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
      const [apps, pols] = await Promise.all([api.list("/admin/applications", { pageSize: 500 }), api.list("/admin/policies", { pageSize: 500 })]);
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
        })));
      }
    }
    const actions = [];
    if (can("enrollment.issue") && tokenStatuses.includes(e.status)) actions.push(btn("Issue enrollment token", () => { dlg.close(); ctx.go(`#/enrollment?employee=${encodeURIComponent(e.id)}`); }, { kind: "primary", sm: false }));
    const { close, dialog } = openDialog({ title: e.name, body, wide: true, actions });
    const dlg = { close };
    return dialog;
  }

  const table = dataTable({
    caption: "Employees", searchLabel: "Search employees",
    filters: [{ name: "status", label: "Status", options: ["active", "created", "suspended", "deactivated"] }, { name: "departmentId", label: "Department", options: departments }],
    columns: [
      { label: "Name", render: (r) => h("div", {}, h("strong", {}, r.name), h("div", { class: "small muted" }, r.title ?? "")) },
      { label: "Email", key: "email" }, { label: "Department", key: "department" },
      { label: "Status", render: (r) => badge(r.status) }, { label: "Devices", key: "deviceCount" },
    ],
    load: ({ q, filters, page, pageSize }) => { waiting.refresh(); return api.list("/admin/employees", { q, status: filters.status, departmentId: filters.departmentId, page, pageSize }); },
    rowActions: (row) => [
      btn("View", () => detail(row)),
      can("employee.update") ? btn("Edit", () => editEmployee(row)) : null,
      can("enrollment.issue") && tokenStatuses.includes(row.status) ? btn("Issue token", () => ctx.go(`#/enrollment?employee=${encodeURIComponent(row.id)}`)) : null,
      can("employee.onboard") && row.status === "created" ? btn("Onboard", () => onboard(row), { kind: "primary" }) : null,
      can("employee.mfa_reset") ? btn("Reset MFA", () => resetMfa(row)) : null,
      can("employee.sessions_revoke") ? btn("Revoke sessions", () => revokeSessions(row), { kind: "danger" }) : null,
      can("employee.offboard") && row.status !== "deactivated" ? btn("Offboard", () => offboard(row), { kind: "danger" }) : null,
      can("employee.suspend") && row.status === "active" ? btn("Suspend", () => suspend(row), { kind: "danger" }) : null,
      can("employee.activate") && ["suspended", "created", ...(mock ? ["deactivated"] : [])].includes(row.status) ? btn("Activate", () => activate(row)) : null,
      can("employee.deactivate") && row.status !== "deactivated" ? btn("Deactivate", () => deactivate(row), { kind: "danger" }) : null,
      can("employee.delete") && row.status === "deactivated" ? btn("Delete", () => remove(row), { kind: "danger" }) : null,
    ],
    emptyText: "No employees match.",
  });
  // Deep-link: #/employees?status=suspended is not needed; keep default.

  const deptTab = async () => {
    const { items } = await api.list("/admin/departments", { pageSize: 500 });
    const manage = can("department.manage") && !mock;
    return h("div", { class: "stack" },
      can("department.manage") ? btn("Add department", () => formDialog({ title: "Add department", fields: [{ name: "name", label: "Department name", required: true }], onSubmit: (v) => api.post("/admin/departments", v) }).then((r) => { if (r) { toast("Department added."); ctx.refresh(); } }), { kind: "primary", sm: false }) : null,
      h("div", { class: "table-wrap" }, h("table", {}, h("caption", {}, "Departments"), h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Name"), h("th", { scope: "col" }, "Employees"), manage ? h("th", { scope: "col" }, "Actions") : null)),
        h("tbody", {}, items.map((d) => h("tr", {}, h("td", {}, d.name), h("td", {}, d.employeeCount ?? "—"), manage ? h("td", { class: "actions" }, h("div", { class: "row" },
          btn("Rename", () => formDialog({ title: `Rename ${d.name}`, fields: [{ name: "name", label: "Department name", required: true, value: d.name }], onSubmit: (v) => api.patch(`/admin/departments/${d.id}`, v) }).then((r) => { if (r) { toast("Department renamed."); ctx.refresh(); } })),
          btn("Delete", async () => { if (await ctx.confirm({ title: `Delete ${d.name}?`, danger: true, confirmLabel: "Delete", message: "Only a department without employees can be deleted." })) await run(() => api.del(`/admin/departments/${d.id}`), { ok: "Department deleted.", after: () => ctx.refresh() }); }, { kind: "danger" }))) : null))))));
  };

  return h("div", {}, pageHead("Employees", "Onboard people, issue enrollment, and suspend access.", can("employee.create") ? btn("Add employee", addEmployee, { kind: "primary", sm: false }) : null),
    tabs([{ label: "People", render: () => h("div", {}, waiting.el, table.el) }, { label: "Departments", render: deptTab }]));
}
