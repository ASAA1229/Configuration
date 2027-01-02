// Enrollment: issue a one-time enrollment token for an employee, then approve the device that registers with it.
import { h, fmtDate, timeEl } from "/shared/dom.mjs";
import { dataTable, badge, formField, openDialog, copyText, toast, toastError } from "/shared/ui.mjs";
import { pageHead, btn, card, cardWith } from "./util.mjs";
import { deviceActionButtons } from "./devices.mjs";

const EXPIRIES = [{ value: "30", label: "30 minutes" }, { value: "240", label: "4 hours" }, { value: "1440", label: "24 hours" }, { value: "10080", label: "7 days" }];

export async function render(ctx) {
  const { api, params } = ctx;
  // The server issues tokens to active employees only; people who are still "created" get theirs from Onboard on the Employees page.
  const loading = Promise.all((ctx.config.mock ? ["created", "active"] : ["active"]).map((status) => api.list("/admin/employees", { status, pageSize: 500 })));
  const issuable = ctx.can("enrollment.issue");

  const pending = dataTable({
    caption: "Devices waiting for approval", searchable: false, pageSize: 5,
    columns: [{ label: "Device", key: "name" }, { label: "Owner", key: "ownerName" }, { label: "OS", render: (r) => `${r.os} ${r.osVersion}` }, { label: "Enrolled", render: (r) => timeEl(r.enrolledAt) }, { label: "Status", render: (r) => badge(r.status) }],
    load: ({ page, pageSize }) => api.list("/admin/devices", { status: "pending", page, pageSize }),
    rowActions: (row, reload) => deviceActionButtons(ctx, row, reload),
    emptyText: "No devices are waiting. After an employee registers with a token, the device appears here.",
  });

  const people = (await loading).flatMap((l) => l.items);

  function showToken(res, employee) {
    const box = h("div", { class: "token-box", tabindex: "0", "aria-label": "Enrollment token" }, res.token);
    const copy = btn("Copy token", async () => { toast((await copyText(res.token)) ? "Token copied." : "Copy failed. Select the text and copy it manually."); }, { kind: "primary", sm: false });
    openDialog({
      title: `Enrollment token for ${employee.name}`,
      body: h("div", { class: "stack" },
        h("div", { class: "alert warn", role: "alert" }, "This token is shown only once. Copy it now and give it to the employee securely. It cannot be viewed again."),
        box, h("p", { class: "small muted" }, `Expires ${fmtDate(res.expiresAt)}. It can be used for one device registration.`), h("div", { class: "row" }, copy)),
      actions: [h("button", { type: "button", class: "btn", onclick: (e) => e.target.closest("dialog").close() }, "I have copied it")],
      onClose: () => pending.reload(),
    });
  }

  const sel = h("select", { id: "enroll-employee", required: true }, h("option", { value: "" }, "Choose an employee…"), people.map((p) => h("option", { value: p.id, selected: p.id === params.employee }, `${p.name} (${p.status})`)));
  const exp = formField({ name: "expires", label: "Token expires after", type: "select", options: EXPIRIES, value: "240" });
  const err = h("div", { class: "alert bad hidden", role: "alert" });
  const submit = h("button", { type: "submit", class: "btn primary" }, "Issue token");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.classList.add("hidden");
    const employee = people.find((p) => p.id === sel.value); if (!employee) { err.textContent = "Choose an employee."; err.classList.remove("hidden"); return; }
    submit.disabled = true;
    try { const res = await api.post("/admin/enrollment-tokens", { employeeId: employee.id, expiresInMinutes: Number(exp.querySelector("select").value) }); showToken(res, employee); }
    catch (ex) { toastError(ex); err.textContent = ex.message; err.classList.remove("hidden"); } finally { submit.disabled = false; }
  } },
  err, h("div", { class: "form-row" }, h("div", { class: "field" }, h("label", { for: "enroll-employee" }, "Employee"), sel), exp, submit));
  if (!people.length) form.prepend(h("div", { class: "alert warn" }, "There is no active employee to issue a token to. ", h("a", { href: "#/employees" }, "Add or activate one first"), "."));

  return h("div", { class: "stack" },
    pageHead("Enrollment", "Give an employee a token, then approve the device they register with it."),
    h("details", { class: "card more" }, h("summary", {}, "How enrollment works, in four steps"), h("ol", { class: "steps" }, h("li", {}, "Add the employee under Employees."), h("li", {}, "Choose Onboard to activate them and get their first token, or issue a token to an active employee below."), h("li", {}, "The employee registers their device with the token; it appears as pending."), h("li", {}, "Approve the device to let it receive policies and software."))),
    ctx.config.mock ? h("div", { class: "alert" }, "Mock mode: a test device is registered automatically about 6 seconds after a token is issued. Use Refresh below to see it.") : null,
    issuable ? card("Issue an enrollment token", form) : h("div", { class: "alert" }, "Your role can view devices waiting for approval. An administrator issues tokens and approves devices."),
    cardWith("Pending device approvals", btn("Refresh", () => pending.reload()), pending.el));
}
