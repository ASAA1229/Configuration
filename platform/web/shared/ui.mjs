// Shared UI building blocks: toasts, dialogs, confirmation, forms, searchable/paginated tables, badges, tabs, theme.
import { h, clear, replaceChildren, titleCase } from "./dom.mjs";
import { describeError } from "./api.mjs";

const SVG_NS = "http://www.w3.org/2000/svg";

// Original ASAA Configuration mark: a hexagon with an inner sliders glyph.
export function logo() {
  const mk = (n, a) => { const e = document.createElementNS(SVG_NS, n); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); return e; };
  const svg = mk("svg", { viewBox: "0 0 32 32", role: "img", "aria-label": "ASAA Configuration" });
  svg.appendChild(mk("path", { d: "M16 2l11.3 6.5v13L16 28 4.7 21.5v-13z", fill: "#0b6e78" }));
  for (const [x, y] of [[11, 12], [19, 20]]) {
    svg.appendChild(mk("path", { d: "M8 " + y + "h16", stroke: "#ffffff", "stroke-width": "2", "stroke-linecap": "round" }));
    svg.appendChild(mk("circle", { cx: x + 2, cy: y, r: "3", fill: "#f0b34a" }));
  }
  return svg;
}

export function brand(subtitle) {
  return h("div", { class: "brand" }, logo(), h("div", {}, "ASAA Configuration", subtitle ? h("small", {}, subtitle) : null));
}

// ---------- Toasts ----------
let toastRoot;
export function toast(message, kind = "info") {
  if (!toastRoot) {
    toastRoot = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
    document.body.appendChild(toastRoot);
  }
  const t = h("div", { class: `toast ${kind === "error" ? "bad" : ""}` }, message);
  toastRoot.appendChild(t);
  setTimeout(() => t.remove(), kind === "error" ? 9000 : 4500);
}

export function toastError(err) { toast(describeError(err), "error"); }

// ---------- Dialogs ----------
// Opens a modal <dialog> (focus trap and Escape come from the platform) and restores focus on close.
export function openDialog({ title, body, actions = [], wide = false, onClose }) {
  const previous = document.activeElement;
  const titleId = `dlg-${Math.random().toString(36).slice(2, 9)}`;
  const dlg = h("dialog", { class: wide ? "wide" : "", "aria-labelledby": titleId });
  const close = (result) => { try { dlg.close(); } catch { /* already closed */ } dlg.dataset.result = result ?? ""; };
  const closeBtn = h("button", { type: "button", class: "btn sm", "aria-label": "Close dialog", onclick: () => close("") }, "Close");
  dlg.append(
    h("div", { class: "dlg-head" }, h("h2", { id: titleId }, title), closeBtn),
    h("div", { class: "dlg-body" }, body),
    actions.length ? h("div", { class: "dlg-foot" }, actions) : null,
  );
  dlg.addEventListener("close", () => { dlg.remove(); previous?.focus?.(); onClose?.(dlg.dataset.result); });
  document.body.appendChild(dlg);
  dlg.showModal();
  return { dialog: dlg, close };
}

// Resolves true when the user confirms. Destructive actions get the danger style and Cancel is focused by default.
export function confirmDialog({ title, message, confirmLabel = "Confirm", danger = false, typeToConfirm }) {
  return new Promise((resolve) => {
    let decided = false;
    const done = (v) => { if (!decided) { decided = true; resolve(v); } handle.close(); };
    const confirmBtn = h("button", { type: "button", class: `btn ${danger ? "danger solid" : "primary"}`, onclick: () => done(true), disabled: Boolean(typeToConfirm) }, confirmLabel);
    const cancelBtn = h("button", { type: "button", class: "btn", autofocus: true, onclick: () => done(false) }, "Cancel");
    const body = h("div", {}, h("p", {}, message));
    if (typeToConfirm) {
      const input = h("input", { id: "confirm-text", type: "text", autocomplete: "off", oninput: (e) => { confirmBtn.disabled = e.target.value.trim() !== typeToConfirm; } });
      body.append(h("div", { class: "field" }, h("label", { for: "confirm-text" }, `Type "${typeToConfirm}" to confirm`), input));
    }
    const handle = openDialog({ title, body, actions: [cancelBtn, confirmBtn], onClose: () => { if (!decided) { decided = true; resolve(false); } } });
    cancelBtn.focus();
  });
}

let fieldSeq = 0;
// Builds a labelled form control. type: text, email, number, textarea, select, checkbox, file, datetime-local.
export function formField({ name, label, type = "text", value = "", options = [], required = false, help, rows = 6, min, max, accept, placeholder }) {
  const id = `f-${name}-${++fieldSeq}`;
  const helpId = help ? `${id}-h` : undefined;
  let control;
  if (type === "textarea") control = h("textarea", { id, name, rows, required, "aria-describedby": helpId, spellcheck: "false" }, value);
  else if (type === "select") {
    control = h("select", { id, name, required, "aria-describedby": helpId },
      options.map((o) => { const opt = typeof o === "object" ? o : { value: o, label: titleCase(o) }; return h("option", { value: opt.value, selected: String(opt.value) === String(value) }, opt.label); }));
  } else if (type === "checkbox") {
    control = h("input", { id, name, type, checked: Boolean(value), "aria-describedby": helpId });
    return h("div", { class: "field" }, h("label", { class: "inline-field", for: id }, control, label), help ? h("span", { class: "help", id: helpId }, help) : null);
  } else control = h("input", { id, name, type, value, required, min, max, accept, placeholder, "aria-describedby": helpId, autocomplete: "off" });
  return h("div", { class: "field" }, h("label", { for: id }, label, required ? h("span", { class: "muted" }, " (required)") : null), control, help ? h("span", { class: "help", id: helpId }, help) : null);
}

export function readForm(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") out[el.name] = el.checked;
    else if (el.type === "file") out[el.name] = el.files?.[0] ?? null;
    else out[el.name] = el.value;
  }
  return out;
}

// A dialog containing a form. onSubmit(values) may throw; its message and request id are shown inline.
export function formDialog({ title, fields, submitLabel = "Save", onSubmit, intro, wide }) {
  return new Promise((resolve) => {
    const errBox = h("div", { class: "alert bad hidden", role: "alert" });
    const submit = h("button", { type: "submit", class: "btn primary" }, submitLabel);
    const form = h("form", { novalidate: false }, intro ? h("p", { class: "muted" }, intro) : null, errBox, fields.map(formField));
    let result = null;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      submit.disabled = true; errBox.classList.add("hidden");
      try { result = (await onSubmit(readForm(form))) ?? true; handle.close(); } catch (err) {
        errBox.textContent = describeError(err); errBox.classList.remove("hidden"); submit.disabled = false;
      }
    });
    const cancel = h("button", { type: "button", class: "btn", onclick: () => handle.close() }, "Cancel");
    const body = h("div", {}, form);
    const handle = openDialog({ title, body, wide, actions: [cancel, h("button", { type: "button", class: "btn primary", hidden: true })], onClose: () => resolve(result) });
    // Put the real submit button in the footer, tied to the form.
    const foot = handle.dialog.querySelector(".dlg-foot");
    clear(foot); submit.setAttribute("form", ""); foot.append(cancel, submit);
    form.id = `form-${++fieldSeq}`; submit.setAttribute("form", form.id);
    form.querySelector("input,select,textarea")?.focus();
  });
}

// ---------- Badges ----------
const STATUS_KIND = {
  active: "ok", approved: "ok", compliant: "ok", verified: "ok", succeeded: "ok", completed: "ok", published: "ok", healthy: "ok", online: "ok", up: "ok", running: "info",
  pending: "warn", created: "warn", draft: "warn", unknown: "warn", paused: "warn", stale: "warn", unsigned: "warn", degraded: "warn", requested: "info", in_progress: "info", deprecated: "warn", suspended: "warn",
  rejected: "bad", halted: "bad", revoked: "bad", failed: "bad", non_compliant: "bad", invalid: "bad", deactivated: "bad", rolled_back: "bad", offline: "bad", down: "bad", retired: "bad", critical: "bad", high: "bad", medium: "warn", low: "info", error: "bad", warning: "warn", success: "ok", failure: "bad", denied: "bad", withdrawn: "warn",
};
export function badge(value, kind) {
  const v = String(value ?? "unknown");
  return h("span", { class: `badge ${kind ?? STATUS_KIND[v] ?? ""}` }, titleCase(v));
}

// ---------- Tabs ----------
export function tabs(items, { initial = 0, onChange } = {}) {
  const panel = h("div", { role: "tabpanel", tabindex: "0" });
  const list = h("div", { class: "tabs", role: "tablist" });
  const buttons = items.map((it, i) => h("button", {
    type: "button", class: "tab", role: "tab", id: `tab-${fieldSeq}-${i}`, "aria-selected": String(i === initial), tabindex: i === initial ? "0" : "-1",
    onclick: () => select(i),
    onkeydown: (e) => {
      const n = items.length;
      const next = e.key === "ArrowRight" ? (i + 1) % n : e.key === "ArrowLeft" ? (i - 1 + n) % n : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : null;
      if (next !== null) { e.preventDefault(); select(next); buttons[next].focus(); }
    },
  }, it.label));
  fieldSeq++;
  async function select(i) {
    buttons.forEach((b, j) => { b.setAttribute("aria-selected", String(i === j)); b.tabIndex = i === j ? 0 : -1; });
    panel.setAttribute("aria-labelledby", buttons[i].id);
    replaceChildren(panel, h("div", { class: "loading" }, "Loading…"));
    try { replaceChildren(panel, await items[i].render()); } catch (err) { replaceChildren(panel, h("div", { class: "alert bad", role: "alert" }, describeError(err))); }
    onChange?.(i);
  }
  list.append(...buttons);
  select(initial);
  return h("div", {}, list, panel);
}

// ---------- Data table with search, filters and pagination ----------
// load({ q, filters, page, pageSize }) -> { items, total }
export function dataTable({ caption, columns, load, filters = [], searchLabel = "Search", pageSize = 10, rowActions, emptyText = "Nothing to show.", searchable = true }) {
  const state = { q: "", filters: {}, page: 1 };
  const status = h("div", { class: "muted small", role: "status", "aria-live": "polite" });
  const tbody = h("tbody");
  const prev = h("button", { type: "button", class: "btn sm", onclick: () => { state.page--; reload(); } }, "Previous");
  const next = h("button", { type: "button", class: "btn sm", onclick: () => { state.page++; reload(); } }, "Next");
  const pageInfo = h("span", { class: "small muted" });
  const errBox = h("div", { class: "alert bad hidden", role: "alert" });
  const headRow = h("tr", {}, columns.map((c) => h("th", { scope: "col" }, c.label)), rowActions ? h("th", { scope: "col" }, "Actions") : null);
  const table = h("table", {}, h("caption", {}, caption), h("thead", {}, headRow), tbody);
  let timer; let seq = 0;

  const toolbar = h("div", { class: "toolbar" });
  if (searchable) {
    const id = `q-${++fieldSeq}`;
    toolbar.append(h("div", { class: "field" }, h("label", { for: id }, searchLabel),
      h("input", { id, type: "search", placeholder: "Type to search", oninput: (e) => { clearTimeout(timer); timer = setTimeout(() => { state.q = e.target.value.trim(); state.page = 1; reload(); }, 250); } })));
  }
  for (const f of filters) {
    const id = `flt-${f.name}-${++fieldSeq}`;
    toolbar.append(h("div", { class: "field" }, h("label", { for: id }, f.label),
      h("select", { id, onchange: (e) => { state.filters[f.name] = e.target.value; state.page = 1; reload(); } },
        h("option", { value: "" }, "All"), f.options.map((o) => (typeof o === "object" ? h("option", { value: o.value }, o.label) : h("option", { value: o }, titleCase(o)))))));
  }

  async function reload() {
    const mine = ++seq;
    status.textContent = "Loading…";
    try {
      const { items, total } = await load({ q: state.q, filters: state.filters, page: state.page, pageSize });
      if (mine !== seq) return;
      errBox.classList.add("hidden");
      const pages = Math.max(1, Math.ceil(total / pageSize));
      if (state.page > pages) { state.page = pages; return reload(); }
      replaceChildren(tbody);
      if (items.length === 0) tbody.append(h("tr", {}, h("td", { colspan: columns.length + (rowActions ? 1 : 0), class: "empty" }, emptyText)));
      for (const row of items) {
        tbody.append(h("tr", {}, columns.map((c) => h("td", {}, c.render ? c.render(row) : String(row[c.key] ?? "—"))),
          rowActions ? h("td", { class: "actions" }, h("div", { class: "row" }, rowActions(row, reload))) : null));
      }
      const from = total === 0 ? 0 : (state.page - 1) * pageSize + 1;
      const to = Math.min(total, state.page * pageSize);
      status.textContent = `Showing ${from}–${to} of ${total}`;
      pageInfo.textContent = `Page ${state.page} of ${pages}`;
      prev.disabled = state.page <= 1; next.disabled = state.page >= pages;
    } catch (err) {
      if (mine !== seq) return;
      errBox.textContent = describeError(err); errBox.classList.remove("hidden"); status.textContent = "";
    }
  }
  const el = h("div", {}, toolbar, errBox, h("div", { class: "table-wrap" }, table),
    h("div", { class: "pager" }, status, h("div", { class: "row" }, prev, pageInfo, next)));
  reload();
  return { el, reload };
}

// ---------- Theme ----------
export function initTheme(button) {
  const apply = (t) => { if (t) document.documentElement.setAttribute("data-theme", t); else document.documentElement.removeAttribute("data-theme"); };
  try { apply(localStorage.getItem("asaa.cfg.theme")); } catch { /* storage unavailable */ }
  const isDark = () => document.documentElement.getAttribute("data-theme") === "dark" || (!document.documentElement.getAttribute("data-theme") && matchMedia("(prefers-color-scheme: dark)").matches);
  const sync = () => button.setAttribute("aria-pressed", String(isDark()));
  button.addEventListener("click", () => {
    const t = isDark() ? "light" : "dark";
    apply(t); sync();
    try { localStorage.setItem("asaa.cfg.theme", t); } catch { /* ignore */ }
  });
  sync();
}

// Shared sign-in / error screens.
// The button shows progress while the sign-in service is contacted, and any failure appears on the card (never silently).
export function showSignIn(root, { title, subtitle, message, onSignIn }) {
  const note = message ? h("div", { class: "alert warn", role: "alert" }, message) : h("p", { class: "muted" }, "Sign in with your company account. You may be asked for a one-time code.");
  const status = h("div", { role: "status", "aria-live": "polite" });
  const button = h("button", { type: "button", class: "btn primary" }, "Sign in");
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true; button.textContent = "Opening sign-in…";
    replaceChildren(status);
    try {
      await onSignIn(); // navigates away on success
    } catch (e) {
      replaceChildren(status, h("div", { class: "alert bad", role: "alert" }, e?.message ? String(e.message) : "Sign-in could not be started. Please try again."));
      button.disabled = false; button.textContent = "Sign in";
    }
  });
  replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, brand(subtitle), h("h1", {}, title), note, status, button)));
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}
