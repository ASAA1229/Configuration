// Helpers shared by the admin views.
import { h } from "/shared/dom.mjs";
import { toast, toastError } from "/shared/ui.mjs";

export function pageHead(title, intro, ...actions) {
  return h("div", { class: "page-head" }, h("div", {}, h("h1", {}, title), intro ? h("p", { class: "muted" }, intro) : null), actions.some(Boolean) ? h("div", { class: "row" }, actions) : null);
}

export function btn(label, onclick, { kind = "", sm = true, disabled = false, title } = {}) {
  return h("button", { type: "button", class: `btn ${kind} ${sm ? "sm" : ""}`.trim(), onclick, disabled, title }, label);
}

// Runs an async action; shows success or the error (with request id) and runs the follow-up.
export async function run(fn, { ok, after } = {}) {
  try {
    const out = await fn();
    if (ok) toast(typeof ok === "function" ? ok(out) : ok);
    if (after) await after(out);
    return out;
  } catch (err) { toastError(err); return null; }
}

export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "—")]));
}

export function card(title, ...children) {
  return h("section", { class: "card", "aria-label": title }, title ? h("h2", {}, title) : null, ...children);
}
// A card whose heading has an action next to it.
export function cardWith(title, action, ...children) {
  return h("section", { class: "card", "aria-label": title }, h("div", { class: "card-head" }, h("h2", {}, title), action), ...children);
}

// A number with its label and one line of context. With href the whole card is a link. tone: ok, warn or bad.
export function stat(label, value, { href, note, tone = "" } = {}) {
  return h(href ? "a" : "div", { class: `card stat-card ${tone}`.trim(), href }, h("div", { class: "small muted" }, label), h("div", { class: "stat" }, String(value ?? "—")), note ? h("div", { class: "small note" }, note) : null);
}

// Opens the audit log filtered to one item. Only administrators can read it, and the mock has no target ids.
export function historyButton(ctx, id, close) {
  return ctx.can("audit.view") && !ctx.config.mock ? btn("Audit history", () => { close?.(); ctx.go(`#/audit?target=${encodeURIComponent(id)}`); }, { sm: false }) : null;
}

export function selectField(label, id, options, value = "") {
  return h("div", { class: "field" }, h("label", { for: id }, label),
    h("select", { id }, options.map((o) => h("option", { value: o.value, selected: o.value === value }, o.label))));
}

export function targetLabel(t) { return t?.label ?? (t ? `${t.type}${t.id && t.id !== "*" ? `: ${t.id}` : ""}` : "—"); }

export function json(v) { return JSON.stringify(v, null, 2); }
