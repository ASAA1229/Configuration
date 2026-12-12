// Helpers shared by the admin views.
import { h } from "/shared/dom.mjs";
import { toast, toastError } from "/shared/ui.mjs";

export function pageHead(title, intro, ...actions) {
  return h("div", { class: "page-head" }, h("div", {}, h("h1", {}, title), intro ? h("p", { class: "muted" }, intro) : null), h("div", { class: "row" }, actions));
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

export function selectField(label, id, options, value = "") {
  return h("div", { class: "field" }, h("label", { for: id }, label),
    h("select", { id }, options.map((o) => h("option", { value: o.value, selected: o.value === value }, o.label))));
}

export function targetLabel(t) { return t?.label ?? (t ? `${t.type}${t.id && t.id !== "*" ? `: ${t.id}` : ""}` : "—"); }

export function json(v) { return JSON.stringify(v, null, 2); }
