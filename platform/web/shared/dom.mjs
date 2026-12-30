// DOM and escaping helpers. Untrusted data is only ever inserted as text nodes; never as HTML.

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };

// Escapes a value for use in an HTML text or attribute context (for the rare string-building case; prefer h()).
export function esc(value) {
  return String(value ?? "").replace(/[&<>"'`]/g, (c) => ESC[c]);
}

// Only http(s), mailto and relative URLs are allowed in href/src attributes.
export function isSafeUrl(value) {
  const v = String(value ?? "").trim().replace(/[\u0000-\u001f\s]+/g, "");
  if (v === "") return false;
  if (/^(https?:|mailto:)/i.test(v)) return true;
  return !/^[a-z][a-z0-9+.-]*:/i.test(v) && !v.startsWith("//");
}

const PROPS = new Set(["value", "checked", "disabled", "selected", "indeterminate"]);

// h("button", { class: "btn", onclick: fn }, "text", child) builds an element. Strings become text nodes.
export function h(tag, attrs, ...children) {
  const doc = globalThis.document;
  const el = doc.createElement(tag);
  for (const [name, val] of Object.entries(attrs ?? {})) {
    if (val === null || val === undefined || val === false) continue;
    if (name === "html" || name === "innerHTML" || name === "outerHTML") throw new Error("h(): raw HTML is not allowed");
    if (name.startsWith("on")) {
      if (typeof val !== "function") throw new Error(`h(): ${name} must be a function`);
      el.addEventListener(name.slice(2), val);
    } else if (name === "dataset") {
      for (const [k, v] of Object.entries(val)) el.setAttribute(`data-${k}`, String(v));
    } else if ((name === "href" || name === "src") && !isSafeUrl(val)) {
      continue;
    } else if (PROPS.has(name)) {
      el[name] = val;
      if (typeof val === "boolean") { if (val) el.setAttribute(name, ""); } else el.setAttribute(name, String(val));
    } else {
      el.setAttribute(name, val === true ? "" : String(val));
    }
  }
  append(el, children);
  return el;
}

export function append(el, children) {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else if (typeof c === "object") el.appendChild(c);
    else el.appendChild(globalThis.document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function replaceChildren(el, ...children) {
  clear(el);
  return append(el, children);
}

export function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// A <time> element: the date and time, with seconds and time zone on hover.
export function timeEl(iso) {
  const d = new Date(iso ?? NaN);
  if (Number.isNaN(d.getTime())) return h("span", {}, "—");
  return h("time", { datetime: d.toISOString(), title: fmtExact(iso) }, fmtDate(iso));
}

export function fmtExact(iso) {
  const d = new Date(iso ?? NaN);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(undefined, { dateStyle: "full", timeStyle: "long" });
}

export function fmtDuration(seconds) {
  if (!Number.isFinite(seconds)) return "—";
  const m = Math.floor(seconds / 60), hrs = Math.floor(m / 60), d = Math.floor(hrs / 24);
  if (d) return `${d} d ${hrs % 24} h`;
  if (hrs) return `${hrs} h ${m % 60} min`;
  return m ? `${m} min` : "less than a minute";
}

export function fmtAgo(iso, now = Date.now()) {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (Number.isNaN(s)) return "never";
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function fmtBytes(n) {
  if (!Number.isFinite(n)) return "—";
  const u = ["B", "KB", "MB", "GB"]; let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

export function titleCase(s) {
  return String(s ?? "").replace(/[_-]+/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}
