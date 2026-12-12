// A minimal DOM shim for node:test: just enough for the shared h() helper and string checks.
export class Node_ {
  constructor() { this.childNodes = []; this.parent = null; }
  get firstChild() { return this.childNodes[0] ?? null; }
  appendChild(c) { c.parent = this; this.childNodes.push(c); return c; }
  remove() { if (this.parent) this.parent.removeChild(this); }
  removeChild(c) { this.childNodes = this.childNodes.filter((x) => x !== c); c.parent = null; return c; }
}
export class Text_ extends Node_ { constructor(t) { super(); this.data = t; } get textContent() { return this.data; } }
export class Element_ extends Node_ {
  constructor(tag) { super(); this.tagName = tag.toUpperCase(); this.attributes = {}; this.listeners = {}; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  addEventListener(t, f) { (this.listeners[t] ??= []).push(f); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(t) { this.childNodes = [new Text_(String(t))]; }
  get classList() {
    const get = () => new Set((this.attributes.class ?? "").split(/s+/).filter(Boolean));
    const set = (x) => { this.attributes.class = [...x].join(" "); };
    return { add: (c) => { const x = get(); x.add(c); set(x); }, remove: (c) => { const x = get(); x.delete(c); set(x); }, contains: (c) => get().has(c) };
  }
  get id() { return this.attributes.id ?? ""; }
  // Serialises with escaped text so tests can assert that nothing became markup.
  get outerText() {
    const a = Object.entries(this.attributes).map(([k, v]) => ` ${k}="${String(v).replace(/"/g, "&quot;")}"`).join("");
    const tag = this.tagName.toLowerCase();
    return `<${tag}${a}>${this.childNodes.map((c) => (c instanceof Text_ ? c.data.replace(/</g, "&lt;") : c.outerText)).join("")}</${tag}>`;
  }
}
export function installDom() {
  globalThis.document = { body: new Element_("body"), createElement: (t) => new Element_(t), createElementNS: (ns, t) => new Element_(t), createTextNode: (t) => new Text_(t) };
}
