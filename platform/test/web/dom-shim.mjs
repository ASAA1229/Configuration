// A minimal DOM shim for node:test: just enough for the shared h() helper and string checks.
export class Node_ {
  constructor() { this.childNodes = []; this.parent = null; }
  get firstChild() { return this.childNodes[0] ?? null; }
  appendChild(c) { c.parent = this; this.childNodes.push(c); return c; }
  removeChild(c) { this.childNodes = this.childNodes.filter((x) => x !== c); c.parent = null; return c; }
}
export class Text_ extends Node_ { constructor(t) { super(); this.data = t; } get textContent() { return this.data; } }
export class Element_ extends Node_ {
  constructor(tag) { super(); this.tagName = tag.toUpperCase(); this.attributes = {}; this.listeners = {}; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  addEventListener(t, f) { (this.listeners[t] ??= []).push(f); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  // Serialises with escaped text so tests can assert that nothing became markup.
  get outerText() {
    const a = Object.entries(this.attributes).map(([k, v]) => ` ${k}="${String(v).replace(/"/g, "&quot;")}"`).join("");
    const tag = this.tagName.toLowerCase();
    return `<${tag}${a}>${this.childNodes.map((c) => (c instanceof Text_ ? c.data.replace(/</g, "&lt;") : c.outerText)).join("")}</${tag}>`;
  }
}
export function installDom() {
  globalThis.document = { createElement: (t) => new Element_(t), createTextNode: (t) => new Text_(t) };
}
