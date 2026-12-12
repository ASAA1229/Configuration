import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom-shim.mjs";
import { esc, isSafeUrl, h, replaceChildren, fmtBytes, fmtAgo, titleCase } from "../../web/shared/dom.mjs";

installDom();

test("esc escapes all HTML-significant characters", () => {
  assert.equal(esc(`<img src=x onerror="a()">&'\``), "&lt;img src=x onerror=&quot;a()&quot;&gt;&amp;&#39;&#96;");
  assert.equal(esc(null), "");
  assert.equal(esc(12), "12");
});

test("isSafeUrl allows http(s), mailto and relative; blocks script schemes and protocol-relative", () => {
  for (const ok of ["https://a.test/x", "http://a.test", "mailto:a@b.test", "/admin/", "#/devices", "page.html"]) assert.equal(isSafeUrl(ok), true, ok);
  for (const bad of ["javascript:alert(1)", " JaVaScRiPt:alert(1)", "java\tscript:alert(1)", "data:text/html,x", "vbscript:x", "//evil.test", ""]) assert.equal(isSafeUrl(bad), false, JSON.stringify(bad));
});

test("h() puts untrusted strings in text nodes, never markup", () => {
  const evil = "<script>alert(1)</script><img src=x onerror=alert(2)>";
  const el = h("div", { class: "x" }, evil);
  assert.equal(el.childNodes.length, 1);
  assert.equal(el.textContent, evil);
  assert.ok(!el.outerText.includes("<script>"));
  assert.ok(el.outerText.includes("&lt;script>"));
});

test("h() refuses raw HTML attributes and non-function handlers", () => {
  assert.throws(() => h("div", { innerHTML: "<b>x</b>" }), /raw HTML/);
  assert.throws(() => h("div", { html: "<b>x</b>" }), /raw HTML/);
  assert.throws(() => h("div", { onclick: "alert(1)" }), /must be a function/);
});

test("h() drops unsafe href/src and keeps safe ones", () => {
  assert.equal(h("a", { href: "javascript:alert(1)" }).getAttribute("href"), null);
  assert.equal(h("a", { href: "#/x" }).getAttribute("href"), "#/x");
  assert.equal(h("img", { src: "data:image/png;base64,AA" }).getAttribute("src"), null);
});

test("h() wires event handlers, skips null children and flattens arrays", () => {
  let n = 0;
  const el = h("button", { onclick: () => n++ }, null, ["a", ["b"]], false, 3);
  el.listeners.click[0]();
  assert.equal(n, 1);
  assert.equal(el.textContent, "ab3");
});

test("replaceChildren clears first", () => {
  const el = h("div", {}, "old");
  replaceChildren(el, "new");
  assert.equal(el.textContent, "new");
});

test("formatters", () => {
  assert.equal(fmtBytes(2048), "2.0 KB");
  assert.equal(fmtBytes(10), "10 B");
  assert.equal(fmtAgo(null), "never");
  assert.equal(fmtAgo(new Date(0).toISOString(), 3 * 3600 * 1000), "3 h ago");
  assert.equal(titleCase("non_compliant"), "Non compliant");
});
