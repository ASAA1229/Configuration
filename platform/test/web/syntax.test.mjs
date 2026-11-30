// Every browser module must at least parse; the views are only loaded in a browser, so unit tests would miss typos.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web");
const walk = (d) => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));

test("all web .mjs modules parse", () => {
  const files = walk(WEB).filter((f) => f.endsWith(".mjs"));
  assert.ok(files.length >= 20);
  for (const f of files) {
    assert.doesNotThrow(() => execFileSync(process.execPath, ["--check", f], { stdio: "pipe" }), f);
  }
});

test("HTML pages reference only same-origin assets (no CDN)", async () => {
  const { readFileSync } = await import("node:fs");
  for (const p of ["admin/index.html", "portal/index.html"]) {
    const html = readFileSync(join(WEB, p), "utf8");
    for (const m of html.matchAll(/(?:src|href)="([^"]+)"/g)) assert.ok(!/^(https?:)?\/\//.test(m[1]) || m[1].startsWith("data:"), `${p}: ${m[1]}`);
  }
});
