// QR rendering for TOTP enrollment: vendored MIT encoder (web/shared/vendor/qrcodegen), checked by an independent
// mini decoder (format info, unmasking, byte-mode payload) so a broken vendoring/conversion is caught. TEMPORARY / TEST DATA.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import qrcodegen from "../../web/shared/vendor/qrcodegen/qrcodegen.mjs";
import { qrMatrix, qrPath, renderQrSvg } from "../../web/shared/qr.mjs";
import { installDom } from "./dom-shim.mjs";
import { totp } from "../../server/totp.mjs";

const dir = new URL("../../web/shared/vendor/qrcodegen/", import.meta.url);

test("vendor record: MIT license present and the vendored file matches its recorded hash", () => {
  const rec = JSON.parse(readFileSync(new URL("VENDOR.json", dir), "utf8"));
  assert.equal(rec.license, "MIT");
  assert.match(readFileSync(new URL("LICENSE", dir), "utf8"), /MIT License/);
  const vendored = readFileSync(new URL(rec.vendoredFile, dir), "utf8").split(String.fromCharCode(13, 10)).join(String.fromCharCode(10)); // git autocrlf on Windows must not change the hash
  assert.equal(createHash("sha256").update(vendored, "utf8").digest("hex"), rec.vendoredSha256);
  assert.match(rec.approval, /approval/i);
});

function decodeByteMode(modules, version, maskExpected, eccFormatBits) {
  const n = modules.length;
  const get = (x, y) => modules[y][x];
  // finder patterns
  for (const [ox, oy] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
    for (let i = 0; i < 7; i++) for (let j = 0; j < 7; j++) {
      const ring = Math.max(Math.abs(i - 3), Math.abs(j - 3));
      assert.equal(get(ox + j, oy + i), ring !== 2, `finder at ${ox},${oy}`);
    }
  }
  for (let i = 8; i < n - 8; i++) { assert.equal(get(6, i), i % 2 === 0); assert.equal(get(i, 6), i % 2 === 0); }
  // format info (copy 1): bits 0-5 at (8,i), 6 at (8,7), 7 at (8,8), 8 at (7,8), 9-14 at (14-i, 8)
  let bits = 0;
  for (let i = 0; i <= 5; i++) bits |= get(8, i) << i;
  bits |= get(8, 7) << 6; bits |= get(8, 8) << 7; bits |= get(7, 8) << 8;
  for (let i = 9; i < 15; i++) bits |= get(14 - i, 8) << i;
  const data5 = (bits ^ 0x5412) >> 10;
  assert.equal(data5 >> 3, eccFormatBits, "error correction level bits (the encoder may boost M to a higher level)");
  const mask = data5 & 7;
  assert.equal(mask, maskExpected);
  // function-module map for versions 1-2 (no version info, at most one alignment pattern)
  const fn = Array.from({ length: n }, () => Array(n).fill(false));
  const mark = (x0, y0, w, h) => { for (let y = y0; y < y0 + h; y++) for (let x = x0; x < x0 + w; x++) fn[y][x] = true; };
  mark(0, 0, 9, 9); mark(n - 8, 0, 8, 9); mark(0, n - 8, 9, 8);
  for (let i = 0; i < n; i++) { fn[6][i] = true; fn[i][6] = true; }
  if (version >= 2) mark(n - 9, n - 9, 5, 5);
  const m = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0][mask];
  const out = [];
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < n; vert++) for (let j = 0; j < 2; j++) {
      const x = right - j, upward = ((right + 1) & 2) === 0, y = upward ? n - 1 - vert : vert;
      if (!fn[y][x]) out.push(get(x, y) !== m(x, y));
    }
  }
  const take = (pos, len) => { let v = 0; for (let i = 0; i < len; i++) v = (v << 1) | (out[pos + i] ? 1 : 0); return v; };
  assert.equal(take(0, 4), 0b0100, "byte mode indicator");
  const count = take(4, 8);
  return Buffer.from(Array.from({ length: count }, (_, i) => take(12 + 8 * i, 8))).toString("utf8");
}

test("the encoder output decodes back to the text (format info, mask, byte-mode payload)", () => {
  for (const text of ["hi", "otpauth://t/a?s=ABCD", "Test data 12345"]) {
    const qr = qrcodegen.QrCode.encodeText(text, qrcodegen.QrCode.Ecc.MEDIUM);
    assert.ok(qr.version <= 2, `version ${qr.version} for the mini decoder`);
    const { modules } = qrMatrix(text);
    assert.equal(decodeByteMode(modules, qr.version, qr.mask, qr.errorCorrectionLevel.formatBits), text);
  }
});

test("a real otpauth enrollment URI fits and yields a square matrix of the expected size", () => {
  const uri = "otpauth://totp/ASAA%20Configuration:alice%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ASAA%20Configuration&algorithm=SHA1&digits=6&period=30";
  const { size, version, modules } = qrMatrix(uri);
  assert.equal(size, version * 4 + 17);
  assert.equal(modules.length, size);
  assert.ok(modules.every((r) => r.length === size));
  assert.ok(qrPath(modules).startsWith("M"));
  void totp;
});

test("renderQrSvg builds an attribute-only SVG (no inline style, no script, accessible label)", () => {
  installDom();
  const svg = renderQrSvg("otpauth://totp/x?secret=AAAA", { label: "Authenticator setup QR code" });
  assert.equal(svg.getAttribute("role"), "img");
  assert.equal(svg.getAttribute("aria-label"), "Authenticator setup QR code");
  assert.equal(svg.getAttribute("style"), null);
  assert.ok(svg.childNodes.length === 2);
});

test("web pages and modules load the QR code only from same-origin paths", () => {
  const src = readFileSync(new URL("../../web/shared/qr.mjs", import.meta.url), "utf8");
  assert.ok(!/https?:\/\//.test(src.replace(/\/\/.*$/gm, "")), "no remote URL in qr.mjs code");
  assert.match(readFileSync(new URL("../../web/shared/security-page.mjs", import.meta.url), "utf8"), /from "\/shared\/qr\.mjs"/);
});
