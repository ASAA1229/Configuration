// Local QR rendering for TOTP enrollment (no CDN: the CSP only allows same-origin scripts).
// Encoder: shared/vendor/qrcodegen (MIT, see VENDOR.json). Output is an SVG built from DOM nodes with attributes only (no inline styles).
import qrcodegen from "./vendor/qrcodegen/qrcodegen.mjs";

// Returns { size, border, modules } where modules[y][x] is true for dark. ECC level M, byte mode.
export function qrMatrix(text) {
  const qr = qrcodegen.QrCode.encodeText(String(text), qrcodegen.QrCode.Ecc.MEDIUM);
  const modules = [];
  for (let y = 0; y < qr.size; y++) { const row = []; for (let x = 0; x < qr.size; x++) row.push(qr.getModule(x, y)); modules.push(row); }
  return { size: qr.size, version: qr.version, modules };
}

// SVG path data: one rectangle per dark module (border = quiet zone in modules).
export function qrPath(modules, border = 4) {
  const parts = [];
  modules.forEach((row, y) => row.forEach((dark, x) => { if (dark) parts.push(`M${x + border},${y + border}h1v1h-1z`); }));
  return parts.join("");
}

export function renderQrSvg(text, { label = "QR code", border = 4, doc = globalThis.document } = {}) {
  const { size, modules } = qrMatrix(text);
  const ns = "http://www.w3.org/2000/svg";
  const dim = size + border * 2;
  const svg = doc.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ viewBox: `0 0 ${dim} ${dim}`, role: "img", "aria-label": label, width: "200", height: "200", "shape-rendering": "crispEdges" })) svg.setAttribute(k, v);
  const bg = doc.createElementNS(ns, "rect");
  for (const [k, v] of Object.entries({ width: String(dim), height: String(dim), fill: "#ffffff" })) bg.setAttribute(k, v);
  const path = doc.createElementNS(ns, "path");
  path.setAttribute("d", qrPath(modules, border)); path.setAttribute("fill", "#000000");
  svg.appendChild(bg); svg.appendChild(path);
  return svg;
}
