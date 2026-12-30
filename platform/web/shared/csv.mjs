// CSV text for downloads. A cell that a spreadsheet would run as a formula is stored as text with a leading apostrophe.
export function csvCell(value) {
  let s = value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// columns: [[heading, row => value]]
export function toCsv(columns, rows) {
  return [columns.map(([head]) => head), ...rows.map((r) => columns.map(([, get]) => get(r)))].map((cells) => cells.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

// Reads every page of a list, up to `max` rows. Returns { items, total, truncated }.
export async function collectPages(load, { pageSize = 500, max = 10_000 } = {}) {
  const items = [];
  let total = 0;
  for (let page = 1; items.length < max; page++) {
    const r = await load({ page, pageSize });
    total = r.total;
    items.push(...r.items);
    if (r.items.length === 0 || items.length >= total) break;
  }
  return { items: items.slice(0, max), total, truncated: total > max };
}
