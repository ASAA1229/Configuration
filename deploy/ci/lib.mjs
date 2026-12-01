// Shared helpers for the CI scripts (standard library only).
import { readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SKIP_DIRS = new Set(["node_modules", ".git", "bin", "obj", "data", "export", "backups", "logs", "coverage", "dist"]);

// All files under `dir` (relative to the repo root) matching the predicate, sorted, forward slashes.
export function walk(dir, match) {
  const out = [];
  const start = join(ROOT, dir);
  const visit = (current) => {
    let entries;
    try { entries = readdirSync(current); } catch { return; }
    for (const name of entries) {
      const full = join(current, name);
      let st;
      try { st = statSync(full); } catch { continue; }
      if (st.isDirectory()) { if (!SKIP_DIRS.has(name)) visit(full); }
      else if (match(name, full)) out.push(relative(ROOT, full).replace(/\\/g, "/"));
    }
  };
  visit(start);
  return out.sort();
}
