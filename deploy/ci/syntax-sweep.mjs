// Static analysis step 1: `node --check` on every JavaScript module in the repository (no execution).
import { spawnSync } from "node:child_process";
import { ROOT, walk } from "./lib.mjs";

const files = walk(".", (name) => /\.(mjs|cjs|js)$/.test(name));
let failed = 0;
for (const file of files) {
  const r = spawnSync(process.execPath, ["--check", file], { cwd: ROOT, encoding: "utf8" });
  if (r.status !== 0) { failed++; console.error(`FAIL ${file}\n${r.stderr}`); }
}
console.log(`syntax sweep: ${files.length} file(s), ${failed} failure(s)`);
process.exit(failed ? 1 : 0);
