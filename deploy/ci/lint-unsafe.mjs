// Static analysis step 2: a small custom lint for unsafe patterns in platform code and scripts.
//   eval            eval(...) and new Function(...)
//   innerHTML       assignment from anything but a string literal (use textContent or DOM APIs)
//   child-process   child_process (or exec/spawn imports) inside platform/web (browser code must never spawn processes)
//   secret          hard-coded secrets: private keys, AWS/GitHub-style tokens, password/secret/token assigned a literal
// Exempt a single line with a trailing comment:  // lint-unsafe-ignore <rule> <reason>
// Test fixtures that exercise these patterns on purpose live in deploy/ci/test and are skipped. Run with --self-test to
// check the rules themselves.
import { readFileSync } from "node:fs";
import { walk } from "./lib.mjs";
import { ROOT } from "./lib.mjs";
import { join } from "node:path";

export const RULES = [
  { id: "eval", re: /(^|[^\w.$])eval\s*\(|new\s+Function\s*\(/, message: "eval or new Function" },
  { id: "innerHTML", message: "innerHTML/outerHTML assigned from a non-literal (XSS risk)", test: (line) => {
    const m = /\.(?:innerHTML|outerHTML)\s*\+?=\s*(.*)$/.exec(line);
    return !!m && !/^(["'])[^"'$]*\1\s*;?\s*(\/\/.*)?$/.test(m[1].trim()) && !/^`[^`$]*`\s*;?\s*(\/\/.*)?$/.test(m[1].trim());
  } },
  { id: "innerHTML", message: "insertAdjacentHTML with a non-literal", test: (line) => /insertAdjacentHTML\s*\(/.test(line) && !/insertAdjacentHTML\s*\(\s*[^,]+,\s*(["'])[^"'$]*\1\s*\)/.test(line) },
  { id: "child-process", re: /child_process|from\s+["']node:child_process["']/, message: "child_process in web code", onlyIn: /^platform\/web\// },
  { id: "secret", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, message: "private key material" },
  { id: "secret", re: /\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/, message: "token-shaped value" },
  { id: "secret", re: /\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*["'][^"'\s${}]{8,}["']/i, message: "secret-like name assigned a literal", skipIn: /(^|\/)(test|mock)\//, },
];

export function lintText(path, text) {
  const findings = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const ignore = /lint-unsafe-ignore\s+(\S+)/.exec(line)?.[1];
    for (const rule of RULES) {
      if (rule.onlyIn && !rule.onlyIn.test(path)) continue;
      if (rule.skipIn && rule.skipIn.test(path)) continue;
      if (ignore === rule.id) continue;
      if ((rule.test ? rule.test(line) : rule.re.test(line))) findings.push({ path, line: i + 1, rule: rule.id, message: rule.message });
    }
  });
  return findings;
}

if (process.argv[1]?.endsWith("lint-unsafe.mjs")) {
  if (process.argv.includes("--self-test")) {
    const bad = [
      ["a.mjs", "eval(x)", "eval"], ["a.mjs", "const f = new Function('a', body)", "eval"],
      ["a.mjs", "el.innerHTML = userInput;", "innerHTML"], ["a.mjs", "el.innerHTML = `<b>${name}</b>`;", "innerHTML"],
      ["platform/web/a.mjs", "import { exec } from 'node:child_process'", "child-process"],
      ["a.mjs", "const k = '-----BEGIN RSA PRIVATE KEY-----'", "secret"], ["a.mjs", "const password = 'hunter2hunter2'", "secret"],
    ];
    const good = [["a.mjs", "el.textContent = userInput;"], ["a.mjs", "el.innerHTML = '';"], ["platform/server/a.mjs", "import { spawn } from 'node:child_process'"], ["a.mjs", "const password = process.env.PASSWORD;"], ["a.mjs", "eval(x) // lint-unsafe-ignore eval fixture"]];
    let bad_ok = true;
    for (const [p, t, rule] of bad) if (!lintText(p, t).some((f) => f.rule === rule)) { console.error(`self-test: not flagged: ${t}`); bad_ok = false; }
    for (const [p, t] of good) if (lintText(p, t).length) { console.error(`self-test: wrongly flagged: ${t}`); bad_ok = false; }
    console.log(bad_ok ? "lint self-test: PASS" : "lint self-test: FAIL");
    process.exit(bad_ok ? 0 : 1);
  }
  const files = ["platform", "identity", "deploy", "checks", "agent"].flatMap((d) => walk(d, (n) => /\.(mjs|cjs|js|ts|html|ps1)$/.test(n)))
    .filter((f) => !f.startsWith("deploy/ci/"));
  const findings = files.flatMap((f) => lintText(f, readFileSync(join(ROOT, f), "utf8")));
  for (const f of findings) console.error(`${f.path}:${f.line} [${f.rule}] ${f.message}`);
  console.log(`unsafe-pattern lint: ${files.length} file(s), ${findings.length} finding(s)`);
  process.exit(findings.length ? 1 : 0);
}
