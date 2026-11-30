// Release management (CFG-24). Tagged releases are MANUAL (owner): this tool only proposes a version and drafts the changelog.
//   node deploy/release/changelog.mjs [--since <tag-or-commit>] [--write]   draft changelog from commit subjects
//   node deploy/release/changelog.mjs --bump patch|minor|major              print (and with --write, save) the next VERSION
// Release steps (owner): bump + changelog --write, commit, then `git tag -a vX.Y.Z -m "..."` and push the tag yourself.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const GROUPS = [["feat", "Features"], ["fix", "Fixes"], ["security", "Security"], ["perf", "Performance"], ["docs", "Documentation"], ["test", "Tests"], ["ci", "CI and deployment"], ["chore", "Maintenance"], ["refactor", "Maintenance"]];

export function parseSubject(subject) {
  const m = /^(\w+)(?:\(([^)]*)\))?!?:\s*(.+)$/.exec(subject);
  const type = m && GROUPS.some(([t]) => t === m[1]) ? m[1] : "other";
  const ids = [...subject.matchAll(/\bCFG-\d+\b/g)].map((x) => x[0]);
  return { type, scope: m?.[2] ?? "", text: m ? m[3] : subject, ids };
}

export function renderChangelog(version, date, subjects) {
  const by = new Map();
  for (const s of subjects) {
    const p = parseSubject(s);
    const title = p.type === "other" ? "Other" : GROUPS.find(([t]) => t === p.type)[1];
    if (!by.has(title)) by.set(title, []);
    by.get(title).push(`- ${p.scope ? `**${p.scope}**: ` : ""}${p.text}`);
  }
  let out = `## ${version} - ${date}\n`;
  for (const [title, items] of by) out += `\n### ${title}\n${[...new Set(items)].join("\n")}\n`;
  return out;
}

export function bump(version, kind) {
  const [a, b, c] = version.split(".").map(Number);
  if (kind === "major") return `${a + 1}.0.0`;
  if (kind === "minor") return `${a}.${b + 1}.0`;
  if (kind === "patch") return `${a}.${b}.${c + 1}`;
  if (/^\d+\.\d+\.\d+$/.test(kind)) return kind;
  throw new Error("bump must be patch, minor, major or x.y.z");
}

if (process.argv[1]?.endsWith("changelog.mjs")) {
  const argv = process.argv.slice(2);
  const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
  const versionFile = join(here, "VERSION");
  const current = readFileSync(versionFile, "utf8").trim();
  if (opt("--bump")) {
    const next = bump(current, opt("--bump"));
    console.log(next);
    if (argv.includes("--write")) writeFileSync(versionFile, next + "\n");
  } else {
    let since = opt("--since");
    if (!since) { try { since = execFileSync("git", ["describe", "--tags", "--abbrev=0"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { since = ""; } }
    const range = since ? [`${since}..HEAD`] : [];
    const subjects = execFileSync("git", ["log", "--no-merges", "--pretty=%s", ...range], { encoding: "utf8" }).split("\n").filter(Boolean);
    const text = renderChangelog(current, new Date().toISOString().slice(0, 10), subjects);
    if (argv.includes("--write")) {
      const file = join(here, "CHANGELOG.md");
      const old = existsSync(file) ? readFileSync(file, "utf8").replace(/^# Changelog\n+/, "") : "";
      writeFileSync(file, `# Changelog\n\n${text}\n${old}`);
      console.log(`wrote ${file}`);
    } else console.log(text);
  }
}
