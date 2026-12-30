// Compares the commit that runs in production with main, and reports the backup check of the live server.
//   node deploy/ops/check-live-commit.mjs [--url <service manifest>] [--ref origin/main]
// Needs a full clone (git history). Reads one public address and signs in nowhere. Exit code 1 when the live server is
// not on main, is behind main in files that are part of the running server, cannot be read, or reports stale backups.
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs, ROOT } from "./paths.mjs";

export const LIVE_URL = "https://config.144-24-159-137.sslip.io/.well-known/asaa-service";
// What deploy/oracle/Dockerfile puts into the image, plus the compose file and scripts next to it.
export const DEPLOYED_PATHS = ["platform/package.json", "platform/core", "platform/contracts", "platform/server", "platform/web", "checks/lib/schema.mjs", "deploy/ops/backup-lib.mjs", "deploy/oracle"];
const DOCS = /\.md$/;

// git: (...args) => stdout, throws on a non-zero exit code. Returns { ok, lines }.
export function compareCommit({ live, ref, git }) {
  if (!/^[0-9a-f]{7,40}$/.test(String(live ?? ""))) return { ok: false, lines: ["the live server does not report its commit (CONFIG_BUILD_COMMIT is not set)"] };
  let head, full;
  try { head = git("rev-parse", "--verify", `${ref}^{commit}`).trim(); } catch { return { ok: false, lines: [`cannot resolve ${ref}: fetch the repository first`] }; }
  try { full = git("rev-parse", "--verify", `${live}^{commit}`).trim(); } catch { return { ok: false, lines: [`the live commit ${live} is not in this repository`] }; }
  if (full === head) return { ok: true, lines: [`live ${live} is ${ref}`] };
  try { git("merge-base", "--is-ancestor", full, head); } catch { return { ok: false, lines: [`the live commit ${live} is not on ${ref} (${head.slice(0, 7)}): something else was deployed`] }; }
  const changed = git("diff", "--name-only", full, head, "--", ...DEPLOYED_PATHS).split("\n").map((s) => s.trim()).filter((f) => f && !DOCS.test(f));
  const behind = Number(git("rev-list", "--count", `${full}..${head}`).trim());
  if (!changed.length) return { ok: true, lines: [`live ${live} is ${behind} commit(s) behind ${ref} (${head.slice(0, 7)}), and none of them changes the running server`] };
  return { ok: false, lines: [`live ${live} is ${behind} commit(s) behind ${ref} (${head.slice(0, 7)}); not deployed yet:`, ...changed.slice(0, 30).map((f) => `  ${f}`), ...(changed.length > 30 ? [`  and ${changed.length - 30} more`] : []), "Deploy with deploy/oracle/ship.sh"] };
}

export function backupVerdict(manifest) {
  const state = manifest?.checks?.backups;
  if (state === "ok") return { ok: true, line: "backups: ok" };
  if (state === undefined) return { ok: true, line: "backups: not reported by this version of the server" };
  if (state === "disabled") return { ok: manifest.environment !== "production", line: "backups: not checked by the server" };
  return { ok: false, line: "backups: NEED ATTENTION (administrator dashboard > Monitoring > Health says why)" };
}

export async function readManifest(url, { fetchImpl = fetch, tries = 3, waitMs = 5000 } = {}) {
  let last;
  for (let i = 0; i < tries; i++) {
    if (i) await new Promise((r) => setTimeout(r, waitMs));
    try {
      const res = await fetchImpl(url, { signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (err) { last = err; }
  }
  throw new Error(`the live server could not be read: ${last?.cause?.code ?? last?.message}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2));
  const git = (...a) => execFileSync("git", a, { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  try {
    const manifest = await readManifest(args.url ?? LIVE_URL);
    const commit = compareCommit({ live: manifest.commit, ref: args.ref ?? "origin/main", git });
    const backups = backupVerdict(manifest);
    for (const line of [...commit.lines, backups.line]) console.log(line);
    process.exitCode = commit.ok && backups.ok ? 0 : 1;
  } catch (err) { console.error(`error: ${err.message}`); process.exitCode = 1; }
}
