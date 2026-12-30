// Live commit check (deploy/ops/check-live-commit.mjs) on a temporary git repository. TEMPORARY / TEST DATA only.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { backupVerdict, compareCommit, DEPLOYED_PATHS, readManifest } from "../../../deploy/ops/check-live-commit.mjs";

let dir, git;
const commit = (file, text) => {
  mkdirSync(join(dir, file, ".."), { recursive: true });
  writeFileSync(join(dir, file), text);
  git("add", "-A");
  git("commit", "-q", "-m", file);
  return git("rev-parse", "HEAD").trim();
};
before(() => {
  dir = mkdtempSync(join(tmpdir(), "cfg-live-commit-"));
  git = (...a) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@test.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  git("init", "-q", "-b", "main");
});
after(() => rmSync(dir, { recursive: true, force: true }));

test("same commit, behind without and with server changes, not on main, unknown and missing commit", () => {
  const first = commit("platform/server/a.mjs", "1");
  const check = (live) => compareCommit({ live, ref: "main", git });
  assert.equal(check(first.slice(0, 7)).ok, true);
  commit("docs/x.md", "docs");
  commit("deploy/oracle/README.md", "docs");
  const docsOnly = check(first.slice(0, 7));
  assert.equal(docsOnly.ok, true);
  assert.match(docsOnly.lines[0], /2 commit\(s\) behind.*none of them changes the running server/);
  commit("platform/server/a.mjs", "2");
  const behind = check(first.slice(0, 7));
  assert.equal(behind.ok, false);
  assert.match(behind.lines.join("\n"), /not deployed yet:\n {2}platform\/server\/a\.mjs/);
  git("checkout", "-q", "-b", "side", first);
  const side = commit("platform/server/b.mjs", "side");
  git("checkout", "-q", "main");
  assert.match(check(side.slice(0, 7)).lines[0], /is not on main/);
  assert.match(check("abcdef1").lines[0], /not in this repository/);
  for (const bad of [null, "", "main", "--help"]) assert.match(check(bad).lines[0], /does not report its commit/);
});

test("the compared paths are the ones the image is built from", () => {
  const dockerfile = readFileSync(new URL("../../../deploy/oracle/Dockerfile", import.meta.url), "utf8");
  for (const [, src] of dockerfile.matchAll(/^COPY (\S+) \S+\r?$/gm)) assert.ok(DEPLOYED_PATHS.some((p) => src === p || src.startsWith(`${p}/`)), src);
});

test("a degraded backup fails the check; an older server that does not report it does not", () => {
  assert.equal(backupVerdict({ checks: { backups: "ok" } }).ok, true);
  assert.equal(backupVerdict({ checks: { backups: "degraded" } }).ok, false);
  assert.equal(backupVerdict({ environment: "production", checks: { backups: "disabled" } }).ok, false);
  assert.equal(backupVerdict({ checks: {} }).ok, true);
});

test("an unreachable server is an error after the retries", async () => {
  let calls = 0;
  await assert.rejects(readManifest("https://live.invalid", { waitMs: 1, fetchImpl: async () => { calls++; return { ok: false, status: 502 }; } }), /could not be read: HTTP 502/);
  assert.equal(calls, 3);
});
