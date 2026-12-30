// Oracle deploy kit (deploy/oracle) and the Auth0 post-login Action (docs/deploy). Static checks of the Dockerfile,
// compose file and env example, plus a backup/restore round trip on TEMPORARY / TEST DATA in a temp directory.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { checkComposeBinds, parseComposeServices } from "../../../checks/lib/compose.mjs";
import { backup, listBackups, restore, paths } from "../../../deploy/oracle/sqlite-backup.mjs";

const ROOT = new URL("../../../", import.meta.url);
const read = (rel) => readFileSync(new URL(rel, ROOT), "utf8").replace(/\r\n/g, "\n");
const fromLine = (text) => /^FROM\s+(\S+)/m.exec(text)?.[1];

describe("deploy/oracle files", () => {
  const dockerfile = read("deploy/oracle/Dockerfile");
  const compose = read("deploy/oracle/compose.yaml");
  const envExample = read("deploy/oracle/.env.example");

  test("Dockerfile: same pinned base image as the approved server image, non-root, readiness health check on port 8443", () => {
    assert.match(fromLine(dockerfile), /@sha256:[0-9a-f]{64}$/);
    assert.equal(fromLine(dockerfile), fromLine(read("platform/server/Dockerfile")));
    assert.match(dockerfile, /^USER node$/m);
    assert.match(dockerfile, /^EXPOSE 8443$/m);
    assert.match(dockerfile, /^HEALTHCHECK [\s\S]*\/api\/v1\/ready/m, "readiness: database and signing key");
    assert.match(compose, /http:\/\/127\.0\.0\.1:8443\/api\/v1\/ready/, "compose health check uses readiness too");
    assert.match(dockerfile, /^COPY platform\/web platform\/web$/m, "serves the web apps on the same origin");
    assert.doesNotMatch(dockerfile, /^RUN .*\bnpm\b/m);
  });

  test("Dockerfile copies every module the server and the backup tool import (and the ignore file lets them through)", () => {
    const copies = [...dockerfile.matchAll(/^COPY (\S+) (\S+)$/gm)].map((m) => m[1]);
    const ignore = read("deploy/oracle/Dockerfile.dockerignore").split("\n").filter((l) => l.startsWith("!")).map((l) => l.slice(1).replace(/\/\*\*$/, ""));
    const inside = (rel, list) => list.some((c) => rel === c || rel.startsWith(c + "/"));
    const seen = new Set();
    const visit = (rel) => {
      if (seen.has(rel)) return;
      seen.add(rel);
      const text = read(rel);
      for (const m of text.matchAll(/(?:^|\s)(?:import|export)[^"'`]*?from\s+["'](\.{1,2}\/[^"']+)["']|import\(\s*["'](\.{1,2}\/[^"']+)["']\s*\)/gm)) {
        const spec = m[1] ?? m[2];
        visit(new URL(spec, new URL(rel, ROOT)).pathname.slice(new URL(ROOT).pathname.length));
      }
    };
    visit("platform/server/index.mjs");
    visit("deploy/oracle/sqlite-backup.mjs");
    assert.ok(seen.size > 20);
    for (const rel of seen) {
      assert.ok(inside(rel, copies), `${rel} is imported but not copied into the image`);
      assert.ok(inside(rel, ignore), `${rel} is excluded by Dockerfile.dockerignore`);
    }
  });

  test("compose: service configuration on the external asaa-edge network, no published port, named volumes", () => {
    const services = parseComposeServices(compose);
    assert.deepEqual(Object.keys(services), ["configuration"]);
    assert.deepEqual(services.configuration.ports, []);
    assert.ok(checkComposeBinds(compose).every((r) => r.ok), "data-locality bind rule");
    assert.match(compose, /^networks:\n  asaa-edge:\n    external: true$/m);
    assert.match(compose, /- config-data:\/data$/m);
    assert.match(compose, /- config-backups:\/backups$/m);
    assert.match(compose, /^volumes:\n  config-data:\n  config-backups:$/m);
    assert.match(compose, /PORT: "8443"/);
    assert.match(compose, /read_only: true/);
    assert.match(compose, /dockerfile: deploy\/oracle\/Dockerfile/);
    assert.doesNotMatch(compose, /^\s+image:/m, "local build, no pulled image");
  });

  test(".env.example: names only, and every name is read by the server or the build", () => {
    const keys = [];
    for (const line of envExample.split(/\r?\n/)) {
      if (!line.trim() || line.startsWith("#")) continue;
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
      assert.ok(m, `not a NAME= line: ${line}`);
      assert.equal(m[2], "", `${m[1]} must have no value`);
      keys.push(m[1]);
    }
    for (const k of ["OIDC_ISSUER", "OIDC_AUDIENCE", "OIDC_ROLES_CLAIM", "OIDC_CLAIM_NAMESPACE", "TRUSTED_PROXIES"]) assert.ok(keys.includes(k), k);
    const sources = ["platform/server/config.mjs", "platform/server/manifest.mjs", "deploy/oracle/compose.yaml", "deploy/oracle/sqlite-backup.mjs"].map(read).join("\n");
    for (const k of keys) assert.ok(sources.includes(k), `${k} is not used anywhere`);
  });

  test("shell scripts call the backup tool that is in the image", () => {
    assert.match(read("deploy/oracle/backup.sh"), /node deploy\/oracle\/sqlite-backup\.mjs backup/);
    assert.match(read("deploy/oracle/restore.sh"), /docker compose stop configuration[\s\S]*sqlite-backup\.mjs restore "\$NAME" --yes[\s\S]*docker compose up -d configuration/);
  });
});

describe("deploy/oracle backup and restore (TEMPORARY / TEST DATA)", () => {
  test("backup includes database, packages and signing key; restore puts them back and sets old WAL files aside", () => {
    const dir = mkdtempSync(join(tmpdir(), "cfg-oracle-backup-"));
    try {
      const p = paths({ DATA_DIR: join(dir, "data"), BACKUP_DIR: join(dir, "backups") });
      mkdirSync(join(dir, "data", "packages"), { recursive: true });
      mkdirSync(join(dir, "data", "keys"), { recursive: true });
      writeFileSync(join(dir, "data", "packages", "a.bin"), "artifact-1");
      writeFileSync(p.key, "TEST KEY 1");
      const db = new DatabaseSync(p.db);
      db.exec("PRAGMA journal_mode = WAL; CREATE TABLE t(v TEXT); INSERT INTO t VALUES ('before');");
      const first = backup(p, { keep: 14 });
      assert.ok(existsSync(join(first.dir, "config.db")));
      assert.ok(existsSync(join(first.dir, "extra", "server-signing.pem")));
      assert.ok(existsSync(join(first.dir, "artifacts", "a.bin")));

      db.exec("UPDATE t SET v = 'after'");
      db.close();
      writeFileSync(p.key, "TEST KEY 2");
      writeFileSync(join(dir, "data", "packages", "a.bin"), "artifact-2");
      writeFileSync(p.db + "-wal", "stale wal");

      const name = listBackups(p.backups)[0];
      const r = restore(p, name);
      assert.equal(r.restored, name);
      assert.ok(r.keptAside.some((f) => f.includes("-wal.pre-restore-")));
      assert.equal(existsSync(p.db + "-wal"), false);
      const check = new DatabaseSync(p.db, { readOnly: true });
      assert.equal(check.prepare("SELECT v FROM t").get().v, "before");
      check.close();
      assert.equal(readFileSync(p.key, "utf8"), "TEST KEY 1");
      assert.equal(readFileSync(join(dir, "data", "packages", "a.bin"), "utf8"), "artifact-1");
      assert.throws(() => restore(p, "../etc"), /must look like/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("keep prunes the oldest backups", () => {
    const dir = mkdtempSync(join(tmpdir(), "cfg-oracle-prune-"));
    try {
      const p = paths({ DATA_DIR: join(dir, "data"), BACKUP_DIR: join(dir, "backups") });
      mkdirSync(join(dir, "data"), { recursive: true });
      new DatabaseSync(p.db).close();
      for (const n of ["20260101T000000Z", "20260102T000000Z"]) mkdirSync(join(p.backups, n), { recursive: true });
      const r = backup(p, { keep: 2 });
      assert.deepEqual(r.pruned, ["20260101T000000Z"]);
      assert.equal(listBackups(p.backups).length, 2);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("Auth0 post-login Action (docs/deploy/auth0-post-login-action.cjs)", () => {
  const { onExecutePostLogin } = createRequire(import.meta.url)("../../../docs/deploy/auth0-post-login-action.cjs");
  const run = async (event) => {
    const id = {}; const access = {};
    await onExecutePostLogin(event, { idToken: { setCustomClaim: (k, v) => { id[k] = v; } }, accessToken: { setCustomClaim: (k, v) => { access[k] = v; } } });
    return { id, access };
  };

  test("copies Configuration roles from app_metadata and RBAC into both tokens; profile and session into the access token", async () => {
    const { id, access } = await run({ user: { email: "a@example.test", email_verified: true, name: "Ada", app_metadata: { roles: ["config-admin", "superuser", 3] } }, authorization: { roles: ["employee"] }, session: { id: "s-1" } });
    assert.deepEqual(id["https://asaa1229/roles"], ["config-admin", "employee"]);
    assert.deepEqual(access["https://asaa1229/roles"], ["config-admin", "employee"]);
    assert.equal(access["https://asaa1229/email"], "a@example.test");
    assert.equal(access["https://asaa1229/email_verified"], true);
    assert.equal(access["https://asaa1229/name"], "Ada");
    assert.equal(access["https://asaa1229/sid"], "s-1");
  });

  test("a user without roles gets an empty list", async () => {
    const { id, access } = await run({ user: {} });
    assert.deepEqual(id["https://asaa1229/roles"], []);
    assert.deepEqual(access["https://asaa1229/roles"], []);
    assert.equal("https://asaa1229/email" in access, false);
  });

  test("the claim names match the web config (rolesClaim) and the API audience", () => {
    for (const app of ["admin", "portal"]) {
      const hosted = JSON.parse(read(`platform/web/${app}/config.json`)).hosted;
      assert.equal(hosted.rolesClaim, "https://asaa1229/roles");
      assert.equal(hosted.audience, "https://asaa-api.asaa1229");
    }
    const readme = read("deploy/oracle/README.md");
    assert.match(readme, /OIDC_ROLES_CLAIM=https:\/\/asaa1229\/roles/);
    assert.match(readme, /OIDC_CLAIM_NAMESPACE=https:\/\/asaa1229\//);
    assert.match(readme, /OIDC_AUDIENCE=https:\/\/asaa-api\.asaa1229/);
  });
});
