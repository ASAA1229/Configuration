// JWT verification, role checks, error format, employee lifecycle, identity actions, sessions. TEMPORARY / TEST DATA.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { adminToken, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc }); });
after(async () => { await ctx.cleanup(); await kc.close(); });

const expectError = (res, status, code) => {
  assert.equal(res.status, status, res.text);
  assert.equal(res.json.error.code, code);
  assert.equal(typeof res.json.error.message, "string");
  assert.match(res.json.error.requestId, /^[0-9a-f-]{36}$/);
  assert.equal(res.headers.get("x-request-id"), res.json.error.requestId);
};

describe("JWT verification against a local test JWKS", () => {
  test("accepts a valid RS256 token and exposes roles", async () => {
    const r = await ctx.api("GET", "/me", { token: kc.mint({ roles: ["employee"], email: "nobody@test.invalid" }) });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.roles, ["employee"]);
  });
  test("rejects missing, malformed, expired, wrong-issuer, wrong-client and bad-signature tokens", async () => {
    expectError(await ctx.api("GET", "/me"), 401, "unauthenticated");
    expectError(await ctx.api("GET", "/me", { token: "not.a.jwt" }), 401, "unauthenticated");
    expectError(await ctx.api("GET", "/me", { token: kc.mint({ roles: ["employee"], expIn: -600 }) }), 401, "unauthenticated");
    expectError(await ctx.api("GET", "/me", { token: kc.mint({ roles: ["employee"], iss: "http://evil.invalid/realms/asaa" }) }), 401, "unauthenticated");
    expectError(await ctx.api("GET", "/me", { token: kc.mint({ roles: ["employee"], azp: "some-other-client" }) }), 401, "unauthenticated");
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expectError(await ctx.api("GET", "/me", { token: kc.mint({ roles: ["employee"], signWith: other }) }), 401, "unauthenticated");
  });
  test("rejects alg=none and HS256 downgrade tokens", async () => {
    const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const payload = b({ iss: kc.issuer, sub: "x", azp: "config-admin", exp: Math.floor(Date.now() / 1000) + 600, realm_access: { roles: ["config-admin"] } });
    expectError(await ctx.api("GET", "/admin/employees", { token: `${b({ alg: "none", kid: kc.state.kid })}.${payload}.` }), 401, "unauthenticated");
    expectError(await ctx.api("GET", "/admin/employees", { token: `${b({ alg: "HS256", kid: kc.state.kid })}.${payload}.AAAA` }), 401, "unauthenticated");
  });
  test("JWKS is cached and an unknown kid is rejected", async () => {
    const t = kc.mint({ roles: ["employee"] });
    await ctx.api("GET", "/me", { token: t });
    const hits = kc.state.jwksHits;
    await ctx.api("GET", "/me", { token: t });
    assert.equal(kc.state.jwksHits, hits, "second call is served from cache");
    const unknown = kc.mint({ roles: ["employee"], kidOverride: "rotated-key" });
    expectError(await ctx.api("GET", "/me", { token: unknown }), 401, "unauthenticated");
  });
});

describe("role checks", () => {
  test("employee cannot call admin APIs; helpdesk is read-only; admin can write", async () => {
    const employee = kc.mint({ roles: ["employee"] });
    const helpdesk = kc.mint({ roles: ["config-helpdesk"], azp: "config-admin" });
    expectError(await ctx.api("GET", "/admin/employees", { token: employee }), 403, "role_required");
    assert.equal((await ctx.api("GET", "/admin/employees", { token: helpdesk })).status, 200);
    expectError(await ctx.api("POST", "/admin/employees", { token: helpdesk, body: { email: "x@test.invalid", displayName: "x" } }), 403, "role_required");
    expectError(await ctx.api("GET", "/admin/audit", { token: helpdesk }), 403, "role_required");
    assert.equal((await ctx.api("GET", "/admin/audit", { token: adminToken(kc) })).status, 200);
  });
  test("portal API needs an active linked employee", async () => {
    const t = kc.mint({ sub: "kc-unlinked", roles: ["employee"], email: "ghost@test.invalid" });
    expectError(await ctx.api("GET", "/portal/catalog", { token: t }), 403, "employee_not_active");
  });
  test("role denials are audited", async () => {
    const r = await ctx.api("GET", "/admin/audit?action=auth.denied", { token: adminToken(kc) });
    assert.ok(r.json.total >= 1);
  });
});

describe("consistent error format", () => {
  test("404, 405, 400 and 413 all use { error: { code, message, requestId } }", async () => {
    expectError(await ctx.api("GET", "/nope"), 404, "not_found");
    expectError(await ctx.api("DELETE", "/health"), 405, "method_not_allowed");
    expectError(await ctx.api("POST", "/admin/employees", { token: adminToken(kc), raw: "{broken", headers: { "content-type": "application/json" } }), 400, "invalid_json");
    expectError(await ctx.api("POST", "/admin/employees", { token: adminToken(kc), body: { email: "bad", displayName: "x" } }), 400, "validation_error");
    expectError(await ctx.api("POST", "/agent/enroll", { raw: "x".repeat(2 * 1024 * 1024), headers: { "content-type": "application/json" } }), 413, "payload_too_large");
  });
  test("security headers and CORS allow-list", async () => {
    const r = await ctx.api("GET", "/health");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.match(r.headers.get("content-security-policy"), /default-src 'none'/);
    assert.equal(r.headers.get("access-control-allow-origin"), null);
    const pre = await fetch(`${ctx.base}/api/v1/me`, { method: "OPTIONS", headers: { origin: "http://evil.invalid", "access-control-request-method": "GET" } });
    assert.equal(pre.status, 403);
  });
});

describe("employee lifecycle without Keycloak admin credentials", () => {
  test("create, activate, suspend, activate, deactivate; invalid transitions are refused", async () => {
    const admin = adminToken(kc);
    const c = await ctx.api("POST", "/admin/employees", { token: admin, body: { email: "Bob@Test.Invalid", displayName: "Bob (TEST DATA)", keycloakUserId: "kc-bob" } });
    assert.equal(c.status, 201);
    assert.equal(c.json.status, "created");
    assert.equal(c.json.email, "bob@test.invalid");
    const id = c.json.id;
    expectError(await ctx.api("POST", `/admin/employees/${id}/suspend`, { token: admin }), 409, "invalid_lifecycle_transition");
    assert.equal((await ctx.api("POST", `/admin/employees/${id}/activate`, { token: admin })).json.employee.status, "active");
    const sus = await ctx.api("POST", `/admin/employees/${id}/suspend`, { token: admin });
    assert.equal(sus.json.employee.status, "suspended");
    // Not faked: no admin credentials, so the identity change is reported as queued.
    assert.equal(sus.json.identityProvider.status, "queued");
    assert.deepEqual(sus.json.identityProvider.actions.map((a) => a.action), ["disable_user", "logout_user"]);
    assert.equal((await ctx.api("POST", `/admin/employees/${id}/activate`, { token: admin })).json.employee.status, "active");
    const deact = await ctx.api("POST", `/admin/employees/${id}/deactivate`, { token: admin });
    assert.equal(deact.json.employee.status, "deactivated");
    expectError(await ctx.api("POST", `/admin/employees/${id}/activate`, { token: admin }), 409, "invalid_lifecycle_transition");
    const queued = await ctx.api("GET", "/admin/identity/actions", { token: admin });
    assert.ok(queued.json.items.length >= 4);
    assert.ok(queued.json.items.every((a) => a.status === "queued"));
    expectError(await ctx.api("POST", "/admin/identity/actions/flush", { token: admin }), 501, "not_yet_available");
    assert.equal((await ctx.api("DELETE", `/admin/employees/${id}`, { token: admin })).status, 204);
  });
  test("a suspended employee loses portal access and a duplicate email is a conflict", async () => {
    const admin = adminToken(kc);
    const e = await createActiveEmployee(ctx, kc, { email: "carol@test.invalid", kcId: "kc-carol" });
    const t = kc.mint({ sub: "kc-carol", roles: ["employee"], email: "carol@test.invalid" });
    assert.equal((await ctx.api("GET", "/portal/catalog", { token: t })).status, 200);
    await ctx.api("POST", `/admin/employees/${e.id}/suspend`, { token: admin });
    expectError(await ctx.api("GET", "/portal/catalog", { token: t }), 403, "employee_not_active");
    expectError(await ctx.api("POST", "/admin/employees", { token: admin, body: { email: "carol@test.invalid", displayName: "dup" } }), 409, "conflict");
  });
  test("first login links the Keycloak user to the employee by verified email only", async () => {
    const admin = adminToken(kc);
    const c = await ctx.api("POST", "/admin/employees", { token: admin, body: { email: "dave@test.invalid", displayName: "Dave (TEST DATA)" } });
    const unverified = kc.mint({ sub: "kc-dave", roles: ["employee"], email: "dave@test.invalid", emailVerified: false });
    assert.equal((await ctx.api("GET", "/me", { token: unverified })).json.employee, null);
    const verified = kc.mint({ sub: "kc-dave", roles: ["employee"], email: "dave@test.invalid" });
    assert.equal((await ctx.api("GET", "/me", { token: verified })).json.employee.id, c.json.id);
  });
  test("employee, department and assignment changes are audited with actor and timestamp", async () => {
    const admin = adminToken(kc);
    const dep = await ctx.api("POST", "/admin/departments", { token: admin, body: { name: "TEST DEPT Engineering" } });
    assert.equal(dep.status, 201);
    const e = await createActiveEmployee(ctx, kc, { email: "erin@test.invalid", kcId: "kc-erin" });
    await ctx.api("PATCH", `/admin/employees/${e.id}`, { token: admin, body: { departmentId: dep.json.id } });
    const a = await ctx.api("POST", "/admin/assignments", { token: admin, body: { employeeId: e.id, kind: "role", value: "engineer" } });
    assert.equal(a.status, 201);
    const log = await ctx.api("GET", `/admin/audit?targetType=employee&targetId=${e.id}`, { token: admin });
    const actions = log.json.items.map((i) => i.action);
    for (const want of ["employee.create", "employee.activate", "employee.update", "assignment.create"]) assert.ok(actions.includes(want), want);
    assert.ok(log.json.items.every((i) => i.actor_id === "admin-sub" && i.ts));
    expectError(await ctx.api("DELETE", `/admin/departments/${dep.json.id}`, { token: admin }), 409, "conflict");
    assert.equal((await ctx.api("GET", "/admin/audit/verify", { token: admin })).json.ok, true);
  });
});

describe("user sessions", () => {
  test("without Keycloak admin credentials sessions are platform-scoped and revocation blocks the session", async () => {
    const sid = "sess-own-1";
    const t = kc.mint({ sub: "kc-sess", roles: ["employee"], sid });
    assert.equal((await ctx.api("GET", "/me", { token: t })).status, 200);
    const list = await ctx.api("GET", "/me/sessions", { token: t });
    assert.equal(list.json.source, "platform");
    assert.ok(list.json.items.some((s) => s.id === sid && s.current));
    expectError(await ctx.api("DELETE", "/me/sessions/someone-elses", { token: t }), 403, "session_not_owned");
    const rev = await ctx.api("DELETE", `/me/sessions/${sid}`, { token: t });
    assert.equal(rev.json.keycloak, "not_configured");
    expectError(await ctx.api("GET", "/me", { token: t }), 401, "unauthenticated");
  });
});

describe("ending all sessions of an employee reaches the sign-in service, later if need be", () => {
  const CREDS = { keycloak: { adminClientId: "test-admin-client", adminClientSecret: "test-only-not-a-real-secret" } };
  const logouts = (kcId) => kc.state.admin.filter((c) => c.method === "POST" && c.url.endsWith(`/users/${kcId}/logout`)).length;
  const pending = async (c, id) => (await c.api("GET", "/admin/identity/actions", { token: adminToken(kc) })).json.items.filter((a) => a.employeeId === id);
  const revoke = async (c, id) => (await c.api("POST", `/admin/employees/${id}/sessions/revoke`, { token: adminToken(kc) })).json;

  test("not connected: the sign-out is queued once and sent when the service is connected", async () => {
    const admin = adminToken(kc);
    const first = await startApp({ keycloak: kc });
    let second;
    try {
      const e = await createActiveEmployee(first, kc, { email: "later@test.invalid", kcId: "kc-later" });
      assert.equal((await revoke(first, e.id)).keycloak, "queued");
      assert.deepEqual((await pending(first, e.id)).map((a) => [a.action, a.status]), [["logout_user", "queued"]]);
      assert.equal((await revoke(first, e.id)).keycloak, "queued");
      assert.equal((await pending(first, e.id)).length, 1, "a repeat does not queue a second sign-out");
      await first.api("POST", `/admin/employees/${e.id}/offboard`, { token: admin, body: {} });
      assert.deepEqual((await pending(first, e.id)).map((a) => a.action).sort(), ["disable_user", "logout_user"]);
      assert.equal(logouts("kc-later"), 0);
      await first.app.close();

      // The same database, restarted with admin credentials.
      second = await startApp({ keycloak: kc, configOverrides: { ...CREDS, dbPath: join(first.dir, "test.db") } });
      const sent = await second.api("POST", "/admin/identity/actions/flush", { token: admin });
      assert.ok(sent.json.items.length === 2 && sent.json.items.every((a) => a.status === "done"), sent.text);
      assert.equal(logouts("kc-later"), 1);
      assert.deepEqual(kc.state.admin.filter((c) => c.url.includes("/users/kc-later") && c.method !== "GET").map((c) => c.method), ["PUT", "POST"], "the account is turned off before the sign-out, so nobody can sign in between");
      assert.deepEqual(await pending(second, e.id), []);
      assert.equal((await second.api("GET", "/admin/audit/verify", { token: admin })).json.ok, true);
    } finally {
      if (second) await second.cleanup(); else await first.app.close().catch(() => {});
      rmSync(first.dir, { recursive: true, force: true });
    }
  });

  test("a failed call is kept for a retry; a repeat reuses it and completes it", async () => {
    let down = true;
    const fetchImpl = (url, init) => (down && String(url).endsWith("/logout") ? Promise.reject(new Error("TEST outage")) : fetch(url, init));
    const c = await startApp({ keycloak: kc, configOverrides: CREDS, deps: { fetchImpl } });
    try {
      for (const [email, kcId, retry] of [["flush@test.invalid", "kc-retry-1", "flush"], ["again@test.invalid", "kc-retry-2", "repeat"]]) {
        down = true;
        const e = await createActiveEmployee(c, kc, { email, kcId });
        assert.equal((await revoke(c, e.id)).keycloak, "failed: TEST outage");
        await revoke(c, e.id);
        assert.deepEqual((await pending(c, e.id)).map((a) => [a.action, a.status]), [["logout_user", "failed"]]);
        down = false;
        if (retry === "flush") await c.api("POST", "/admin/identity/actions/flush", { token: adminToken(kc) });
        else assert.equal((await revoke(c, e.id)).keycloak, "logged_out");
        assert.equal(logouts(kcId), 1, retry);
        assert.deepEqual(await pending(c, e.id), [], retry);
      }
    } finally { await c.cleanup(); }
  });

  test("an employee without a sign-in account queues nothing", async () => {
    const e = (await ctx.api("POST", "/admin/employees", { token: adminToken(kc), body: { email: "unlinked@test.invalid", displayName: "Unlinked (TEST DATA)" } })).json;
    assert.equal((await revoke(ctx, e.id)).keycloak, "not_linked");
    assert.deepEqual(await pending(ctx, e.id), []);
  });
});

describe("with Keycloak admin credentials (fake identity provider)", () => {
  let ctx2;
  before(async () => {
    kc.state.sessions = [{ id: "kc-sess-9", ipAddress: "127.0.0.1", start: 1, lastAccess: 2, clients: { a: "config-portal" } }];
    ctx2 = await startApp({ keycloak: kc, configOverrides: { keycloak: { adminClientId: "test-admin-client", adminClientSecret: "test-only-not-a-real-secret" } } });
  });
  after(async () => { await ctx2.cleanup(); });
  test("suspend disables the user and logs out sessions for real; sessions come from Keycloak", async () => {
    const admin = adminToken(kc);
    const e = await createActiveEmployee(ctx2, kc, { email: "frank@test.invalid", kcId: "kc-frank" });
    kc.state.admin.length = 0;
    const r = await ctx2.api("POST", `/admin/employees/${e.id}/suspend`, { token: admin });
    assert.equal(r.json.identityProvider.status, "applied");
    const calls = kc.state.admin.map((c) => `${c.method} ${c.url.replace(/^.*\/admin\/realms\/asaa/, "")}`);
    assert.ok(calls.includes("PUT /users/kc-frank"));
    assert.ok(calls.includes("POST /users/kc-frank/logout"));
    assert.match(kc.state.admin.find((c) => c.method === "PUT").body, /"enabled":false/);
    const t = kc.mint({ sub: "kc-frank", roles: ["employee"] });
    const s = await ctx2.api("GET", "/me/sessions", { token: t });
    assert.equal(s.json.source, "keycloak");
    assert.equal(s.json.items[0].id, "kc-sess-9");
    kc.state.admin.length = 0;
    const rev = await ctx2.api("DELETE", "/me/sessions/kc-sess-9", { token: t });
    assert.equal(rev.json.keycloak, "revoked");
    assert.ok(kc.state.admin.some((c) => c.method === "DELETE" && c.url.endsWith("/sessions/kc-sess-9")));
  });
});
