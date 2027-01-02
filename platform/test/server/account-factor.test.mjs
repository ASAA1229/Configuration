// Security settings in /admin/status, the second factor of an administrator without an employee record, and
// break-glass. TEMPORARY / TEST DATA only.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadConfig, securityPosture } from "../../server/config.mjs";
import { createBreakGlass, MAX_MINUTES } from "../../server/services/break-glass.mjs";
import { base32Decode, totp } from "../../server/totp.mjs";
import { startApp, startFakeKeycloak } from "./helpers.mjs";

const code = (secret, offsetSec = 0) => totp(base32Decode(secret), Date.now() + offsetSec * 1000);
let kc;
before(async () => { kc = await startFakeKeycloak(); });
after(() => kc.close());
const mint = (sub, sid, extra = {}) => kc.mint({ sub, sid, roles: ["config-admin"], azp: "config-admin", email: `${sub}@test.invalid`, ...extra });
const withApp = async (configOverrides, fn, deps) => { const ctx = await startApp({ keycloak: kc, configOverrides, deps }); try { await fn(ctx); } finally { await ctx.cleanup(); } };

describe("security settings in /admin/status", () => {
  const FLAGS = { requireMfa: "requirePlatformMfa", policyApprovalRequired: "policyApprovalRequired", autoSuspendOnTamper: "autoSuspendOnTamper" };

  test("each flag is reported as the server applies it, on and off, with a warning only when off", async () => {
    for (const [option, name] of Object.entries(FLAGS)) {
      for (const on of [true, false]) {
        const all = { requireMfa: false, policyApprovalRequired: !on, autoSuspendOnTamper: !on, [option]: on };
        await withApp(all, async (ctx) => {
          const token = mint("flag-admin", "flag-session");
          if (all.requireMfa) {
            const en = await ctx.api("POST", "/me/mfa/enroll", { token });
            await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(en.json.secret) } });
          }
          const s = (await ctx.api("GET", "/admin/status", { token })).json.security;
          for (const [o, n] of Object.entries(FLAGS)) assert.equal(s[n], all[o], `${n} with ${option}=${on}`);
          assert.equal(s.warnings.length, Object.values(all).filter((v) => !v).length, name);
        });
      }
    }
  });

  test("the defaults are unchanged: an upgraded server with an empty environment turns nothing on", () => {
    const cfg = loadConfig({});
    assert.deepEqual([cfg.requireMfa, cfg.policyApprovalRequired, cfg.autoSuspendOnTamper, cfg.mfaSource], [false, false, false, "platform"]);
    assert.equal(securityPosture(cfg).warnings.length, 3);
  });

  test("a setting that would refuse everybody is called out: Auth0 tokens carry no amr", () => {
    const cfg = loadConfig({ REQUIRE_PLATFORM_MFA: "true", MFA_SOURCE: "keycloak", OIDC_ISSUER: "https://idp.test/" });
    assert.ok(securityPosture(cfg).warnings.some((w) => w.setting === "MFA_SOURCE" && /Use MFA_SOURCE=platform/.test(w.message)));
  });

  test("the server log warns at the start about each switch that is off", async () => {
    const lines = [];
    const logger = { debug() {}, info() {}, error() {}, warn: (m, f) => lines.push({ m, ...f }) };
    await withApp({}, async () => {}, { logger });
    assert.deepEqual(lines.map((l) => l.setting).filter(Boolean).sort(), ["AUTO_SUSPEND_ON_TAMPER", "POLICY_APPROVAL_REQUIRED", "REQUIRE_PLATFORM_MFA"]);
  });
});

describe("administrator without an employee record", () => {
  test("refused until an authenticator is set up; then per session; wrong code, lock and recovery code work", () => withApp({ requireMfa: true }, async (ctx) => {
    const one = mint("solo-admin", "solo-1");
    const get = (token) => ctx.api("GET", "/admin/employees", { token });
    assert.equal((await get(one)).json.error.code, "mfa_enrollment_required");
    const en = await ctx.api("POST", "/me/mfa/enroll", { token: one });
    assert.equal(en.status, 201, en.text);
    assert.equal((await get(one)).json.error.code, "mfa_enrollment_required", "a pending factor is not enough");
    const conf = await ctx.api("POST", "/me/mfa/confirm", { token: one, body: { code: code(en.json.secret) } });
    assert.equal(conf.json.recoveryCodes.length, 10);
    assert.equal((await get(one)).status, 200);
    const stored = JSON.stringify(ctx.app.db.prepare("SELECT * FROM mfa_account_factors").all());
    assert.ok(!stored.includes(en.json.secret), "the secret is stored encrypted");

    const two = mint("solo-admin", "solo-2");
    assert.equal((await get(two)).json.error.code, "mfa_required", "a new session verifies again");
    assert.equal((await ctx.api("POST", "/me/mfa/enroll", { token: two })).status, 409, "a second session cannot replace the authenticator");
    assert.equal((await ctx.api("POST", "/me/mfa/recover", { token: two, body: { recoveryCode: conf.json.recoveryCodes[0] } })).status, 200);
    assert.equal((await get(two)).json.error.code, "mfa_enrollment_required", "after recovery a new authenticator is needed");

    const other = mint("other-admin", "other-1");
    assert.equal((await get(other)).json.error.code, "mfa_enrollment_required", "one account's factor does not cover another");
    const en2 = await ctx.api("POST", "/me/mfa/enroll", { token: other });
    for (let i = 0; i < 5; i++) assert.equal((await ctx.api("POST", "/me/mfa/confirm", { token: other, body: { code: "000000" } })).status, 401);
    assert.equal((await ctx.api("POST", "/me/mfa/confirm", { token: other, body: { code: code(en2.json.secret) } })).status, 429, "locked after five wrong codes");
  }));

  test("helpdesk accounts need it too; an account with only the employee role and no record still cannot enrol", () => withApp({ requireMfa: true }, async (ctx) => {
    const help = mint("solo-help", "h1", { roles: ["config-helpdesk"] });
    assert.equal((await ctx.api("GET", "/admin/devices", { token: help })).json.error.code, "mfa_enrollment_required");
    const emp = mint("no-record", "e1", { roles: ["employee"], azp: "config-portal" });
    assert.equal((await ctx.api("POST", "/me/mfa/enroll", { token: emp })).json.error.code, "employee_not_linked");
  }));

  test("the authenticator moves along when the account later gets an employee record", () => withApp({ requireMfa: true }, async (ctx) => {
    const token = mint("mover", "m1");
    const en = await ctx.api("POST", "/me/mfa/enroll", { token });
    await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(en.json.secret) } });
    assert.equal((await ctx.api("POST", "/admin/employees", { token, body: { email: "mover@test.invalid", displayName: "Mover (TEST DATA)" } })).status, 201);
    assert.equal((await ctx.api("GET", "/admin/employees", { token })).status, 200, "still verified after the link");
    const st = (await ctx.api("GET", "/me/mfa", { token })).json;
    assert.deepEqual([st.enrolled, st.recoveryCodesRemaining], [true, 10]);
    assert.equal(ctx.app.db.prepare("SELECT COUNT(*) AS n FROM mfa_account_factors").get().n, 0);
  }));

  test("with the flag off nothing changes for a deployment that upgrades", () => withApp({}, async (ctx) => {
    assert.equal((await ctx.api("GET", "/admin/employees", { token: mint("legacy-admin", "l1") })).status, 200);
  }));
});

describe("break-glass", () => {
  test("opens for one administrator, ends by itself, never gives a role, and every step is audited", async () => {
    let offset = 0;
    const now = () => new Date(Date.now() + offset);
    await withApp({ requireMfa: true }, async (ctx) => {
      const glass = createBreakGlass({ db: ctx.app.db, audit: ctx.app.audit, now });
      const get = (token) => ctx.api("GET", "/admin/employees", { token });
      const token = mint("owner", "o1", { expIn: 100000 });
      assert.equal((await get(token)).status, 403);
      glass.grant("owner", { reason: "TEST lost authenticator", minutes: 10 });
      assert.equal((await get(token)).status, 200);
      assert.equal((await get(token)).status, 200);
      assert.equal((await get(mint("someone-else", "x1"))).status, 403, "only the named account");
      glass.grant("helper", { reason: "TEST wrong account", minutes: 10 });
      assert.equal((await ctx.api("GET", "/admin/devices", { token: mint("helper", "x2", { roles: ["config-helpdesk"] }) })).status, 403, "administrators only");
      offset = 11 * 60_000;
      assert.equal((await get(token)).status, 403, "ended by itself");
      offset = 0;
      const count = (action) => ctx.app.db.prepare("SELECT COUNT(*) AS n FROM audit WHERE action = ? AND target_id = 'owner'").get(action).n;
      assert.equal(count("auth.break_glass.granted"), 1);
      assert.equal(count("auth.break_glass.used"), 1, "once per session, not per request");
      assert.equal(ctx.app.audit.verify().ok, true);
    }, { now });
  });

  test("needs a reason, a whole number of minutes within the limit, and an account", () => withApp({}, async (ctx) => {
    const glass = createBreakGlass({ db: ctx.app.db, audit: ctx.app.audit });
    assert.throws(() => glass.grant("a", {}), /reason/);
    for (const minutes of [0, -1, 1.5, NaN, MAX_MINUTES + 1]) assert.throws(() => glass.grant("a", { reason: "TEST reason", minutes }), /--minutes/);
    for (const s of [undefined, "", "--reason"]) assert.throws(() => glass.grant(s, { reason: "TEST reason" }), /sign-in account/);
  }));

  test("the server command works while the server runs: list, open, reset the authenticator, end", () => withApp({ requireMfa: true }, async (ctx) => {
    const subject = "auth0|owner-1";
    const cli = (...args) => {
      const r = spawnSync(process.execPath, [fileURLToPath(new URL("../../server/cli-db.mjs", import.meta.url)), ...args], { encoding: "utf8", env: { ...process.env, NODE_NO_WARNINGS: "1", DB_PATH: ctx.app.config.dbPath } });
      return { status: r.status, out: r.stdout, err: r.stderr };
    };
    const token = mint(subject, "cli-1");
    const en = await ctx.api("POST", "/me/mfa/enroll", { token });
    await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(en.json.secret) } });
    // The phone and the recovery codes are gone: a new session cannot verify.
    const lost = mint(subject, "cli-2");
    assert.equal((await ctx.api("GET", "/admin/employees", { token: lost })).status, 403);
    assert.ok(JSON.parse(cli("accounts").out).some((a) => a.subject === subject));
    assert.equal(cli("break-glass", subject).status, 1, "no reason, no access");
    const opened = cli("break-glass", subject, "--reason", "TEST lost phone", "--minutes", "5");
    assert.equal(opened.status, 0, opened.err);
    assert.equal((await ctx.api("GET", "/admin/employees", { token: lost })).status, 200);
    assert.equal(cli("mfa-reset", subject).status, 0);
    assert.equal(JSON.parse(cli("break-glass-end", subject).out).ended, true);
    assert.equal((await ctx.api("GET", "/admin/employees", { token: lost })).json.error.code, "mfa_enrollment_required", "sets up a new authenticator");
    assert.equal((await ctx.api("POST", "/me/mfa/enroll", { token: lost })).status, 201);
    assert.equal(ctx.app.audit.verify().ok, true, "the audit chain stays intact with a second writer");
  }));

  test("a sign-in without a session id is refused with a reason, and break-glass still works", () => withApp({ requireMfa: true }, async (ctx) => {
    const token = mint("no-sid", null);
    const en = await ctx.api("POST", "/me/mfa/enroll", { token });
    await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(en.json.secret) } });
    assert.match((await ctx.api("GET", "/admin/employees", { token })).json.error.message, /no session id/);
    createBreakGlass({ db: ctx.app.db, audit: ctx.app.audit }).grant("no-sid", { reason: "TEST no session id" });
    assert.equal((await ctx.api("GET", "/admin/employees", { token })).status, 200);
  }));
});

describe("GET /me/mfa says what the sign-in still has to do", () => {
  const step = async (ctx, token) => (await ctx.api("GET", "/me/mfa", { token })).json.step;

  test("the answer always agrees with the gate: enroll, nothing, verify, session; break-glass asks for nothing", () => withApp({ requireMfa: true }, async (ctx) => {
    const gate = async (token) => { const r = await ctx.api("GET", "/admin/departments", { token }); return r.status === 200 ? null : r.json.error.code; };
    const token = mint("step-admin", "s1");
    assert.deepEqual([await step(ctx, token), await gate(token)], ["enroll", "mfa_enrollment_required"]);
    const en = await ctx.api("POST", "/me/mfa/enroll", { token });
    assert.equal(await step(ctx, token), "enroll", "started is not finished");
    await ctx.api("POST", "/me/mfa/confirm", { token, body: { code: code(en.json.secret) } });
    assert.deepEqual([await step(ctx, token), await gate(token)], [null, null]);
    const later = mint("step-admin", "s2");
    assert.deepEqual([await step(ctx, later), await gate(later)], ["verify", "mfa_required"]);
    const noSession = kc.mint({ sub: "step-admin", sid: null, roles: ["config-admin"], azp: "config-admin" });
    assert.deepEqual([await step(ctx, noSession), await gate(noSession)], ["session", "mfa_required"]);
    const used = () => ctx.app.db.prepare("SELECT COUNT(*) AS n FROM audit WHERE action = 'auth.break_glass.used'").get().n;
    createBreakGlass({ db: ctx.app.db, audit: ctx.app.audit }).grant("step-admin", { reason: "TEST step" });
    assert.equal(await step(ctx, later), null);
    assert.equal(used(), 0, "asking is not using");
    assert.equal(await gate(later), null);
    assert.equal(used(), 1);
  }));

  test("with the identity provider's factor the step is there; with the rule off there is none", async () => {
    await withApp({ requireMfa: true, mfaSource: "keycloak" }, async (ctx) => {
      assert.equal(await step(ctx, mint("idp-admin", "s1")), "provider");
      assert.equal(await step(ctx, mint("idp-admin", "s2", { extra: { amr: ["pwd", "otp"] } })), null);
    });
    await withApp({}, async (ctx) => assert.equal(await step(ctx, mint("off-admin", "s1")), null));
  });
});
