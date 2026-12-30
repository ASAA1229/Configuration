// One MFA source of truth: with MFA_SOURCE=keycloak the platform honours the company login's TOTP assertion
// (realm flow asaa-browser requires password + TOTP and tags the token amr=otp) instead of running a second TOTP.
// A live Keycloak test is NOT_YET_AVAILABLE (container/daemon not reachable, no committed non-secret dev credentials).
// TEMPORARY / TEST DATA: fake issuer.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createBreakGlass } from "../../server/services/break-glass.mjs";
import { createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

let kc, ctx;
before(async () => { kc = await startFakeKeycloak(); ctx = await startApp({ keycloak: kc, configOverrides: { requireMfa: true, mfaSource: "keycloak" } }); });
after(async () => { await ctx.cleanup(); await kc.close(); });

test("keycloak mode: a token without amr=otp is refused, with it the portal works and no platform TOTP is needed", async () => {
  await createActiveEmployee(ctx, kc, { email: "kcmfa@test.invalid", kcId: "kc-mfa" });
  const noOtp = kc.mint({ sub: "kc-mfa", roles: ["employee"], email: "kcmfa@test.invalid", extra: { amr: ["pwd"] } });
  const denied = await ctx.api("GET", "/portal/me", { token: noOtp });
  assert.equal(denied.status, 403);
  assert.equal(denied.json.error.code, "MFA_REQUIRED".toLowerCase());
  const missing = kc.mint({ sub: "kc-mfa", roles: ["employee"], email: "kcmfa@test.invalid" });
  assert.equal((await ctx.api("GET", "/portal/me", { token: missing })).status, 403);
  const ok = kc.mint({ sub: "kc-mfa", roles: ["employee"], email: "kcmfa@test.invalid", extra: { amr: ["pwd", "otp"] } });
  assert.equal((await ctx.api("GET", "/portal/me", { token: ok })).status, 200);
  const st = await ctx.api("GET", "/me/mfa", { token: noOtp });
  assert.equal(st.json.source, "keycloak");
  assert.equal(st.json.idpAssertsOtp, false);
});

test("keycloak mode: platform TOTP enrollment is refused (single source of truth)", async () => {
  const ok = kc.mint({ sub: "kc-mfa", roles: ["employee"], email: "kcmfa@test.invalid", extra: { amr: ["pwd", "otp"] } });
  const r = await ctx.api("POST", "/me/mfa/enroll", { token: ok });
  assert.equal(r.status, 409);
  assert.equal(r.json.error.code, "mfa_managed_by_idp");
});

test("the committed realm requires password + Google-Authenticator-compatible TOTP and tags amr=otp", () => {
  const realm = JSON.parse(readFileSync(new URL("../../../identity/realm/asaa-realm.json", import.meta.url), "utf8"));
  assert.equal(realm.otpPolicyType, "totp");
  assert.equal(realm.otpPolicyAlgorithm, "HmacSHA1");
  assert.equal(realm.otpPolicyDigits, 6);
  assert.equal(realm.otpPolicyPeriod, 30);
  assert.ok(realm.otpSupportedApplications.includes("totpAppGoogleName"));
  assert.equal(realm.otpPolicyCodeReusable, false);
  const ra = realm.requiredActions.find((a) => a.alias === "CONFIGURE_TOTP");
  assert.ok(ra.enabled && ra.defaultAction, "every user must enrol an authenticator");
  assert.equal(realm.browserFlow, "asaa-browser");
  // Realm v4: admins always get a second factor; other users once they have a configured authenticator (flows split by role).
  for (const alias of ["asaa factors admins", "asaa factors users"]) {
    const f = realm.authenticationFlows.find((x) => x.alias === alias);
    assert.ok(f.authenticationExecutions.some((e) => e.authenticator === "auth-otp-form" && e.requirement === "ALTERNATIVE"), alias);
  }
  assert.equal(realm.authenticationFlows.find((x) => x.alias === "asaa mfa admins").authenticationExecutions.find((e) => e.flowAlias === "asaa factors admins").requirement, "REQUIRED");
  assert.equal(realm.authenticatorConfig.find((c) => c.alias === "asaa-otp-amr").config["default.reference.value"], "otp");
});

test("keycloak mode: an administrator without an employee record needs the second factor too; break-glass opens the door for a while", async () => {
  const mint = (amr) => kc.mint({ sub: "bg", sid: "bg-session", roles: ["config-admin"], azp: "config-admin", email: "bg@test.invalid", extra: { amr } });
  const refused = await ctx.api("GET", "/admin/employees", { token: mint(["pwd"]) });
  assert.equal(refused.status, 403);
  assert.equal(refused.json.error.code, "mfa_required");
  assert.equal((await ctx.api("GET", "/admin/employees", { token: mint(["pwd", "otp"]) })).status, 200, "the Keycloak emergency-admin signs in with password and TOTP");
  const glass = createBreakGlass({ db: ctx.app.db, audit: ctx.app.audit });
  glass.grant("bg", { reason: "TEST sign-in service lost amr", minutes: 5 });
  assert.equal((await ctx.api("GET", "/admin/employees", { token: mint(["pwd"]) })).status, 200);
  glass.end("bg");
  assert.equal((await ctx.api("GET", "/admin/employees", { token: mint(["pwd"]) })).status, 403);
});
