// Portal MFA logic and Security page, admin lifecycle/MFA/revoke mock routes. TEMPORARY / TEST DATA.
import { test } from "node:test";
import { register } from "node:module";
import { pathToFileURL, fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import assert from "node:assert/strict";
import { installDom, Element_, Text_ } from "./dom-shim.mjs";
import { createMockApi, MOCK_TOTP_CODE } from "../../web/mock/mock-api.mjs";
import { groupSecret, normalizeTotp, normalizeRecovery, isOtpauthUri, mfaStage } from "../../web/shared/mfa-logic.mjs";
import { can, ROLE_ADMIN, ROLE_HELPDESK, ROLE_EMPLOYEE } from "../../web/shared/roles.mjs";

installDom();
// Browser modules import "/shared/..." (site-absolute); map that to platform/web/shared for node.
const SHARED = pathToFileURL(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web", "shared") + "/").href;
register("data:text/javascript," + encodeURIComponent(`export async function resolve(s, c, n) { return s.startsWith("/shared/") ? n(${JSON.stringify(SHARED)} + s.slice(8), c) : n(s, c); }`));
const { securityPage } = await import("../../web/shared/security-page.mjs");

const claims = (sub, roles) => ({ sub, name: sub, realm_access: { roles } });
const ADMIN = claims("e-1001", [ROLE_ADMIN]);
const EMP = claims("e-1004", [ROLE_EMPLOYEE]);

function mock() {
  const m = createMockApi({ autoEnrollMs: 0 });
  const call = (c, method, path, body) => m.handle({ method, path, query: {}, body: body ?? {}, claims: c });
  // an ApiClient-shaped wrapper for the page under test
  const api = {
    get: async (p) => { const r = call(EMP, "GET", p); if (r.status >= 400) throw Object.assign(new Error(r.body.error.message), r.body.error); return r.body; },
    post: async (p, b) => { const r = call(EMP, "POST", p, b); if (r.status >= 400) throw Object.assign(new Error(r.body.error.message), r.body.error); return r.body; },
  };
  return { m, call, api };
}

const walk = (n, f) => { if (f(n)) return n; for (const c of n.childNodes ?? []) { const r = walk(c, f); if (r) return r; } return null; };
const byId = (root, id) => walk(root, (n) => n instanceof Element_ && n.attributes.id === id);
const click = async (el) => { for (const f of el.listeners.click ?? []) await f({ preventDefault() {} }); await new Promise((r) => setTimeout(r, 0)); };
const text = (root) => root.textContent;
const tick = () => new Promise((r) => setTimeout(r, 5));

test("mfa-logic: key grouping, code and recovery-code normalisation, otpauth allow-list", () => {
  assert.equal(groupSecret("jbswy3dpehpk3pxp"), "JBSW Y3DP EHPK 3PXP");
  assert.equal(normalizeTotp("123 456"), "123456");
  assert.equal(normalizeTotp("12345"), null);
  assert.equal(normalizeTotp("12345a"), null);
  assert.equal(normalizeRecovery("abcde fghij"), "ABCDE-FGHIJ");
  assert.equal(normalizeRecovery("short"), null);
  assert.equal(isOtpauthUri("otpauth://totp/ASAA:me@x.test?secret=ABC"), true);
  assert.equal(isOtpauthUri("javascript:alert(1)"), false);
  assert.equal(isOtpauthUri("otpauth://hotp/x"), false);
  assert.equal(mfaStage({ enrolled: true }), "enrolled");
  assert.equal(mfaStage({ pending: true }), "pending");
  assert.equal(mfaStage({}), "none");
});

test("roles: only administrators see onboard/offboard/MFA reset/session revoke/package revoke", () => {
  for (const a of ["employee.onboard", "employee.offboard", "employee.mfa_reset", "employee.sessions_revoke", "package.revoke"]) {
    assert.equal(can([ROLE_ADMIN], a), true, a);
    assert.equal(can([ROLE_HELPDESK], a), false, a);
    assert.equal(can([ROLE_EMPLOYEE], a), false, a);
  }
});

test("Security page: enroll -> invalid code -> confirm -> recovery codes shown once -> enrolled", async () => {
  const { api } = mock();
  const page = await securityPage(api);
  assert.match(text(page), /Set up your authenticator app/);
  await click(byId(page, "mfa-start"));
  assert.match(text(page), /Setup key/);
  assert.match(byId(page, "mfa-secret").textContent, /^JBSW Y3DP EHPK 3PXP$/);
  assert.match(byId(page, "mfa-otpauth").getAttribute("href"), /^otpauth:\/\/totp\//);
  // wrong code: error shown, stays on the confirm step
  byId(page, "mfa-confirm-code").value = "000000";
  await click(byId(page, "mfa-confirm"));
  assert.ok(!byId(page, "mfa-codes"));
  assert.match(text(byId(page, "mfa-confirm").parent.childNodes.find((c) => c.attributes?.role === "alert") ?? page), /invalid or expired/);
  // malformed code never reaches the API
  byId(page, "mfa-confirm-code").value = "12ab";
  await click(byId(page, "mfa-confirm"));
  assert.match(text(page), /Enter the 6-digit code/);
  // valid code: recovery codes appear once
  byId(page, "mfa-confirm-code").value = MOCK_TOTP_CODE;
  await click(byId(page, "mfa-confirm"));
  const codes = byId(page, "mfa-codes");
  assert.equal(codes.childNodes.length, 10);
  assert.match(codes.textContent, /[0-9A-F]{5}-[0-9A-F]{5}/);
  assert.equal(byId(page, "mfa-done").attributes.disabled === undefined, false, "Done is disabled until acknowledged");
  const ack = byId(page, "mfa-ack");
  ack.checked = true;
  for (const f of ack.listeners.change) f();
  const done = byId(page, "mfa-done");
  await click(done);
  await tick();
  assert.ok(!byId(page, "mfa-codes"), "recovery codes are gone from the page after acknowledgement");
  assert.match(text(page), /Lost your phone\?/);
  assert.ok(!/[0-9A-F]{5}-[0-9A-F]{5}/.test(text(page)), "no recovery code text remains");
});

test("Security page: recovery-code sign-in works once and forces re-enrollment", async () => {
  const { api, call } = mock();
  call(EMP, "POST", "/me/mfa/enroll");
  const codes = call(EMP, "POST", "/me/mfa/confirm", { code: MOCK_TOTP_CODE }).body.recoveryCodes;
  const page = await securityPage(api);
  assert.match(text(page), /Lost your phone\?/);
  byId(page, "mfa-recovery-code").value = "bad";
  await click(byId(page, "mfa-recover"));
  assert.match(text(page), /look like XXXXX-XXXXX/);
  byId(page, "mfa-recovery-code").value = "AAAAA-AAAAA";
  await click(byId(page, "mfa-recover"));
  assert.match(text(page), /invalid or expired/);
  byId(page, "mfa-recovery-code").value = codes[0].toLowerCase();
  await click(byId(page, "mfa-recover"));
  await tick();
  assert.match(text(page), /Set up your authenticator app/, "back to setup: old factor invalidated");
  assert.equal(call(EMP, "POST", "/me/mfa/recover", { recoveryCode: codes[0] }).status, 409);
});

test("mock: verify with valid and invalid code; re-enroll refused while active; admin reset clears it", () => {
  const { call } = mock();
  call(EMP, "POST", "/me/mfa/enroll");
  call(EMP, "POST", "/me/mfa/confirm", { code: MOCK_TOTP_CODE });
  assert.equal(call(EMP, "POST", "/me/mfa/verify", { code: MOCK_TOTP_CODE }).status, 200);
  assert.equal(call(EMP, "POST", "/me/mfa/verify", { code: "999999" }).body.error.code, "mfa_invalid_code");
  assert.equal(call(EMP, "POST", "/me/mfa/enroll").body.error.code, "mfa_already_enrolled");
  assert.equal(call(EMP, "POST", "/admin/employees/e-1004/mfa/reset").status, 403, "employees cannot reset MFA");
  assert.equal(call(ADMIN, "POST", "/admin/employees/e-1004/mfa/reset").body.hadFactor, true);
  assert.equal(call(EMP, "GET", "/me/mfa").body.enrolled, false);
});

test("mock admin: onboard, offboard, sessions revoke, role checks", () => {
  const { call, m } = mock();
  const helpdesk = claims("e-1002", [ROLE_HELPDESK]);
  const created = call(ADMIN, "POST", "/admin/employees", { name: "New Hire", email: "new.hire@test.invalid" }).body;
  assert.equal(created.status, "created");
  assert.equal(call(helpdesk, "POST", `/admin/employees/${created.id}/onboard`).status, 403);
  const on = call(ADMIN, "POST", `/admin/employees/${created.id}/onboard`);
  assert.equal(on.status, 200);
  assert.equal(on.body.employee.status, "active");
  assert.match(on.body.enrollmentToken.token, /^TEST-/);
  assert.equal(call(ADMIN, "POST", `/admin/employees/${created.id}/onboard`).body.error.code, "invalid_lifecycle_transition");
  assert.equal(call(ADMIN, "POST", `/admin/employees/${created.id}/sessions/revoke`).body.revoked, 1);
  const off = call(ADMIN, "POST", "/admin/employees/e-1004/offboard", { reason: "TEST" });
  assert.equal(off.status, 200);
  assert.equal(off.body.employee.status, "deactivated");
  assert.ok(m.state.devices.filter((d) => d.ownerId === "e-1004").every((d) => ["revoked", "rejected"].includes(d.status)));
  assert.ok(m.state.audit.some((a) => a.action === "employee.offboard"));
});

test("mock admin: package revoke needs a reason, blocks assignment and is audited", () => {
  const { call, m } = mock();
  const pkg = m.state.packages.find((p) => p.signatureStatus === "verified");
  assert.ok(pkg);
  assert.equal(call(ADMIN, "POST", `/admin/packages/${pkg.id}/revoke`, {}).status, 422);
  assert.equal(call(claims("e-1002", [ROLE_HELPDESK]), "POST", `/admin/packages/${pkg.id}/revoke`, { reason: "x" }).status, 403);
  const r = call(ADMIN, "POST", `/admin/packages/${pkg.id}/revoke`, { reason: "TEST vulnerable" });
  assert.equal(r.status, 200);
  assert.equal(r.body.signatureStatus, "revoked");
  assert.equal(call(ADMIN, "POST", `/admin/packages/${pkg.id}/revoke`, { reason: "again" }).body.error.code, "package_already_revoked");
  assert.equal(call(ADMIN, "POST", `/admin/packages/${pkg.id}/assign`, { target: { type: "all", id: "*" } }).body.error.code, "package_revoked");
  assert.ok(m.state.audit.some((a) => a.action === "package.revoke"));
});

void Text_;
