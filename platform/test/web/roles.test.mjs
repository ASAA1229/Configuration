import { test } from "node:test";
import assert from "node:assert/strict";
import { extractRoles, can, canViewAdmin, canUsePortal, isReadOnly, ACTIONS, ROLE_ADMIN, ROLE_HELPDESK, ROLE_EMPLOYEE } from "../../web/shared/roles.mjs";

test("extractRoles reads realm, client and flat roles; ignores junk", () => {
  const roles = extractRoles({ realm_access: { roles: ["config-admin", 5] }, resource_access: { "config-admin": { roles: ["x"] }, other: { roles: ["y"] } }, roles: ["employee"] }, "config-admin");
  assert.deepEqual(roles.sort(), ["config-admin", "employee", "x"]);
  assert.deepEqual(extractRoles(null), []);
  assert.deepEqual(extractRoles({ realm_access: { roles: "config-admin" } }), []);
});

test("administrator can do everything the admin UI offers", () => {
  for (const action of Object.keys(ACTIONS)) if (action !== "portal.view") assert.ok(can([ROLE_ADMIN], action), action);
});

test("helpdesk: read plus device approve/suspend and employee suspend only", () => {
  const r = [ROLE_HELPDESK];
  const allowed = Object.keys(ACTIONS).filter((a) => can(r, a)).sort();
  assert.deepEqual(allowed, ["admin.view", "device.approve", "device.suspend", "employee.suspend"]);
  assert.equal(can(r, "device.revoke"), false);
  assert.equal(can(r, "enrollment.issue"), false);
  assert.equal(isReadOnly(r), true);
  assert.equal(isReadOnly([ROLE_ADMIN]), false);
});

test("employee is portal only", () => {
  const r = [ROLE_EMPLOYEE];
  assert.equal(canUsePortal(r), true);
  assert.equal(canViewAdmin(r), false);
  assert.equal(can(r, "employee.suspend"), false);
});

test("unknown actions and bad inputs are denied", () => {
  assert.equal(can([ROLE_ADMIN], "nope"), false);
  assert.equal(can(undefined, "admin.view"), false);
  assert.equal(can([], "admin.view"), false);
});
