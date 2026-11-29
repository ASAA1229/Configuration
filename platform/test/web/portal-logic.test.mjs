import { test } from "node:test";
import assert from "node:assert/strict";
import { actionFor, filterCatalog, defaultVersionId, hintFor, complianceSummary } from "../../web/portal/logic.mjs";

const app = (over = {}) => ({
  id: "a", name: "Lumen Notes", vendor: "Lumen", category: "Productivity", description: "Notes", compatible: true, installedVersionId: null, pendingRequestId: null, latestVersionId: "v2",
  versions: [{ id: "v1", version: "1.0", compatible: true }, { id: "v2", version: "2.0", compatible: true }, { id: "v3", version: "3.0", compatible: false, reason: "Not for your OS." }], ...over,
});

test("Install when nothing is installed", () => assert.deepEqual(actionFor(app(), "v2"), { label: "Install", disabled: false, reason: null, kind: "install" }));
test("Update when a newer compatible version exists", () => {
  const a = actionFor(app({ installedVersionId: "v1" }), "v2");
  assert.equal(a.label, "Update"); assert.equal(a.disabled, false);
});
test("Installed when the selected version is the installed one", () => {
  const a = actionFor(app({ installedVersionId: "v2" }), "v2");
  assert.equal(a.label, "Installed"); assert.equal(a.disabled, true);
});
test("Older versions than the installed one are disabled", () => assert.equal(actionFor(app({ installedVersionId: "v2" }), "v1").disabled, true));
test("Incompatible versions cannot be requested and say why", () => {
  const a = actionFor(app(), "v3");
  assert.equal(a.disabled, true); assert.equal(a.reason, "Not for your OS.");
});
test("A pending request disables the button", () => assert.equal(actionFor(app({ pendingRequestId: "ir-1" }), "v2").kind, "pending"));
test("Unknown version is disabled", () => assert.equal(actionFor(app(), "nope").disabled, true));

test("catalog filtering by text, category and compatibility", () => {
  const items = [app(), app({ id: "b", name: "Ledger", category: "Finance", compatible: false, description: "Accounts" })];
  assert.equal(filterCatalog(items, { q: "ledg" }).length, 1);
  assert.equal(filterCatalog(items, { category: "Finance" })[0].id, "b");
  assert.equal(filterCatalog(items, { compatibleOnly: true }).length, 1);
  assert.equal(filterCatalog(items, {}).length, 2);
  assert.equal(defaultVersionId(app()), "v2");
  assert.equal(defaultVersionId(app({ latestVersionId: null })), "v3");
});

test("fix-it hints: server hint wins, known codes are plain language, unknown codes still guide", () => {
  assert.equal(hintFor({ code: "disk_encryption_off", hint: "Server says" }), "Server says");
  assert.match(hintFor({ code: "disk_encryption_off" }), /BitLocker/);
  assert.match(hintFor({ code: "mystery" }), /service desk/);
});

test("compliance summary wording", () => {
  assert.equal(complianceSummary({ status: "approved", compliance: "compliant" }).tone, "ok");
  assert.equal(complianceSummary({ status: "approved", compliance: "non_compliant" }).tone, "bad");
  assert.equal(complianceSummary({ status: "approved", compliance: "unknown" }).tone, "warn");
  assert.match(complianceSummary({ status: "pending" }).text, /approval/);
  assert.match(complianceSummary({ status: "suspended" }).text, /suspended/);
});
