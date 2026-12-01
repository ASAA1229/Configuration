import { test } from "node:test";
import assert from "node:assert/strict";
import { bump, parseSubject, renderChangelog } from "./changelog.mjs";

test("subjects are grouped and CFG ids are found", () => {
  assert.deepEqual(parseSubject("feat(core): add rollout rings (CFG-05, CFG-07)"), { type: "feat", scope: "core", text: "add rollout rings (CFG-05, CFG-07)", ids: ["CFG-05", "CFG-07"] });
  assert.equal(parseSubject("random message").type, "other");
});
test("changelog renders groups", () => {
  const out = renderChangelog("0.2.0", "2026-11-30", ["feat(web): portal", "fix: crash", "fix: crash", "misc"]);
  assert.match(out, /## 0\.2\.0 - 2026-11-30/);
  assert.match(out, /### Features\n- \*\*web\*\*: portal/);
  assert.equal(out.match(/- crash/g).length, 1);
  assert.match(out, /### Other\n- misc/);
});
test("version bump", () => {
  assert.equal(bump("0.1.9", "patch"), "0.1.10");
  assert.equal(bump("0.1.9", "minor"), "0.2.0");
  assert.equal(bump("0.1.9", "major"), "1.0.0");
  assert.throws(() => bump("0.1.0", "huge"));
});
