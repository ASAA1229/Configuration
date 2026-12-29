import test from "node:test";
import assert from "node:assert/strict";
import { PROJECT_REPOS } from "../lib/env.mjs";

test("policy scans only the current active application and cloud repositories", () => {
  assert.deepEqual(PROJECT_REPOS.map(({ name }) => name), ["ASAA", "JARVIS", "Templates", "cloud"]);
  assert.ok(PROJECT_REPOS.every(({ path }) => !path.toLowerCase().includes("portfolio")));
});
