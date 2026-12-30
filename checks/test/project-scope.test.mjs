import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { CONFIG_ROOT, PROJECT_REPOS, readJson } from "../lib/env.mjs";
import { RULE_FOR_KEY, evaluate } from "../check-data-locality.mjs";

test("policy scans only the current active application and cloud repositories", () => {
  assert.deepEqual(PROJECT_REPOS.map(({ name }) => name), ["ASAA", "JARVIS", "cloud"]);
});

test("the AI, key and bind rules apply to every scanned repository", () => {
  const policy = readJson(join(CONFIG_ROOT, "policy", "data-locality-policy.json"));
  const ids = new Set(policy.rules.map((r) => r.id));
  for (const [key, rule] of Object.entries(RULE_FOR_KEY)) assert.ok(ids.has(rule), `${key} -> ${rule}`);
  for (const id of ["DL-AI-JARVIS-GATEWAY", "DL-AI-JARVIS-LOOPBACK", "DL-OPENAI-KEY-UNSET", "DL-BIND-LOOPBACK"]) {
    assert.equal(policy.rules.find((r) => r.id === id)?.project, "all", id);
  }
  for (const [key, value] of [["AI_PROVIDER", "openai"], ["JARVIS_AI_URL", "https://ai.example.com"], ["OPENAI_API_KEY", "set"], ["HOST", "0.0.0.0"]]) {
    assert.deepEqual(evaluate(key, value).map((r) => r.ok), [false], key);
  }
});
