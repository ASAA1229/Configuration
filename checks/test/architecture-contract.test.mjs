// Structural checks for the endpoint architecture contract. Run with: node --test checks/test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const c = JSON.parse(readFileSync(join(root, "platform/contracts/architecture.v1.json"), "utf8"));

test("every actor role is defined, and agents hold no bearer role", () => {
  for (const [name, a] of Object.entries(c.actors)) {
    if (name === "agent") assert.equal(a.role, null);
    else assert.ok(c.roles[a.role], `${name} -> ${a.role}`);
  }
});

test("lifecycle transitions only reference declared states and terminal states have none", () => {
  for (const l of ["employee", "device"]) {
    const { states, transitions } = c.lifecycles[l];
    assert.deepEqual(Object.keys(transitions).sort(), [...states].sort());
    for (const tos of Object.values(transitions)) for (const t of tos) assert.ok(states.includes(t));
  }
  assert.deepEqual(c.lifecycles.device.transitions.revoked, []);
  assert.deepEqual(c.lifecycles.employee.transitions.deactivated, []);
});

test("privilege separation: employee role has no admin permission", () => {
  assert.ok(!c.roles.employee.some((p) => p.startsWith("admin.") || p.includes("approve") || p.includes("revoke")));
  assert.ok(c.roles["config-admin"].includes("emergency.override"));
  assert.ok(!c.roles["config-helpdesk"].includes("admin.write"));
});

test("device protocol signs method, path, timestamp, nonce and body hash", () => {
  assert.deepEqual(c.deviceProtocol.requestSigning.headers, ["X-Device-Id", "X-Timestamp", "X-Nonce", "X-Signature"]);
  assert.match(c.deviceProtocol.requestSigning.stringToSign, /sha256\(body\)/);
});

test("enforcement defaults to audit and real application is NOT_YET_AVAILABLE", () => {
  assert.equal(c.enforcement.defaultMode, "audit");
  for (const k of ["applocker", "wdac"]) assert.equal(c.enforcement.realApplication[k], "NOT_YET_AVAILABLE");
  // Registry policy exists; enforcing writes on a real device are still unverified, and the contract must say so.
  assert.match(c.enforcement.realApplication.registry, /^IMPLEMENTED_AUDIT_VERIFIED: .*in-memory registry/);
});

// The Markdown narrative (docs/ARCHITECTURE-endpoint.md) was removed by decision; the JSON
// contract is the authoritative architecture record, so each bounded context must describe itself.
test("every bounded context declares an owner, a responsibility and its exclusions", () => {
  const names = Object.keys(c.contexts);
  assert.deepEqual(names.sort(), ["application", "audit", "device", "identity", "policy"]);
  for (const [name, ctx] of Object.entries(c.contexts)) {
    assert.ok(typeof ctx.owner === "string" && ctx.owner.trim(), `${name}.owner`);
    assert.ok(typeof ctx.responsibility === "string" && ctx.responsibility.trim(), `${name}.responsibility`);
    assert.ok(Array.isArray(ctx.doesNotDo), `${name}.doesNotDo`);
  }
  // Owners that cite a repository file must point at a file that exists.
  for (const [name, ctx] of Object.entries(c.contexts)) {
    for (const m of ctx.owner.matchAll(/\(([\w./-]+\.\w+)\)/g)) assert.ok(existsSync(join(root, m[1])), `${name} -> ${m[1]}`);
  }
});

test("contract contains no secret-looking material", () => {
  const text = JSON.stringify(c);
  assert.doesNotMatch(text, /BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}/);
});
