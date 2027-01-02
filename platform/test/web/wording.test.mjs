// Plain wording for codes, the audit query, and the CSV download. TEMPORARY / TEST DATA only.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { ACTIONS, actionLabel, checkLabel, detailSummary, eventAdvice, eventLabel, failureText, AUDIT_CATEGORIES, deliveryError, ringLabel } from "../../web/shared/wording.mjs";
import { actorName, auditQuery, CSV_COLUMNS, targetName } from "../../web/shared/audit-view.mjs";
import { collectPages, csvCell, toCsv } from "../../web/shared/csv.mjs";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const read = (dir, ext) => readdirSync(join(ROOT, dir), { recursive: true }).filter((f) => f.endsWith(ext)).map((f) => readFileSync(join(ROOT, dir, f), "utf8")).join("\n");

test("every audit action the server writes has plain words and falls in a filter category", () => {
  const codes = [...new Set([...read("platform/server", ".mjs").matchAll(/audit\.append\(\{[^\n]*?action: "([a-z_]+(?:\.[a-z_]+)+)"/g)].map((m) => m[1]))];
  assert.ok(codes.length > 40, `found ${codes.length}`);
  assert.deepEqual(codes.filter((c) => !Object.hasOwn(ACTIONS, c)), []);
  const elsewhere = ["asaa.sync", "assignment.create", "assignment.delete"]; // reachable by search; too few to need a category
  assert.deepEqual(codes.filter((c) => !elsewhere.includes(c) && !AUDIT_CATEGORIES.some((k) => c.startsWith(k.value))), []);
});

test("every warning the Windows agent reports has a title and advice", () => {
  const codes = [...new Set([...read("agent/windows/src", ".cs").matchAll(/AddEvent\([^\n]*?"([a-z_]+\.[a-z_]+)"[^\n]*?"(?:warning|error|critical)"/g)].map((m) => m[1]))];
  assert.ok(codes.length > 8, `found ${codes.length}`);
  assert.deepEqual(codes.filter((c) => !eventAdvice(c)), []);
});

test("unknown codes stay readable and object keys such as constructor are not labels", () => {
  assert.equal(actionLabel("future.thing_done"), "Future thing done");
  assert.equal(eventLabel("constructor"), "Constructor");
  assert.equal(checkLabel("Disk is not encrypted."), "Disk is not encrypted.");
  assert.equal(actionLabel("identity.disable_user.queued"), "Turn off sign-in account: waiting");
  assert.equal(failureText({ id: "firewall", reason: "failed", detail: "Off" }), "Firewall failed (Off)");
});

test("detailSummary: a status change in words, no ids, at most three parts", () => {
  assert.equal(detailSummary({ from: "active", to: "suspended", reason: null }), "Active to suspended");
  assert.equal(detailSummary({ deviceId: "bd687c28-1b8b-4f47-b15a-12ba055a888a", status: "failed", version: "7.0.1" }), "Status: failed · Version: 7.0.1");
  assert.equal(detailSummary({ a: 1, b: 2, c: 3, d: 4 }).split(" · ").length, 3);
  assert.equal(detailSummary(null, "text"), "text");
});

test("auditQuery: quick choices, and exact values that replace them", () => {
  const now = Date.parse("2026-12-30T12:00:00Z");
  const quick = { q: "x", filters: { category: "device.", outcome: "failure", period: "24" } };
  assert.deepEqual(auditQuery(quick, {}, now), { q: "x", outcome: "failure", action: "device.", actor: undefined, targetId: undefined, from: "2026-12-29T12:00:00.000Z", to: undefined });
  const exact = auditQuery(quick, { action: "device.approve", to: "2026-12-01T00:00:00.000Z" }, now);
  assert.equal(exact.action, "device.approve");
  assert.equal(exact.from, undefined, "an exact end date is not combined with the period");
});

test("names: a known name, yourself, the system, and the id when nothing better is known", () => {
  assert.equal(actorName({ actorId: "u1", actorName: "Test Person", actorType: "user" }, "u1"), "Test Person");
  assert.equal(actorName({ actorId: "u1", actorType: "user", actor: "u1" }, "u1"), "You");
  assert.equal(actorName({ actorType: "system", actor: "system" }), "The system");
  assert.equal(actorName({ actorId: "u2", actorType: "user", actor: "u2" }, "u1"), "u2");
  assert.equal(targetName({ targetType: "employee", targetId: "e1", targetName: null }), "e1");
});

test("CSV: quoting, and formulas are stored as text", () => {
  assert.equal(csvCell('a "b", c'), '"a ""b"", c"');
  for (const f of ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1"]) assert.ok(csvCell(f).startsWith("'"), JSON.stringify(f));
  assert.equal(csvCell(null), "");
  assert.equal(toCsv([["A", (r) => r.a], ["B", (r) => r.b]], [{ a: 1, b: { x: 1 } }]), 'A,B\r\n1,"{""x"":1}"\r\n');
});

test("CSV: a queued change is written as Waiting, not Success", () => {
  const out = toCsv(CSV_COLUMNS, ["waiting", "success", "failure"].map((outcome) => ({ action: "identity.logout_user.queued", outcome })));
  assert.deepEqual(out.trimEnd().split("\r\n").slice(1).map((l) => l.split(",")[2]), ["Waiting", "Success", "Failure"]);
});

test("collectPages stops at the limit and says so", async () => {
  const load = async ({ page, pageSize }) => ({ total: 25, items: Array.from({ length: Math.max(0, Math.min(pageSize, 25 - (page - 1) * pageSize)) }, (_, i) => (page - 1) * pageSize + i) });
  assert.deepEqual([(await collectPages(load, { pageSize: 10 })).items.length, (await collectPages(load, { pageSize: 10 })).truncated], [25, false]);
  const cut = await collectPages(load, { pageSize: 10, max: 15 });
  assert.deepEqual([cut.items.length, cut.truncated], [15, true]);
});

test("rollout groups and delivery errors in plain words; an unknown code stays readable", () => {
  assert.equal(ringLabel("pilot"), "test group"); assert.equal(ringLabel("later"), "later");
  assert.match(deliveryError("address_not_allowed"), /public internet/); assert.equal(deliveryError("http_503"), "The receiver answered with error 503");
  assert.equal(deliveryError("constructor"), "The connection failed (constructor)"); assert.equal(deliveryError(null), null);
});
