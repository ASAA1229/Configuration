// Fewer requests, no stale data, and the sign-in parts that name the account. TEMPORARY / TEST DATA only.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { createApi } from "../../web/shared/api.mjs";
import { OidcClient } from "../../web/shared/oidc.mjs";
import { accountText } from "../../web/shared/config.mjs";
import { roleName } from "../../web/shared/roles.mjs";
import { neededStep, stepFor } from "../../web/shared/second-step.mjs";

const WEB = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web");
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
function client(answer) {
  const calls = [];
  const api = createApi({ getToken: () => "t", fetchImpl: async (url, init) => { calls.push(`${init.method} ${url.replace("/api/v1", "")}`); await new Promise((r) => setTimeout(r, 5)); return answer(url, init, calls.length); } });
  return { api, calls };
}

test("index.html preloads exactly the modules that start the page (the list cannot go stale)", () => {
  const imports = (path) => [...readFileSync(join(WEB, path), "utf8").matchAll(/^import [^;]*?from "([^"]+)";/gm)].map((m) => (m[1].startsWith("/") ? m[1] : posix.join(posix.dirname(path), m[1])));
  const graph = (path, seen = new Set()) => { for (const p of imports(path)) if (!seen.has(p)) { seen.add(p); graph(p, seen); } return seen; };
  for (const [app, first] of [["admin", "/admin/views/overview.mjs"], ["portal", null]]) {
    const want = graph(`/${app}/app.mjs`); if (first) { want.add(first); graph(first, want); }
    const have = [...readFileSync(join(WEB, app, "index.html"), "utf8").matchAll(/rel="modulepreload" href="([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual([...have].sort(), [...want].sort(), app);
  }
});

test("api: the same read twice at once is one request; the next one asks again", async () => {
  const { api, calls } = client(() => json({ items: [{ id: "d1", hostname: "PC" }], total: 1 }));
  const [a, b] = await Promise.all([api.list("/admin/devices", { page: 1 }), api.list("/admin/devices", { page: 1 })]);
  assert.deepEqual(a, b);
  assert.equal(calls.length, 1);
  await api.list("/admin/devices", { page: 2 }); await api.list("/admin/devices", { page: 1 });
  assert.equal(calls.length, 3, "answers are not reused, and other parameters are another request");
});

test("api: a read that was on its way before a change is not reused after it", async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const { api, calls } = client(async (url, init) => { if (init.method === "GET" && calls.length === 1) await gate; return json({ items: [], total: calls.length }); });
  const before = api.list("/admin/devices");
  await api.post("/admin/devices/d1/approve");
  const after = await api.list("/admin/devices"); release();
  assert.equal((await before).total !== after.total, true);
  assert.equal(calls.filter((c) => c.startsWith("GET")).length, 2);
});

test("api: short lists are kept until a change or sign-out, and a failed one is asked for again", async () => {
  let fail = true;
  const { api, calls } = client(() => (fail ? json({ error: { code: "internal_error", message: "x", requestId: "r" } }, 500) : json({ items: [{ id: "d", name: "Sales" }], total: 1 })));
  await assert.rejects(api.lookup("/admin/departments"));
  fail = false;
  await api.lookup("/admin/departments"); await api.lookup("/admin/departments");
  assert.equal(calls.length, 2);
  const writes = api.writes();
  await api.post("/admin/departments", { name: "New" });
  assert.ok(api.writes() > writes, "kept pages are dropped too");
  await api.lookup("/admin/departments"); assert.equal(calls.length, 4);
  api.clear(); await api.lookup("/admin/departments"); assert.equal(calls.length, 5);
});

test("api: a department that somebody else just added is still shown by name", async () => {
  const departments = [{ id: "a", name: "Sales" }];
  const { api } = client((url) => json(url.includes("/departments") ? { items: [...departments], total: departments.length } : { items: [{ id: "e", displayName: "P", departmentId: departments.at(-1).id }], total: 1 }));
  assert.equal((await api.list("/admin/employees")).items[0].department, "Sales");
  departments.push({ id: "b", name: "Finance" });
  assert.equal((await api.list("/admin/employees")).items[0].department, "Finance");
});

test("use a different account: the sign-in page is asked for with prompt=login; a normal sign-in is not", async () => {
  const assigned = [], store = new Map();
  const oidc = new OidcClient({ issuer: "https://idp.test/", clientId: "c", redirectUri: "https://app.test/portal/", storage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) }, history: {}, location: { hash: "", search: "", pathname: "/portal/", assign: (u) => assigned.push(new URL(u)) },
    fetchImpl: async () => json({ issuer: "https://idp.test/", authorization_endpoint: "https://idp.test/authorize", token_endpoint: "https://idp.test/t", jwks_uri: "https://idp.test/j" }) });
  await oidc.login(""); await oidc.login("", { prompt: "login" });
  assert.deepEqual(assigned.map((u) => u.searchParams.get("prompt")), [null, "login"]);
});

test("the account is named with its email; roles have plain names", () => {
  assert.equal(accountText({ name: "Test Person", email: "p@example.test" }), "Test Person (p@example.test)");
  assert.equal(accountText({ email: "p@example.test" }), "p@example.test");
  assert.equal(accountText({}), "your account");
  assert.equal(roleName("config-admin"), "administrator"); assert.equal(roleName("constructor"), "constructor");
});

test("second step: taken from the server's answer; an older or failing server blocks nobody", async () => {
  assert.equal((await neededStep({ get: async () => ({ enrolled: false, step: "enroll" }) })).step, "enroll");
  assert.equal((await neededStep({ get: async () => ({ enrolled: false }) })).step, null);
  assert.equal((await neededStep({ get: async () => { throw new Error("offline"); } })).step, null);
  assert.deepEqual(["mfa_enrollment_required", "mfa_required", "forbidden"].map((code) => stepFor({ code })), ["enroll", "verify", null]);
});
