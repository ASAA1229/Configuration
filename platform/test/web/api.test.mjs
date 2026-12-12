import { test } from "node:test";
import assert from "node:assert/strict";
import { createApi, ApiError, mapError, describeError, buildQuery, normalizeList, statusCode } from "../../web/shared/api.mjs";

const res = (status, body, headers = {}) => ({ ok: status >= 200 && status < 300, status, headers: { get: (k) => headers[k.toLowerCase()] ?? null }, json: async () => { if (body === undefined) throw new Error("no body"); return body; } });

test("server error envelope maps to ApiError with code, message and requestId", async () => {
  const e = await mapError(res(409, { error: { code: "conflict_x", message: "Nope.", requestId: "r-1" } }), "sent");
  assert.ok(e instanceof ApiError);
  assert.deepEqual([e.status, e.code, e.message, e.requestId], [409, "conflict_x", "Nope.", "r-1"]);
  assert.equal(describeError(e), "Nope. (request id: r-1)");
});

test("non-envelope failures fall back to status text and the header or sent request id", async () => {
  const e = await mapError(res(502, undefined, { "x-request-id": "hdr" }), "sent");
  assert.equal(e.code, "server_error");
  assert.equal(e.requestId, "hdr");
  assert.match(e.message, /server had a problem/i);
  assert.equal((await mapError(res(403, {}), "sent")).requestId, "sent");
  assert.equal(statusCode(401), "unauthenticated");
  assert.equal(statusCode(422), "invalid_request");
});

test("request sends bearer token and a request id, JSON body, no cookies", async () => {
  let seen;
  const api = createApi({ baseUrl: "/api/v1", getToken: async () => "tok", fetchImpl: async (url, init) => { seen = { url, init }; return res(200, { ok: true }); } });
  await api.post("/admin/x", { a: 1 });
  assert.equal(seen.url, "/api/v1/admin/x");
  assert.equal(seen.init.headers.Authorization, "Bearer tok");
  assert.match(seen.init.headers["X-Request-Id"], /^[0-9a-f-]{16,}$/);
  assert.equal(seen.init.headers["Content-Type"], "application/json");
  assert.equal(seen.init.body, '{"a":1}');
  assert.equal(seen.init.credentials, "omit");
});

test("no Authorization header without a token; upload sends raw bytes", async () => {
  let seen;
  const api = createApi({ getToken: async () => null, fetchImpl: async (url, init) => { seen = init; return res(200, {}); } });
  await api.upload("/admin/packages/1/content", new Uint8Array([1, 2]));
  assert.equal(seen.headers.Authorization, undefined);
  assert.equal(seen.headers["Content-Type"], "application/octet-stream");
  assert.ok(seen.body instanceof Uint8Array);
});

test("network failure becomes network_error; 401 triggers onUnauthorized; 204 returns null", async () => {
  const down = createApi({ fetchImpl: async () => { throw new TypeError("fail"); } });
  await assert.rejects(down.get("/x"), (e) => e.code === "network_error" && e.status === 0 && Boolean(e.requestId));
  let called = null;
  const api = createApi({ onUnauthorized: (e) => { called = e; }, fetchImpl: async () => res(401, { error: { code: "unauthenticated", message: "Sign in.", requestId: "q" } }) });
  await assert.rejects(api.get("/x"), (e) => e.status === 401);
  assert.equal(called.code, "unauthenticated");
  assert.equal(await createApi({ fetchImpl: async () => res(204) }).del("/x"), null);
});

test("bad JSON on success is a bad_response error", async () => {
  const api = createApi({ fetchImpl: async () => res(200, undefined) });
  await assert.rejects(api.get("/x"), (e) => e.code === "bad_response");
});

test("query building skips empty values; list normalises arrays and envelopes", () => {
  assert.equal(buildQuery({ q: "a b", page: 2, status: "", x: undefined }), "?q=a+b&page=2");
  assert.equal(buildQuery({}), "");
  assert.deepEqual(normalizeList([1, 2]), { items: [1, 2], total: 2 });
  assert.deepEqual(normalizeList({ items: [1], total: 9 }), { items: [1], total: 9 });
  assert.deepEqual(normalizeList(null), { items: [], total: 0 });
});
