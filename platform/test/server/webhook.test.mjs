// Outbound webhook (CFG-DRIFT-04, CFG-AUD-04, migration 007): which addresses are allowed, the signature, what is sent,
// retry with growing waits, giving up, the delivery log, permissions, and that the address and the secret stay hidden.
// TEMPORARY / TEST DATA: the receiver is a local HTTP server; the test replaces TLS and the address check only.
import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { loadConfig } from "../../server/config.mjs";
import { createLogger } from "../../server/logger.mjs";
import { createWebhookClient, isPublicAddress, readWebhookSettings, signWebhook } from "../../server/webhook-client.mjs";
import { MAX_ATTEMPTS, WEBHOOK_KINDS, retryDelayMs } from "../../server/services/webhook.mjs";
import { agentCall, approvedDevice, createActiveEmployee, startApp, startFakeKeycloak } from "./helpers.mjs";

const SECRET = ["test", "only", "not", "a", "real", "secret", "0123456789"].join("-"); // TEST DATA
const URL_PATH = "/hidden-path-token";

describe("address and settings", () => {
  test("only addresses on the public internet are allowed", () => {
    for (const a of ["8.8.8.8", "1.1.1.1", "140.82.112.3", "2606:4700:4700::1111", "2a00:1450:4001::1"]) assert.equal(isPublicAddress(a), true, a);
    for (const a of ["127.0.0.1", "127.9.9.9", "0.0.0.0", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "192.0.0.192", "192.0.2.1", "198.18.0.1", "203.0.113.9", "224.0.0.1", "255.255.255.255",
      "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "::ffff:a9fe:a9fe", "64:ff9b::7f00:1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1", "2001::1", "2002:7f00:1::1", "not-an-address", ""]) assert.equal(isPublicAddress(a), false, a);
  });

  test("settings: off when empty; https, a public address, a long secret and known kinds are needed; problems never repeat a value", () => {
    const read = (url, secret = SECRET, send = WEBHOOK_KINDS) => readWebhookSettings({ url, secret, send, kinds: WEBHOOK_KINDS });
    assert.equal(read("").state, "off");
    assert.equal(read("https://siem.example.test/x").state, "on");
    assert.equal(read("https://siem.example.test/x").host, "siem.example.test");
    for (const r of [read("http://siem.example.test/"), read("not an address"), read("ftp://siem.example.test/"), read(`https://user:${SECRET}@siem.example.test/`), read("https://127.0.0.1/"), read("https://[::1]/"), read("https://[::ffff:10.0.0.1]/"), read("https://2130706433/"), read("https://169.254.169.254/latest"), read("https://siem.example.test/", "short"), read("https://siem.example.test/", ""), read("https://siem.example.test/", SECRET, ["audit", "passwords"])]) {
      assert.equal(r.state, "misconfigured"); assert.match(r.problem, /^ALERT_WEBHOOK_/);
      assert.ok(!JSON.stringify(r).includes(SECRET) && !/127\.0|169\.254|passwords/.test(r.problem));
    }
    assert.equal(loadConfig({}).webhook.url, "", "off by default");
    assert.deepEqual(loadConfig({ ALERT_WEBHOOK_SEND: "alerts" }).webhook.send, ["alerts"]);
  });
});

describe("sending", () => {
  const answers = (list) => (host, options, cb) => cb(null, list.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })));
  const client = (net, over = {}) => createWebhookClient({ url: new URL("https://siem.example.test/in"), secret: SECRET, ...over }, net);
  const message = { id: "d1", kind: "test", body: "{}" };

  test("a name that leads to an internal address is refused before any connection, also when only one answer is internal", async () => {
    for (const list of [["127.0.0.1"], ["10.0.0.5"], ["169.254.169.254"], ["::1"], ["8.8.8.8", "192.168.0.1"], ["::ffff:127.0.0.1"]]) await assert.rejects(client({ lookup: answers(list) })(message), { code: "address_not_allowed" }, list.join());
    await assert.rejects(client({ lookup: (h, o, cb) => cb(Object.assign(new Error("x"), { code: "ENOTFOUND" })) })(message), { code: "name_not_found" });
    await assert.rejects(client({}, { url: new URL("https://127.0.0.1/") })(message), { code: "address_not_allowed" }, "an address in the URL is checked too");
  });

  test("the connection uses the address that was checked, always verifies the certificate and uses no shared connection", async () => {
    let options, calls = 0;
    const request = (url, o) => { options = o; const req = { on: (e, f) => { if (e === "error") setImmediate(() => f(Object.assign(new Error(SECRET), { code: "ECONNREFUSED" }))); return req; }, end() {} }; return req; };
    await assert.rejects(client({ request, lookup: (h, o, cb) => { calls++; cb(null, [{ address: "8.8.8.8", family: 4 }]); } })(message), (err) => err.code === "econnrefused" && !String(err.stack).includes(SECRET));
    assert.equal(options.rejectUnauthorized, true); assert.equal(options.agent, false); assert.equal(options.method, "POST");
    options.lookup("siem.example.test", { all: false }, (err, address, family) => { assert.equal(err, null); assert.deepEqual([address, family], ["8.8.8.8", 4]); });
    options.lookup("siem.example.test", { all: true }, (err, list) => assert.deepEqual(list, [{ address: "8.8.8.8", family: 4 }]));
    assert.equal(calls, 2, "every connection resolves and checks once; there is no second lookup after the check");
  });

  test("signature: HMAC-SHA256 over time and body; a changed body or time does not match", () => {
    const sig = signWebhook(SECRET, "1700000000", "{}");
    assert.equal(sig, `v1=${createHmac("sha256", SECRET).update("1700000000.{}").digest("hex")}`);
    assert.notEqual(signWebhook(SECRET, "1700000000", "{ }"), sig); assert.notEqual(signWebhook(SECRET, "1700000001", "{}"), sig);
  });

  test("waits grow from one minute to one hour", () => {
    assert.deepEqual([1, 2, 3, 7, 24].map((n) => retryDelayMs(n) / 60_000), [1, 2, 4, 60, 60]);
  });
});

// ---- the whole service
let kc, receiver, admin, helpdesk;
const apps = [], seen = []; let answer = 200, location = null, hold = false;
before(async () => {
  // The tests move the clock, so the token lives for a day.
  kc = await startFakeKeycloak(); admin = kc.mint({ sub: "admin-sub", roles: ["config-admin"], azp: "config-admin", expIn: 86_400 }); helpdesk = kc.mint({ sub: "hd", roles: ["config-helpdesk"], azp: "config-admin" });
  receiver = createServer((req, res) => {
    let body = ""; req.on("data", (d) => (body += d)); req.on("end", () => {
      seen.push({ path: req.url, headers: req.headers, body, json: JSON.parse(body) });
      if (hold) return;
      res.writeHead(answer, location ? { location } : {}); res.end("answer that must not be stored");
    });
  });
  await new Promise((r) => receiver.listen(0, "127.0.0.1", r));
});
after(async () => { for (const a of apps) await a.cleanup(); receiver.closeAllConnections(); receiver.close(); await kc.close(); });

const local = { request: (url, o, cb) => httpRequest({ ...o, protocol: "http:", hostname: url.hostname, port: receiver.address().port, path: url.pathname }, cb), lookup: (h, o, cb) => cb(null, [{ address: "127.0.0.1", family: 4 }]), isAllowed: (a) => a === "127.0.0.1" };
async function start(send = WEBHOOK_KINDS, over = {}) {
  let time = Date.now(); const lines = [];
  const ctx = await startApp({ keycloak: kc, configOverrides: { webhook: { url: `https://siem.example.test${URL_PATH}`, secret: SECRET, send, intervalMs: 3_600_000, ...over } }, deps: { webhookNet: local, now: () => new Date(time), logger: createLogger({ level: "info", write: (l) => lines.push(l) }) } });
  apps.push(ctx); answer = 200; location = null; hold = false;
  await ctx.app.svc.webhook.run();
  seen.length = 0;
  return { ...ctx, lines, run: () => ctx.app.svc.webhook.run(), pass: (ms) => { time += ms; }, A: (m, p, body, token = admin) => ctx.api(m, p, { token, body }) };
}
const items = (kind) => seen.filter((s) => s.json.kind === kind).flatMap((s) => s.json.items);

test("audit entries and device events are sent once, signed, in order, and only from the start on", async () => {
  const c = await start(["audit", "events"]);
  await c.A("POST", "/admin/departments", { name: "TEST One" });
  await c.A("POST", "/admin/departments", { name: "TEST Two" });
  await c.run(); await c.run();
  const sent = items("audit").filter((i) => i.action === "department.create");
  assert.deepEqual(sent.map((i) => i.detail.name), ["TEST One", "TEST Two"]);
  const [m] = seen;
  assert.equal(m.path, URL_PATH);
  assert.equal(m.headers["x-asaa-signature"], signWebhook(SECRET, m.headers["x-asaa-timestamp"], m.body));
  assert.ok(Math.abs(Number(m.headers["x-asaa-timestamp"]) - Date.now() / 1000) < 60);
  assert.equal(m.headers["x-asaa-delivery"], m.json.id); assert.equal(m.headers["x-asaa-event"], "audit");
  assert.ok(sent[0].hash && sent[1].previousHash, "the hash chain can be checked by the receiver");
  const e = await createActiveEmployee(c, kc), d = await approvedDevice(c, kc, e.id);
  seen.length = 0;
  await agentCall(c, d, "POST", "/agent/events", { events: [{ type: "registry.drift", severity: "warning", occurredAt: new Date().toISOString(), data: { name: "X" } }] });
  await c.run();
  assert.equal(items("events").length, 1); assert.equal(items("events")[0].device, "TEST-LAPTOP-1"); assert.equal(items("alerts").length, 0, "alerts were not chosen");
});

test("large logs are split into batches of 100, without gaps or repeats", async () => {
  const c = await start(["audit"]);
  for (let i = 0; i < 250; i++) c.app.audit.append({ actorType: "system", action: "test.entry", detail: { i } });
  await c.run();
  assert.deepEqual(items("audit").filter((i) => i.action === "test.entry").map((i) => i.detail.i), Array.from({ length: 250 }, (_, i) => i));
  assert.ok(seen.every((s) => s.json.items.length <= 100));
});

test("alerts: drift, a device that stops meeting the requirements (once), and its recovery", async () => {
  const c = await start(["alerts"]);
  const e = await createActiveEmployee(c, kc), d = await approvedDevice(c, kc, e.id);
  const report = (status) => agentCall(c, d, "POST", "/agent/report", { compliance: { checks: [{ id: "firewall", status }] } });
  await report("pass"); await c.run();
  assert.equal(seen.length, 0, "a compliant device raises nothing");
  await report("fail"); await c.run(); await c.run();
  assert.deepEqual(items("alerts").map((i) => [i.type, i.device, i.severity]), [["compliance.failed", "TEST-LAPTOP-1", "warning"]]);
  await report("pass"); await c.run();
  assert.equal(items("alerts").at(-1).type, "compliance.resolved");
  seen.length = 0;
  await agentCall(c, d, "POST", "/agent/events", { events: [{ type: "registry.drift", severity: "warning", occurredAt: new Date().toISOString(), data: { name: "X" } }, { type: "session.logon", severity: "info", occurredAt: new Date().toISOString(), data: {} }] });
  await c.run();
  assert.deepEqual(items("alerts").map((i) => i.type), ["drift.detected"]);
  c.pass(25 * 3600_000); await c.run();
  assert.equal(items("alerts").at(-1).failures[0].reason, "stale-report", "a device that went quiet is reported");
  await c.app.svc.devices.revoke(d.id, { actorType: "user", actorId: "x" }); await c.run();
  assert.equal(items("alerts").at(-1).reason, "device no longer approved");
});

test("retry: waits grow, the same id and body are sent again, later entries follow, and nothing secret is logged or answered", async () => {
  const c = await start(["audit"]);
  answer = 500;
  await c.A("POST", "/admin/departments", { name: "TEST retry" });
  await c.run();
  const log = async () => (await c.A("GET", "/admin/webhook/deliveries?status=pending")).json.items;
  const waiting = (await log()).at(-1);
  assert.equal(waiting.lastError, "http_500"); assert.equal(waiting.attempts, 1);
  const first = seen[0]; await c.run();
  assert.equal(seen.filter((s) => s.json.id === first.json.id).length, 1, "not before the wait is over");
  c.pass(61_000); await c.run();
  assert.equal(seen.filter((s) => s.json.id === first.json.id).length, 2); assert.equal(seen.at(-1).body, first.body);
  answer = 204; c.pass(121_000); await c.run();
  assert.equal(seen.filter((s) => s.json.id === first.json.id).length, 3);
  assert.equal((await log()).length, 0);
  const done = c.app.db.prepare("SELECT * FROM webhook_deliveries WHERE id = ?").get(first.json.id);
  assert.equal(done.status, "delivered"); assert.equal(done.body, null, "the content is removed after delivery");
  const answers = JSON.stringify([(await c.A("GET", "/admin/webhook")).json, (await c.A("GET", "/admin/webhook/deliveries")).json, (await c.A("GET", "/admin/status")).json, (await c.A("GET", "/admin/monitoring/health")).json, (await c.A("GET", "/admin/audit?limit=500")).json]);
  for (const text of [answers, c.lines.join("\n")]) { assert.ok(text.length > 100); assert.ok(!text.includes(SECRET) && !text.includes(URL_PATH) && !text.includes("must not be stored")); }
});

test("a redirect is refused and not followed; a receiver that does not answer times out", async () => {
  const c = await start(["alerts"]);
  answer = 307; location = `http://127.0.0.1:${receiver.address().port}/elsewhere`;
  const t = await c.A("POST", "/admin/webhook/test");
  assert.equal(t.json.status, "failed"); assert.equal(t.json.lastError, "redirect_refused");
  assert.deepEqual(seen.map((s) => s.path), [URL_PATH]);
  hold = true;
  const slow = createWebhookClient({ url: new URL("https://siem.example.test/"), secret: SECRET, timeoutMs: 100 }, local);
  await assert.rejects(slow({ id: "x", kind: "test", body: "{}" }), { code: "timeout" });
});

test("giving up after the last attempt; an administrator tries again; a delivered one is not repeated", async () => {
  const c = await start(["alerts"]);
  answer = 503;
  c.app.db.prepare("INSERT INTO webhook_deliveries(id, kind, items, body, attempts, next_attempt_at, created_at) VALUES ('old', 'alerts', 1, '{\"id\":\"old\",\"kind\":\"alerts\",\"items\":[]}', ?, '2020', '2020')").run(MAX_ATTEMPTS - 1);
  c.app.db.prepare("UPDATE webhook_deliveries SET created_at = ? WHERE id = 'old'").run(new Date().toISOString());
  await c.run();
  let s = (await c.A("GET", "/admin/webhook")).json;
  assert.deepEqual([s.state, s.failed, s.pending, s.lastError], ["on", 1, 0, "http_503"]);
  const health = (await c.A("GET", "/admin/monitoring/health")).json;
  assert.deepEqual(health.webhook, { state: "on", problem: null, failed: 1 });
  seen.length = 0; c.pass(3_600_000); await c.run();
  assert.equal(seen.length, 0, "no more automatic attempts");
  answer = 200;
  assert.equal((await c.A("POST", "/admin/webhook/deliveries/old/retry")).json.status, "delivered");
  assert.equal((await c.A("POST", "/admin/webhook/deliveries/old/retry")).status, 409);
  assert.equal((await c.A("POST", "/admin/webhook/deliveries/none/retry")).status, 404);
  assert.equal((await c.A("GET", "/admin/webhook/deliveries?status=odd")).status, 400);
});

test("overlapping runs and a manual test never send the same delivery twice", async () => {
  const c = await start(["audit"]);
  await c.A("POST", "/admin/departments", { name: "TEST overlap" });
  await Promise.all([c.run(), c.run(), c.A("POST", "/admin/webhook/test"), c.run()]);
  const ids = seen.map((s) => s.json.id);
  assert.equal(new Set(ids).size, ids.length); assert.ok(ids.length >= 2);
});

test("off by default and when misconfigured: nothing is queued or sent; only administrators see it", async () => {
  const off = await startApp({ keycloak: kc }); apps.push(off);
  const A = (m, p, token = admin) => off.api(m, p, { token });
  await off.api("POST", "/admin/departments", { token: admin, body: { name: "TEST off" } });
  await off.app.svc.webhook.run();
  assert.equal((await A("GET", "/admin/webhook")).json.state, "off");
  assert.equal(off.app.db.prepare("SELECT COUNT(*) AS n FROM webhook_deliveries").get().n, 0);
  const t = await A("POST", "/admin/webhook/test");
  assert.equal(t.status, 409); assert.equal(t.json.error.code, "webhook_off");
  const employee = kc.mint({ sub: "emp", roles: ["employee"] });
  for (const [m, p] of [["GET", "/admin/webhook"], ["GET", "/admin/webhook/deliveries"], ["POST", "/admin/webhook/test"], ["POST", "/admin/webhook/deliveries/x/retry"]]) {
    for (const token of [helpdesk, employee]) assert.equal((await A(m, p, token)).status, 403, `${m} ${p}`);
    assert.equal((await off.api(m, p)).status, 401);
  }
  const bad = await start(["audit"], { url: "https://10.0.0.1/x" });
  const s = (await bad.A("GET", "/admin/webhook")).json;
  assert.equal(s.state, "misconfigured"); assert.equal(s.host, null);
  assert.ok(bad.lines.some((l) => l.includes("the webhook is not used")));
  assert.equal((await bad.A("POST", "/admin/webhook/test")).json.error.message, "ALERT_WEBHOOK_URL must be a public address");
});

test("the server sends by itself after it starts", async () => {
  const c = await start(["audit"], { intervalMs: 50 });
  await c.A("POST", "/admin/departments", { name: "TEST timer" });
  const until = Date.now() + 5000;
  while (!items("audit").some((i) => i.detail.name === "TEST timer") && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  assert.ok(items("audit").some((i) => i.detail.name === "TEST timer"));
});
