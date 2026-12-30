// The "account changes are waiting" notice, fed by the real server. TEMPORARY / TEST DATA only.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { can } from "../../web/shared/roles.mjs";
import { routes } from "../../server/routes.mjs";
import { adminToken, createActiveEmployee, startApp, startFakeKeycloak } from "../server/helpers.mjs";

// The view imports from "/shared/...", which only the browser resolves; the summary itself needs no DOM.
const source = readFileSync(fileURLToPath(new URL("../../web/admin/views/identity-queue.mjs", import.meta.url)), "utf8");
const { waitingSummary } = await import(`data:text/javascript,${encodeURIComponent(source.replace(/^import .*$/m, "const h = null, fmtAgo = null, fmtDate = null, replaceChildren = null;"))}`);

test("the notice counts changes and people, and says since when", async () => {
  const kc = await startFakeKeycloak(), c = await startApp({ keycloak: kc }), token = adminToken(kc);
  try {
    const items = async () => (await c.api("GET", "/admin/identity/actions", { token })).json.items;
    assert.equal(waitingSummary(await items()), null, "nothing waiting: no notice");
    const a = await createActiveEmployee(c, kc, { email: "n1@test.invalid", kcId: "kc-n1" }), b = await createActiveEmployee(c, kc, { email: "n2@test.invalid", kcId: "kc-n2" });
    await c.api("POST", `/admin/employees/${a.id}/sessions/revoke`, { token });
    const one = waitingSummary(await items());
    assert.equal(one.title, "1 account change is waiting for the sign-in service, for 1 person");
    assert.equal(one.risk, false);
    for (const e of [a, b]) await c.api("POST", `/admin/employees/${e.id}/suspend`, { token });
    const more = waitingSummary(await items());
    assert.equal(more.title, "4 account changes are waiting for the sign-in service, for 2 people");
    assert.deepEqual([more.risk, more.failed, more.since], [true, false, one.since], "a repeated sign-out keeps its first time");
  } finally { await c.cleanup(); await kc.close(); }
});

test("only roles the server lets read the queue ask for it", () => {
  const { roles } = routes.find((r) => r.method === "GET" && r.path === "/admin/identity/actions");
  for (const role of ["config-admin", "config-helpdesk", "employee"]) assert.equal(can([role], "identity.view"), roles.includes(role), role);
});
