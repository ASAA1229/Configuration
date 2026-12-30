// Notice on the Employees page: account changes that the sign-in service has not received yet.
import { h, fmtAgo, fmtDate, replaceChildren } from "/shared/dom.mjs";

// null when nothing is waiting. `items` comes from GET /admin/identity/actions.
export function waitingSummary(items) {
  if (!items?.length) return null;
  const people = new Set(items.map((i) => i.employeeId)).size;
  return {
    since: items.map((i) => i.createdAt).sort()[0],
    title: `${items.length} account ${items.length === 1 ? "change is" : "changes are"} waiting for the sign-in service, for ${people} ${people === 1 ? "person" : "people"}`,
    risk: items.some((i) => i.action === "disable_user"),
    failed: items.some((i) => i.status === "failed"),
  };
}

export function waitingNotice({ api, can, config }) {
  const el = h("div", { role: "status" });
  const refresh = async () => {
    if (config?.mock || !can("identity.view")) return;
    let s;
    try { s = waitingSummary((await api.get("/admin/identity/actions")).items); } catch { return; } // the page works without the notice
    replaceChildren(el, s ? h("div", { class: "alert warn" }, h("strong", {}, `${s.title}.`),
      h("div", {}, `Waiting since ${fmtDate(s.since)} (${fmtAgo(s.since)}). `, s.failed ? "The last attempt failed. The server tries again automatically." : "They are sent automatically once the server is connected to the sign-in service."),
      s.risk ? h("div", {}, "Until then, a suspended or removed person can still sign in to other apps that use the same account. This platform already refuses them.") : null) : null);
  };
  return { el, refresh };
}
