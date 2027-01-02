// Overview: what needs attention, with a link to the place to deal with it.
import { h, fmtAgo } from "/shared/dom.mjs";
import { badge } from "/shared/ui.mjs";
import { describeError } from "/shared/api.mjs";
import { actionLabel, eventLabel, readable } from "/shared/wording.mjs";
import { pageHead, card, stat } from "./util.mjs";
import { actorName, targetName } from "/shared/audit-view.mjs";

export async function render(ctx) {
  const { api } = ctx;
  const [health, comp, conn, pending, rollouts, audit, events] = await Promise.allSettled([
    api.get("/admin/monitoring/health"), api.get("/admin/monitoring/compliance"), api.get("/admin/monitoring/connectivity"),
    api.list("/admin/devices", { status: "pending", pageSize: 5 }), api.list("/admin/rollouts", { status: "running", pageSize: 5 }),
    ctx.can("audit.view") ? api.list("/admin/audit", { pageSize: 6 }) : null, api.list("/admin/monitoring/security-events", { pageSize: 5 }),
  ]);
  const val = (r) => (r.status === "fulfilled" ? r.value : null);
  const failed = [health, comp, conn, pending, rollouts, audit, events].filter((r) => r.status === "rejected");
  const c = val(comp), k = val(conn), p = val(pending), ro = val(rollouts), a = val(audit), ev = val(events), hl = val(health);
  const line = (title, sub, at, mark) => h("li", {}, h("div", {}, h("strong", {}, title), h("div", { class: "small muted" }, `${sub} · ${fmtAgo(at)}`)), mark);
  return h("div", { class: "stack" },
    pageHead("Overview", "What needs attention right now."),
    failed.length ? h("div", { class: "alert warn", role: "alert" }, `Some panels could not load: ${describeError(failed[0].reason)}`) : null,
    h("div", { class: "grid stats six" },
      stat("Platform health", hl ? readable(hl.status) : "Unknown", { href: "#/monitoring", tone: hl?.status === "healthy" ? "ok" : "bad", note: hl?.status === "healthy" ? "Everything is working" : "Open Monitoring to see why" }),
      stat("Devices awaiting approval", p?.total ?? "?", { href: "#/enrollment", tone: p?.total ? "warn" : "", note: p?.total ? "Review and approve" : "Nobody is waiting" }),
      stat("Non-compliant devices", c?.nonCompliant ?? "?", { href: "#/monitoring?tab=devices", tone: c?.nonCompliant ? "bad" : "", note: c?.nonCompliant ? "See what is wrong" : "No failed checks reported" }),
      stat("Devices online", k?.online ?? "?", { href: "#/monitoring?tab=devices", note: k ? `of ${k.total} approved` : "" }),
      stat("Compliant devices", c?.compliant ?? "?", { href: "#/devices?compliance=compliant", note: c ? `of ${c.total} approved` : "" }),
      stat("Active rollouts", ro?.total ?? "?", { href: "#/rollouts", note: ro?.total ? "Watch progress" : "None running" })),
    h("div", { class: "grid cols-2" },
      card("Recent security events", ev?.items?.length ? h("ul", { class: "feed" }, ev.items.map((e) => line(eventLabel(e.type), e.hostname ?? e.message, e.at, badge(e.severity)))) : h("p", { class: "muted" }, "Nothing to report."), h("p", { class: "card-more" }, h("a", { href: "#/monitoring?tab=security" }, "See all security events"))),
      ctx.can("audit.view") && card("Recent activity", a?.items?.length ? h("ul", { class: "feed" }, a.items.map((e) => line(actionLabel(e.action), [actorName(e, ctx.me), targetName(e)].filter((x) => x && x !== "—").join(" · "), e.at, e.outcome && e.outcome !== "success" ? badge(e.outcome) : null))) : h("p", { class: "muted" }, "No activity yet."), h("p", { class: "card-more" }, h("a", { href: "#/audit" }, "Open the audit log")))));
}
