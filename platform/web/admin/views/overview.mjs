// Overview: fleet posture and things that need attention.
import { h, fmtDate, fmtAgo } from "/shared/dom.mjs";
import { badge } from "/shared/ui.mjs";
import { describeError } from "/shared/api.mjs";
import { pageHead, card } from "./util.mjs";

const stat = (label, value, href, kind) => h("a", { class: "card", href, style: undefined }, h("div", { class: "muted small" }, label), h("div", { class: "stat" }, String(value)), kind ? badge(kind) : null);

export async function render(ctx) {
  const { api } = ctx;
  const [health, comp, conn, pending, rollouts, audit, events] = await Promise.allSettled([
    api.get("/admin/monitoring/health"), api.get("/admin/monitoring/compliance"), api.get("/admin/monitoring/connectivity"),
    api.list("/admin/devices", { status: "pending", pageSize: 5 }), api.list("/admin/rollouts", { status: "running", pageSize: 5 }),
    ctx.can("audit.view") ? api.list("/admin/audit", { pageSize: 6 }) : null, api.list("/admin/monitoring/security-events", { pageSize: 4 }),
  ]);
  const val = (r) => (r.status === "fulfilled" ? r.value : null);
  const failed = [health, comp, conn, pending, rollouts, audit, events].filter((r) => r.status === "rejected");
  const c = val(comp), k = val(conn), p = val(pending), ro = val(rollouts), a = val(audit), ev = val(events), hl = val(health);
  return h("div", { class: "stack" },
    pageHead("Overview", "What needs attention right now."),
    failed.length ? h("div", { class: "alert warn", role: "alert" }, `Some panels could not load: ${describeError(failed[0].reason)}`) : null,
    h("div", { class: "grid cols-3" },
      stat("Platform health", hl ? hl.status : "unknown", "#/monitoring", hl?.status),
      stat("Devices awaiting approval", p?.total ?? "?", "#/enrollment", p?.total ? "pending" : undefined),
      stat("Active rollouts", ro?.total ?? "?", "#/rollouts"),
      stat("Non-compliant devices", c?.nonCompliant ?? "?", "#/devices", c?.nonCompliant ? "non_compliant" : undefined),
      stat("Devices online", k?.online ?? "?", "#/monitoring"),
      stat("Compliant devices", c?.compliant ?? "?", "#/devices")),
    h("div", { class: "grid cols-2" },
      card("Recent security events", ev?.items?.length ? h("ul", {}, ev.items.map((e) => h("li", {}, badge(e.severity), ` ${e.message} `, h("span", { class: "muted small" }, fmtAgo(e.at))))) : h("p", { class: "muted" }, "Nothing to report.")),
      ctx.can("audit.view") && card("Recent admin activity", a?.items?.length ? h("ul", {}, a.items.map((e) => h("li", {}, h("code", {}, e.action), ` by ${e.actor} `, h("span", { class: "muted small" }, fmtDate(e.at))))) : h("p", { class: "muted" }, "No activity."))));
}
