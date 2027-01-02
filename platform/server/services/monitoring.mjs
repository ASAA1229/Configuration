// Fleet monitoring summaries and operational status.

import { all, one, schemaVersion } from "../db.mjs";
import { configSummary, securityPosture } from "../config.mjs";
import { coreStatus } from "../core-adapter.mjs";
import { deviceCompliance } from "./access.mjs";

const PASSING = ["pass", "passed", "ok", "compliant"];

export function createMonitoringService({ db, audit, config, devices, policies, backups, webhook = () => undefined, keycloak, asaa, startedAt, now = () => new Date() }) {
  function fleetSummary() {
    const byStatus = Object.fromEntries(all(db, "SELECT status, COUNT(*) AS n FROM devices GROUP BY status").map((r) => [r.status, r.n]));
    const rows = all(db, "SELECT * FROM devices WHERE status = 'approved'");
    const conn = { online: 0, stale: 0, offline: 0, never_seen: 0 };
    const sync = { in_sync: 0, out_of_date: 0, never_synced: 0 };
    const comp = { compliant: 0, non_compliant: 0, unknown: 0 };
    for (const r of rows) {
      const h = devices.health(r);
      conn[h.connectivity]++;
      sync[h.syncStatus]++;
      comp[h.compliance]++;
    }
    return {
      generatedAt: new Date().toISOString(),
      devices: { total: one(db, "SELECT COUNT(*) AS n FROM devices").n, byStatus },
      approvedDevices: { connectivity: conn, syncStatus: sync, compliance: comp },
      employees: Object.fromEntries(all(db, "SELECT status, COUNT(*) AS n FROM employees GROUP BY status").map((r) => [r.status, r.n])),
      eventsLast24h: Object.fromEntries(all(db, "SELECT severity, COUNT(*) AS n FROM events WHERE received_at >= ? GROUP BY severity", new Date(Date.now() - 86400_000).toISOString()).map((r) => [r.severity, r.n])),
      pendingIdentityActions: one(db, "SELECT (SELECT COUNT(*) FROM idp_actions WHERE status <> 'done') + (SELECT COUNT(*) FROM idp_actions_deleted_employees) AS n").n,
    };
  }

  // Approved devices that are not compliant by the same rule access decisions use (platform/server/services/access.mjs
  // deviceCompliance): the latest report evaluated against the device's effective policy, with a freshness limit. A
  // device whose agent stopped reporting (stale report) or never reported is listed, not only devices whose agent said
  // "non_compliant". `failures` gives the reasons; `failedChecks` keeps the failing checks of the latest report.
  function nonCompliantDevices() {
    const at = now();
    const out = [];
    for (const d of all(db, "SELECT * FROM devices WHERE status = 'approved'")) {
      const result = deviceCompliance(db, policies.effectiveFor(d).eff, d.id, at);
      if (result.compliant) continue;
      const last = one(db, "SELECT checks FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", d.id);
      out.push({
        id: d.id,
        hostname: d.hostname,
        employeeId: d.employee_id,
        reportedAt: result.reportedAt,
        failures: result.failures,
        failedChecks: last ? JSON.parse(last.checks).filter((c) => !PASSING.includes(c.status)) : [],
      });
    }
    // Most recent report first; devices that never reported last.
    return out.sort((a, b) => (b.reportedAt ?? "").localeCompare(a.reportedAt ?? ""));
  }

  // Detailed operational status for administrators. Reports booleans, never configuration values.
  function operationalStatus() {
    let dbOk = true;
    try { one(db, "SELECT 1"); } catch { dbOk = false; }
    const chain = audit.verify();
    const backup = backups.health();
    return {
      status: dbOk && chain.ok && backup.ok ? "ok" : "degraded",
      startedAt,
      uptimeSeconds: Math.round((Date.now() - Date.parse(startedAt)) / 1000),
      database: { ok: dbOk, schemaVersion: schemaVersion(db) },
      auditChain: chain,
      security: securityPosture(config),
      backup,
      webhook: webhook(),
      integrations: { ...configSummary(config), keycloakAdminActive: keycloak.configured, asaa: asaa.configured ? "enabled" : "disabled (NOT_YET_AVAILABLE)" },
      core: coreStatus(),
    };
  }

  function connectivity() {
    const conn = { total: 0, online: 0, stale: 0, offline: 0 };
    for (const r of all(db, "SELECT * FROM devices WHERE status = 'approved'")) {
      const h = devices.health(r).connectivity;
      conn.total++;
      if (h === "online") conn.online++;
      else if (h === "stale") conn.stale++;
      else conn.offline++;
    }
    return conn;
  }

  function complianceSummary() {
    const out = { total: 0, compliant: 0, nonCompliant: 0, unknown: 0, topIssues: [] };
    const issues = new Map();
    for (const r of all(db, "SELECT * FROM devices WHERE status = 'approved'")) {
      const c = devices.health(r).compliance;
      out.total++;
      if (c === "compliant") out.compliant++;
      else if (c === "non_compliant") out.nonCompliant++;
      else out.unknown++;
      const last = one(db, "SELECT checks FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", r.id);
      if (c === "non_compliant" && last) for (const k of JSON.parse(last.checks)) if (!PASSING.includes(k.status)) issues.set(k.id, (issues.get(k.id) ?? 0) + 1);
    }
    out.topIssues = [...issues].map(([message, count]) => ({ message, count })).sort((a, b) => b.count - a.count);
    return out;
  }

  function activity(auditLog, { limit, offset, q }) {
    const r = auditLog.search({ limit, offset, q, qDetail: false }); // helpdesk reads this feed: search only what it shows, not audit details
    return { total: r.total, items: r.items.map((a) => ({ id: a.id, at: a.ts, kind: a.action, actor: a.actor_name ?? a.actor_id, actorType: a.actor_type, targetType: a.target_type, targetId: a.target_id, targetName: a.target_name, status: a.outcome, message: `${a.action}${a.target_type ? ` (${a.target_type} ${a.target_id ?? ""})` : ""}`.trim() })) };
  }

  function portalMe(employee) {
    const dep = employee.department_id ? one(db, "SELECT name FROM departments WHERE id = ?", employee.department_id) : null;
    return {
      employee: { id: employee.id, name: employee.display_name, email: employee.email, department: dep?.name ?? null, status: employee.status },
      devices: all(db, "SELECT * FROM devices WHERE employee_id = ? ORDER BY enrolled_at DESC", employee.id).map((d) => {
        const h = devices.health(d);
        const last = one(db, "SELECT checks FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", d.id);
        return { id: d.id, name: d.hostname, os: d.os_name, osVersion: d.os_version, status: d.status, compliance: h.compliance, lastCheckInAt: d.last_seen_at, complianceIssues: last ? JSON.parse(last.checks).filter((k) => !["pass", "passed", "ok", "compliant"].includes(k.status)).map((k) => ({ id: k.id, message: k.detail ?? k.id })) : [] };
      }),
    };
  }

  return { fleetSummary, nonCompliantDevices, operationalStatus, connectivity, complianceSummary, activity, portalMe };
}
