// Fleet monitoring summaries and operational status.

import { all, one, schemaVersion } from "../db.mjs";
import { configSummary } from "../config.mjs";
import { coreStatus } from "../core-adapter.mjs";

export function createMonitoringService({ db, audit, config, devices, keycloak, asaa, startedAt }) {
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
      pendingIdentityActions: one(db, "SELECT COUNT(*) AS n FROM idp_actions WHERE status <> 'done'").n,
    };
  }

  function nonCompliantDevices() {
    return all(db, "SELECT d.id, d.hostname, d.employee_id AS employeeId, c.reported_at AS reportedAt, c.checks FROM devices d JOIN compliance c ON c.id = (SELECT MAX(id) FROM compliance WHERE device_id = d.id) WHERE d.status = 'approved' AND c.overall = 'non_compliant' ORDER BY c.reported_at DESC")
      .map((r) => ({ ...r, failedChecks: JSON.parse(r.checks).filter((c) => !["pass", "passed", "ok", "compliant"].includes(c.status)), checks: undefined }));
  }

  // Detailed operational status for administrators. Reports booleans, never configuration values.
  function operationalStatus() {
    let dbOk = true;
    try { one(db, "SELECT 1"); } catch { dbOk = false; }
    const chain = audit.verify();
    return {
      status: dbOk && chain.ok ? "ok" : "degraded",
      startedAt,
      uptimeSeconds: Math.round((Date.now() - Date.parse(startedAt)) / 1000),
      database: { ok: dbOk, schemaVersion: schemaVersion(db) },
      auditChain: chain,
      integrations: { ...configSummary(config), keycloakAdminActive: keycloak.configured, asaa: asaa.configured ? "enabled" : "disabled (NOT_YET_AVAILABLE)" },
      core: coreStatus(),
    };
  }

  return { fleetSummary, nonCompliantDevices, operationalStatus };
}
