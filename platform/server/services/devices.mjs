// Device enrollment, approval lifecycle, signed-request authentication, and telemetry ingestion.
// A device is trusted only when it is enrolled, approved, owned by an active employee, and signs its requests.

import { randomUUID } from "node:crypto";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, forbidden, notFound } from "../errors.mjs";
import { deviceSigningString, parseDevicePublicKey, randomToken, sha256Hex, verifyEcdsaP256 } from "../crypto.mjs";
import { ISO_DATE, array, integer, object, oneOf, str } from "../validate.mjs";

export const toDevice = (r) => r && {
  id: r.id, employeeId: r.employee_id, serial: r.serial, hostname: r.hostname, osName: r.os_name, osVersion: r.os_version,
  tpmPresent: Boolean(r.tpm_present), manufacturer: r.manufacturer, model: r.model, status: r.status, ring: r.ring,
  agentVersion: r.agent_version, lastSeenAt: r.last_seen_at, lastSyncAt: r.last_sync_at, enrolledAt: r.enrolled_at,
  decidedBy: r.decided_by, decidedAt: r.decided_at,
};

const DEVICE_ACTIONS = {
  approve: { from: ["pending_approval", "suspended"], to: "approved" },
  reject: { from: ["pending_approval"], to: "rejected" },
  suspend: { from: ["approved"], to: "suspended" },
  revoke: { from: ["pending_approval", "approved", "suspended"], to: "revoked" },
};
// Pending devices get 409 device_pending_approval; revoked, suspended and rejected devices get 403. The messages for
// revoked/suspended devices contain "revoked" or "disabled", which the Windows agent uses to tell the two apart.
const NOT_TRUSTED = {
  pending_approval: { status: 409, code: "DEVICE_PENDING_APPROVAL", message: "Device enrollment is pending approval" },
  rejected: { status: 403, code: "DEVICE_REJECTED", message: "Device enrollment was rejected (device access disabled)" },
  revoked: { status: 403, code: "DEVICE_REVOKED", message: "Device has been revoked" },
  suspended: { status: 403, code: "DEVICE_SUSPENDED", message: "Device is suspended (device access disabled)" },
};
const FAIL_STATUSES = new Set(["fail", "failed", "noncompliant", "non_compliant", "error"]);

export function createDeviceService({ db, audit, config, signingKey, policyRevision, onReport, onEvents, now = () => new Date() }) {
  const ts = () => now().toISOString();
  const windowMs = config.timestampWindowSeconds * 1000;

  // ----- enrollment tokens
  function createEnrollmentToken(body, actor) {
    object(body);
    const employeeId = str(body, "employeeId");
    const minutes = integer(body, "expiresInMinutes", { required: false, min: 1, max: 7 * 24 * 60 }) ?? 60;
    const emp = one(db, "SELECT * FROM employees WHERE id = ?", employeeId);
    if (!emp) throw notFound("Employee");
    if (emp.status !== "active") throw conflict("Enrollment tokens can only be issued to active employees", "EMPLOYEE_NOT_ACTIVE");
    const token = randomToken(32);
    const id = randomUUID();
    const expiresAt = new Date(now().getTime() + minutes * 60_000).toISOString();
    run(db, "INSERT INTO enrollment_tokens(id, token_hash, employee_id, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?)", id, sha256Hex(token), employeeId, expiresAt, actor.actorId ?? "unknown", ts());
    audit.append({ ...actor, action: "enrollment_token.create", targetType: "employee", targetId: employeeId, detail: { tokenId: id, expiresAt } });
    return { id, token, employeeId, expiresAt };
  }

  // ----- enrollment (unauthenticated except for the one-time token)
  function enroll(body, ctx) {
    object(body);
    const token = str(body, "enrollmentToken", { max: 200 });
    const publicKeyPem = parseDevicePublicKey(str(body, "publicKeyPem", { max: 4000 }));
    if (!publicKeyPem) throw new ApiError(400, "VALIDATION_ERROR", "publicKeyPem: must be an ECDSA P-256 SPKI public key");
    const hw = object(body.hardware, "hardware");
    const serial = str(hw, "serial", { max: 128 });
    const hostname = str(hw, "hostname", { max: 255 });
    const fields = {
      osName: str(hw, "osName", { required: false, max: 120 }), osVersion: str(hw, "osVersion", { required: false, max: 120 }),
      manufacturer: str(hw, "manufacturer", { required: false, max: 120 }), model: str(hw, "model", { required: false, max: 120 }),
    };
    const tpm = hw.tpmPresent === true ? 1 : 0;
    const agentVersion = str(body, "agentVersion", { required: false, max: 64 });
    const invalid = () => new ApiError(401, "INVALID_ENROLLMENT_TOKEN", "Enrollment token is invalid, expired or already used");

    const deviceId = randomUUID();
    let employeeId;
    try {
      tx(db, () => {
        const tok = one(db, "SELECT * FROM enrollment_tokens WHERE token_hash = ?", sha256Hex(token));
        if (!tok) throw invalid();
        // Atomic one-time consumption: only one request can flip used_at from NULL.
        const consumed = run(db, "UPDATE enrollment_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?", ts(), tok.id, ts());
        if (consumed.changes !== 1) throw invalid();
        const emp = one(db, "SELECT * FROM employees WHERE id = ?", tok.employee_id);
        if (!emp || emp.status !== "active") throw new ApiError(403, "EMPLOYEE_NOT_ACTIVE", "The employee for this enrollment token is not active");
        if (one(db, "SELECT 1 FROM devices WHERE serial = ? AND status IN ('pending_approval','approved','suspended')", serial)) throw conflict("A device with this serial is already enrolled", "DEVICE_ALREADY_ENROLLED");
        employeeId = emp.id;
        run(db, "INSERT INTO devices(id, employee_id, serial, hostname, os_name, os_version, tpm_present, manufacturer, model, public_key_pem, status, agent_version, enrolled_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'pending_approval', ?,?,?,?)",
          deviceId, emp.id, serial, hostname, fields.osName, fields.osVersion, tpm, fields.manufacturer, fields.model, publicKeyPem, agentVersion, ts(), ts(), ts());
        run(db, "UPDATE enrollment_tokens SET used_by_device = ? WHERE id = ?", deviceId, tok.id);
      });
    } catch (err) {
      if (err instanceof ApiError) {
        audit.append({ actorType: "anonymous", action: "device.enroll.rejected", detail: { code: err.code, serial }, ip: ctx.ip, requestId: ctx.requestId });
        throw err;
      }
      throw err;
    }
    audit.append({ actorType: "device", actorId: deviceId, action: "device.enroll", targetType: "device", targetId: deviceId, detail: { employeeId, serial, hostname }, ip: ctx.ip, requestId: ctx.requestId });
    return { deviceId, status: "pending_approval", serverSigningPublicKeyPem: signingKey.publicKeyPem };
  }

  // ----- admin lifecycle
  function getRow(id) {
    const r = one(db, "SELECT * FROM devices WHERE id = ?", id);
    if (!r) throw notFound("Device");
    return r;
  }

  function act(id, verb, actor, reason) {
    const rule = DEVICE_ACTIONS[verb];
    const cur = getRow(id);
    if (!rule.from.includes(cur.status)) throw conflict(`Cannot ${verb} a device whose status is ${cur.status}`, "INVALID_DEVICE_TRANSITION");
    run(db, "UPDATE devices SET status = ?, decided_by = ?, decided_at = ?, updated_at = ? WHERE id = ?", rule.to, actor.actorId, ts(), ts(), id);
    audit.append({ ...actor, action: `device.${verb}`, targetType: "device", targetId: id, detail: { from: cur.status, to: rule.to, reason: reason ?? null } });
    return toDevice(getRow(id));
  }

  const OS_LIKE = { windows: ["%windows%"], macos: ["%mac%", "%darwin%"], linux: ["%linux%", "%ubuntu%", "%debian%", "%fedora%"] }; // as targeting.mjs platformOf
  const OWNER = "(SELECT display_name FROM employees WHERE id = devices.employee_id)";
  function list({ status, employeeId, compliance, os, q, limit = 100, offset = 0 } = {}) {
    const where = [];
    const params = [];
    if (status) { where.push("status = ?"); params.push(status); }
    if (employeeId) { where.push("employee_id = ?"); params.push(employeeId); }
    if (compliance) { where.push("COALESCE((SELECT overall FROM compliance c WHERE c.device_id = devices.id ORDER BY c.id DESC LIMIT 1), 'unknown') = ?"); params.push(compliance); }
    if (os) {
      if (!Object.hasOwn(OS_LIKE, os)) throw new ApiError(400, "VALIDATION_ERROR", `os must be one of ${Object.keys(OS_LIKE).join(", ")}`);
      where.push(`(${OS_LIKE[os].map(() => "os_name LIKE ?").join(" OR ")})`); params.push(...OS_LIKE[os]);
    }
    if (q) { where.push(`(hostname LIKE ? OR serial LIKE ? OR ${OWNER} LIKE ?)`); params.push(`%${q}%`, `%${q}%`, `%${q}%`); }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    return { total: one(db, `SELECT COUNT(*) AS n FROM devices ${clause}`, ...params).n, items: all(db, `SELECT devices.*, ${OWNER} AS owner_name FROM devices ${clause} ORDER BY enrolled_at DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map((r) => ({ ...toDevice(r), employeeName: r.owner_name, health: health(r) })) };
  }

  function detail(id) {
    const r = getRow(id);
    const inv = one(db, "SELECT * FROM inventory WHERE device_id = ? ORDER BY id DESC LIMIT 1", id);
    const comp = one(db, "SELECT * FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", id);
    return {
      ...toDevice(r), employeeName: one(db, "SELECT display_name AS n FROM employees WHERE id = ?", r.employee_id)?.n ?? null, health: health(r),
      inventory: inv && { reportedAt: inv.reported_at, installedApps: JSON.parse(inv.installed_apps) },
      compliance: comp && { reportedAt: comp.reported_at, overall: comp.overall, checks: JSON.parse(comp.checks) },
      installStatus: all(db, "SELECT package_id AS packageId, version, status, detail, reported_at AS reportedAt FROM install_status WHERE device_id = ? ORDER BY reported_at DESC LIMIT 50", id),
      recentEvents: all(db, "SELECT id, type, severity, occurred_at AS occurredAt, data FROM events WHERE device_id = ? ORDER BY id DESC LIMIT 20", id).map((e) => ({ ...e, data: JSON.parse(e.data) })),
    };
  }

  function update(id, body, actor) {
    getRow(id);
    object(body);
    const ring = oneOf(body, "ring", ["auto", "pilot", "broad", "all"], { required: false });
    if (ring) run(db, "UPDATE devices SET ring = ?, updated_at = ? WHERE id = ?", ring, ts(), id);
    audit.append({ ...actor, action: "device.update", targetType: "device", targetId: id, detail: { ring } });
    return toDevice(getRow(id));
  }

  // Last check-in, sync status and compliance for a device row.
  function health(r) {
    const ageMs = r.last_seen_at ? now().getTime() - Date.parse(r.last_seen_at) : null;
    const comp = one(db, "SELECT overall FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", r.id);
    const rev = policyRevision();
    return {
      lastCheckIn: r.last_seen_at,
      connectivity: ageMs === null ? "never_seen" : ageMs <= 15 * 60_000 ? "online" : ageMs <= 24 * 3600_000 ? "stale" : "offline",
      syncStatus: r.last_policy_version === null ? "never_synced" : r.last_policy_version === rev ? "in_sync" : "out_of_date",
      compliance: comp?.overall ?? "unknown",
    };
  }

  // ----- signed request authentication
  // req: { method, path, headers (lower-case), rawBody: Buffer }
  function authenticate(req, { allowAnyStatus = false } = {}) {
    const h = req.headers;
    const id = h["x-device-id"], timestamp = h["x-timestamp"], nonce = h["x-nonce"], signature = h["x-signature"];
    if (!id || !timestamp || !nonce || !signature) throw new ApiError(401, "DEVICE_AUTH_REQUIRED", "Signed device request headers are required (X-Device-Id, X-Timestamp, X-Nonce, X-Signature)");
    const device = one(db, "SELECT * FROM devices WHERE id = ?", id);
    if (!device) throw new ApiError(401, "DEVICE_AUTH_INVALID", "Device authentication failed");
    const at = ISO_DATE.test(timestamp) ? Date.parse(timestamp) : NaN;
    if (!Number.isFinite(at) || Math.abs(now().getTime() - at) > windowMs) throw new ApiError(401, "TIMESTAMP_OUT_OF_WINDOW", "Request timestamp is outside the accepted window");
    if (nonce.length < 8 || nonce.length > 128) throw new ApiError(401, "DEVICE_AUTH_INVALID", "Nonce must be 8-128 characters");
    const message = deviceSigningString({ method: req.method, path: req.path, timestamp, nonce, body: req.rawBody });
    if (!verifyEcdsaP256(device.public_key_pem, message, signature)) {
      audit.append({ actorType: "device", actorId: id, action: "device.auth.bad_signature", targetType: "device", targetId: id, detail: { path: req.path }, ip: req.ip, requestId: req.requestId });
      throw new ApiError(401, "INVALID_SIGNATURE", "Request signature is invalid");
    }
    try {
      run(db, "INSERT INTO device_nonces(device_id, nonce, seen_at) VALUES (?,?,?)", id, nonce, ts());
    } catch {
      audit.append({ actorType: "device", actorId: id, action: "device.auth.nonce_replay", targetType: "device", targetId: id, detail: { path: req.path }, ip: req.ip, requestId: req.requestId });
      throw new ApiError(401, "NONCE_REPLAY", "Nonce has already been used");
    }
    if (Math.random() < 0.02) run(db, "DELETE FROM device_nonces WHERE seen_at < ?", new Date(now().getTime() - 2 * windowMs).toISOString());
    if (!allowAnyStatus) {
      if (device.status !== "approved") { const n = NOT_TRUSTED[device.status]; throw new ApiError(n.status, n.code, n.message); }
      if (device.employee_id) {
        const emp = one(db, "SELECT status FROM employees WHERE id = ?", device.employee_id);
        if (!emp || emp.status !== "active") throw forbidden("The device's employee is not active", "EMPLOYEE_NOT_ACTIVE");
      }
    }
    run(db, "UPDATE devices SET last_seen_at = ? WHERE id = ?", ts(), id);
    return device;
  }

  // ----- telemetry ingestion
  function ingestReport(device, body) {
    object(body);
    const inventory = object(body.inventory ?? {}, "inventory");
    const apps = array(inventory, "installedApps", { required: false, max: 5000 }) ?? [];
    const cleanApps = apps.map((a, i) => {
      object(a, `inventory.installedApps[${i}]`);
      return { name: str(a, "name", { max: 300 }), version: str(a, "version", { required: false, max: 120 }) ?? null, publisher: str(a, "publisher", { required: false, max: 300 }) ?? null, source: str(a, "source", { required: false, max: 60 }) ?? null };
    });
    const compliance = object(body.compliance ?? {}, "compliance");
    const checks = (array(compliance, "checks", { required: false, max: 500 }) ?? []).map((c, i) => {
      object(c, `compliance.checks[${i}]`);
      return { id: str(c, "id", { max: 120 }), status: str(c, "status", { max: 32 }).toLowerCase(), detail: str(c, "detail", { required: false, max: 2000 }) ?? null };
    });
    const agentVersion = str(body, "agentVersion", { required: false, max: 64 });
    const overall = checks.length === 0 ? "unknown" : checks.some((c) => FAIL_STATUSES.has(c.status)) ? "non_compliant" : "compliant";
    tx(db, () => {
      run(db, "INSERT INTO inventory(device_id, reported_at, agent_version, installed_apps) VALUES (?,?,?,?)", device.id, ts(), agentVersion, JSON.stringify(cleanApps));
      run(db, "INSERT INTO compliance(device_id, reported_at, overall, checks) VALUES (?,?,?,?)", device.id, ts(), overall, JSON.stringify(checks));
      run(db, "DELETE FROM inventory WHERE device_id = ? AND id NOT IN (SELECT id FROM inventory WHERE device_id = ? ORDER BY id DESC LIMIT 10)", device.id, device.id);
      run(db, "DELETE FROM compliance WHERE device_id = ? AND id NOT IN (SELECT id FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 50)", device.id, device.id);
      run(db, "UPDATE devices SET last_sync_at = ?, agent_version = COALESCE(?, agent_version), updated_at = ? WHERE id = ?", ts(), agentVersion, ts(), device.id);
    });
    onReport?.(device, overall);
    return { accepted: true, apps: cleanApps.length, checks: checks.length, compliance: overall };
  }

  function ingestEvents(device, body) {
    object(body);
    const events = array(body, "events", { max: 500 });
    const rows = events.map((e, i) => {
      object(e, `events[${i}]`);
      const data = e.data === undefined ? {} : object(e.data, `events[${i}].data`);
      const text = JSON.stringify(data);
      if (text.length > 16 * 1024) throw new ApiError(400, "VALIDATION_ERROR", `events[${i}].data: exceeds 16 KiB`);
      return { type: str(e, "type", { max: 100 }), severity: oneOf(e, "severity", ["info", "warning", "error", "critical"]), occurredAt: str(e, "occurredAt", { pattern: ISO_DATE, max: 40 }), data: text };
    });
    tx(db, () => {
      for (const r of rows) run(db, "INSERT INTO events(device_id, type, severity, occurred_at, received_at, data) VALUES (?,?,?,?,?,?)", device.id, r.type, r.severity, r.occurredAt, ts(), r.data);
    });
    onEvents?.(device, rows);
    // Opt-in containment (AUTO_SUSPEND_ON_TAMPER=true): a critical tamper event from the agent suspends the device.
    // An administrator reviews and reactivates or revokes it; suspension blocks policy, packages and portal installs.
    const tamper = rows.find((r) => r.type.startsWith("tamper.") && r.severity === "critical");
    let suspended = false;
    if (tamper && config.autoSuspendOnTamper && device.status === "approved") {
      run(db, "UPDATE devices SET status = 'suspended', decided_by = 'system', decided_at = ?, updated_at = ? WHERE id = ? AND status = 'approved'", ts(), ts(), device.id);
      audit.append({ actorType: "system", actorId: "tamper-containment", action: "device.suspend", targetType: "device", targetId: device.id, detail: { from: "approved", to: "suspended", reason: `auto: ${tamper.type}` } });
      suspended = true;
    }
    return { accepted: rows.length, ...(suspended ? { deviceSuspended: true } : {}) };
  }

  function listEvents({ deviceId, severity, minSeverity, type, q, limit = 100, offset = 0 } = {}) {
    const where = [];
    const params = [];
    if (deviceId) { where.push("device_id = ?"); params.push(deviceId); }
    if (severity) { where.push("severity = ?"); params.push(severity); }
    if (type) { where.push("type = ?"); params.push(type); }
    if (minSeverity === "warning") where.push("severity IN ('warning','error','critical')");
    if (q) { where.push("(type LIKE ? OR data LIKE ?)"); params.push(`%${q}%`, `%${q}%`); }
    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    return { total: one(db, `SELECT COUNT(*) AS n FROM events ${clause}`, ...params).n, items: all(db, `SELECT id, device_id AS deviceId, (SELECT hostname FROM devices WHERE devices.id = events.device_id) AS hostname, type, severity, occurred_at AS occurredAt, received_at AS receivedAt, data FROM events ${clause} ORDER BY id DESC LIMIT ? OFFSET ?`, ...params, limit, offset).map((e) => ({ ...e, data: JSON.parse(e.data) })) };
  }

  return { createEnrollmentToken, enroll, approve: (id, a, r) => act(id, "approve", a, r), reject: (id, a, r) => act(id, "reject", a, r), revoke: (id, a, r) => act(id, "revoke", a, r), suspend: (id, a, r) => act(id, "suspend", a, r), list, detail, update, getRow, health, authenticate, ingestReport, ingestEvents, listEvents };
}
