// Application catalog, package storage and verification, assignments, install status, the employee portal
// catalog, and agent update releases with staged rollout. Hashing, manifests, signatures and rollout state
// machines come from platform/core (core-adapter.mjs). Nothing is offered unless hash and signature verify.

import { randomUUID, createHash } from "node:crypto";
import { createReadStream, createWriteStream, existsSync, mkdirSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { all, one, run, tx } from "../db.mjs";
import { ApiError, conflict, forbidden, notFound } from "../errors.mjs";
import * as core from "../core-adapter.mjs";
import { SEMVER, SHA256_HEX, array, bool, integer, object, oneOf, str } from "../validate.mjs";
import { PLATFORMS, TARGET_NAME, matches, subjectFor } from "./targeting.mjs";

const TARGETS = ["all", "employee", "department", "role", "device", "os"];
const LIFECYCLE = { draft: ["published", "retired"], published: ["deprecated", "retired"], deprecated: ["published", "retired"], retired: [] };
const json = (v) => JSON.stringify(v);

export function createPackageService({ db, audit, config, signingKey, now = () => new Date() }) {
  // Server key roll-over: a stored manifest signed by the root key (before the new key activated) stays valid; it is re-signed once with
  // the active key so devices, which trust the new key after the roll-over, can verify it. Anything else is invalid.
  function manifestValid(table, id, manifest, signature) {
    if (core.verifyManifest({ manifest, signature }, signingKey.publicKey).valid) return { valid: true, signature };
    const first = core.verifyManifest({ manifest, signature }, signingKey.publicKey);
    for (const k of signingKey.verificationKeys?.() ?? []) {
      if (core.verifyManifest({ manifest, signature }, k).valid) {
        const signed = core.signManifest(manifest, signingKey.privateKey);
        run(db, `UPDATE ${table} SET signature = ? WHERE id = ?`, signed.signature, id);
        return { valid: true, signature: signed.signature };
      }
    }
    return { valid: false, reason: first.reason };
  }
  const ts = () => now().toISOString();
  mkdirSync(config.packageStoreDir, { recursive: true });
  const filePath = (storageName) => join(config.packageStoreDir, storageName);

  // ----- applications
  const toApp = (r) => r && { id: r.id, name: r.name, publisher: r.publisher, description: r.description, category: r.category, lifecycle: r.lifecycle, availability: r.availability ? JSON.parse(r.availability) : null, createdAt: r.created_at, updatedAt: r.updated_at };
  const applications = {
    list: () => all(db, "SELECT * FROM applications WHERE deleted_at IS NULL ORDER BY name").map((a) => ({ ...toApp(a), versions: all(db, "SELECT version, release_notes AS releaseNotes, created_at AS createdAt FROM app_versions WHERE application_id = ? ORDER BY created_at DESC", a.id) })),
    get(id) {
      const r = one(db, "SELECT * FROM applications WHERE id = ? AND deleted_at IS NULL", id);
      if (!r) throw notFound("Application");
      return { ...toApp(r), versions: all(db, "SELECT id, version, release_notes AS releaseNotes, created_at AS createdAt FROM app_versions WHERE application_id = ? ORDER BY created_at DESC", id) };
    },
    create(body, actor) {
      object(body);
      const name = str(body, "name", { max: 200 });
      if (one(db, "SELECT 1 FROM applications WHERE name = ?", name)) throw conflict("An application with this name already exists");
      const id = randomUUID();
      // Default "published" keeps existing clients working; the admin console creates drafts explicitly.
      const lifecycle = oneOf(body, "lifecycle", ["draft", "published"], { required: false }) ?? "published";
      run(db, "INSERT INTO applications(id, name, publisher, description, category, lifecycle, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)", id, name, str(body, "publisher", { required: false, max: 200 }), str(body, "description", { required: false, max: 2000 }), str(body, "category", { required: false, max: 100 }), lifecycle, actor.actorId, ts(), ts());
      audit.append({ ...actor, action: "application.create", targetType: "application", targetId: id, detail: { name } });
      return applications.get(id);
    },
    update(id, body, actor) {
      const cur = applications.get(id);
      object(body);
      const name = str(body, "name", { required: false, max: 200 }) ?? cur.name;
      if (one(db, "SELECT 1 FROM applications WHERE name = ? AND id <> ?", name, id)) throw conflict("An application with this name already exists");
      run(db, "UPDATE applications SET name = ?, publisher = ?, description = ?, category = ?, updated_at = ? WHERE id = ?", name, str(body, "publisher", { required: false, max: 200 }) ?? cur.publisher, str(body, "description", { required: false, max: 2000 }) ?? cur.description, str(body, "category", { required: false, max: 100 }) ?? cur.category, ts(), id);
      audit.append({ ...actor, action: "application.update", targetType: "application", targetId: id });
      return applications.get(id);
    },
    // draft -> published | retired; published -> deprecated | retired; deprecated -> published | retired. Publishing needs a version.
    setLifecycle(id, body, actor) {
      const cur = applications.get(id);
      object(body);
      const to = oneOf(body, "lifecycle", Object.keys(LIFECYCLE));
      if (!LIFECYCLE[cur.lifecycle].includes(to)) throw conflict(`Cannot move an application from ${cur.lifecycle} to ${to}`, "INVALID_LIFECYCLE_TRANSITION");
      if (to === "published" && cur.versions.length === 0) throw conflict("Add at least one version before publishing", "NO_VERSIONS");
      run(db, "UPDATE applications SET lifecycle = ?, updated_at = ? WHERE id = ?", to, ts(), id);
      audit.append({ ...actor, action: "application.lifecycle", targetType: "application", targetId: id, detail: { from: cur.lifecycle, to } });
      return applications.get(id);
    },
    // Availability rules narrow who is offered the application's packages. all=true (or no departments) means no department
    // restriction; platforms (windows, macos, linux), when non-empty, must include the device's platform. null clears the rules.
    setAvailability(id, body, actor) {
      applications.get(id);
      object(body);
      const departments = array(body, "departments", { required: false, max: 500 }) ?? [];
      for (const d of departments) if (typeof d !== "string" || !one(db, "SELECT 1 FROM departments WHERE id = ?", d)) throw notFound("Department");
      const platforms = array(body, "platforms", { required: false, max: 3 }) ?? [];
      for (const pl of platforms) if (!PLATFORMS.includes(pl)) throw new ApiError(422, "INVALID_PLATFORM", `platform must be one of ${PLATFORMS.join(", ")}`);
      const rules = { all: bool(body, "all") ?? false, departments: [...new Set(departments)], platforms: [...new Set(platforms)] };
      run(db, "UPDATE applications SET availability = ?, updated_at = ? WHERE id = ?", json(rules), ts(), id);
      audit.append({ ...actor, action: "application.availability", targetType: "application", targetId: id, detail: rules });
      return applications.get(id);
    },
    // Soft delete: refused while any package of the application is assigned. Packages and history stay for audit.
    remove(id, actor) {
      const cur = applications.get(id);
      const n = one(db, "SELECT COUNT(*) AS n FROM package_assignments a JOIN packages p ON p.id = a.package_id JOIN app_versions v ON v.id = p.app_version_id WHERE v.application_id = ?", id).n;
      if (n > 0) throw conflict(`Application is still assigned (${n} assignment(s)); remove the assignments first`, "APPLICATION_ASSIGNED");
      run(db, "UPDATE applications SET deleted_at = ?, updated_at = ? WHERE id = ?", ts(), ts(), id);
      audit.append({ ...actor, action: "application.delete", targetType: "application", targetId: id, detail: { name: cur.name } });
    },
    addVersion(id, body, actor) {
      applications.get(id);
      object(body);
      const version = str(body, "version", { max: 64, pattern: /^\d+(\.\d+)*$/ });
      if (one(db, "SELECT 1 FROM app_versions WHERE application_id = ? AND version = ?", id, version)) throw conflict("Version already exists");
      const vid = randomUUID();
      run(db, "INSERT INTO app_versions(id, application_id, version, release_notes, created_at) VALUES (?,?,?,?,?)", vid, id, version, str(body, "releaseNotes", { required: false, max: 4000 }), ts());
      audit.append({ ...actor, action: "application.version.add", targetType: "application", targetId: id, detail: { version } });
      return { id: vid, applicationId: id, version };
    },
  };

  // ----- artifact streaming with hash and size enforcement
  async function receiveArtifact(stream, { declaredSha256, declaredSize }) {
    mkdirSync(config.packageStoreDir, { recursive: true });
    const tmp = filePath(`.upload-${randomUUID()}`);
    const hash = createHash("sha256");
    let size = 0;
    const limit = Math.min(config.maxArtifactBytes, declaredSize);
    const meter = new Transform({
      transform(chunk, _enc, cb) {
        size += chunk.length;
        if (size > limit) return cb(new ApiError(413, "PAYLOAD_TOO_LARGE", "Artifact is larger than the declared size or the configured maximum"));
        hash.update(chunk);
        cb(null, chunk);
      },
    });
    try {
      await pipeline(stream, meter, createWriteStream(tmp, { mode: 0o600 }));
    } catch (err) {
      rmSync(tmp, { force: true });
      throw err;
    }
    const sha256 = hash.digest("hex");
    return { tmp, sha256, size, ok: sha256 === declaredSha256 && size === declaredSize };
  }

  // ----- packages
  const toPackage = (r) => r && {
    id: r.id, applicationId: r.application_id, application: r.app_name, version: r.version, file: r.filename, installerType: r.installer_type,
    declaredSha256: r.declared_sha256, declaredSize: r.declared_size, sha256: r.sha256, size: r.size, status: r.revoked_at ? "revoked" : r.status, statusDetail: r.revoked_at ? r.revoked_reason : r.status_detail, revokedAt: r.revoked_at ?? null,
    detection: JSON.parse(r.detection), silentInstallArgs: JSON.parse(r.silent_install_args), silentUninstallArgs: JSON.parse(r.silent_uninstall_args),
    expectedPublisher: r.expected_publisher, createdAt: r.created_at, updatedAt: r.updated_at,
  };
  const PKG_SELECT = "SELECT p.*, v.version, v.application_id, a.name AS app_name, a.publisher AS app_publisher, a.category AS app_category, a.description AS app_description, a.lifecycle AS app_lifecycle, a.availability AS app_availability, a.deleted_at AS app_deleted_at FROM packages p JOIN app_versions v ON v.id = p.app_version_id JOIN applications a ON a.id = v.application_id";
  const pkgRow = (id) => {
    const r = one(db, `${PKG_SELECT} WHERE p.id = ?`, id);
    if (!r) throw notFound("Package");
    return r;
  };

  const packages = {
    list: ({ applicationId, status } = {}) => {
      const where = ["a.deleted_at IS NULL"];
      const params = [];
      if (applicationId) { where.push("v.application_id = ?"); params.push(applicationId); }
      if (status === "revoked") where.push("p.revoked_at IS NOT NULL");
      else if (status) { where.push("p.status = ? AND p.revoked_at IS NULL"); params.push(status); }
      return all(db, `${PKG_SELECT} ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY p.created_at DESC`, ...params).map((r) => ({ ...toPackage(r), assignments: packages.assignments.list(r.id), installSummary: installSummary(r.id) }));
    },
    get: (id) => ({ ...toPackage(pkgRow(id)), assignments: packages.assignments.list(id), installSummary: installSummary(id), rollout: rollouts.get(id, { optional: true }) }),
    create(body, actor) {
      object(body);
      const app = applications.get(str(body, "applicationId"));
      const version = str(body, "version", { max: 64, pattern: /^\d+(\.\d+)*$/ });
      const sha256 = str(body, "sha256", { pattern: SHA256_HEX, max: 64 }).toLowerCase();
      const meta = { name: app.name, version, file: str(body, "file", { max: 255, pattern: /^[A-Za-z0-9._ -]+$/ }), size: integer(body, "size", { min: 1 }), sha256, installerType: str(body, "installerType", { max: 16 }), detection: body.detection };
      for (const k of ["silentInstallArgs", "silentUninstallArgs", "expectedPublisher"]) if (body[k] !== undefined) meta[k] = body[k];
      const ing = core.ingestPackage(meta);
      if (!ing.valid) throw new ApiError(422, "INVALID_PACKAGE", "Package metadata failed validation", ing.errors);
      if (meta.size > config.maxArtifactBytes) throw new ApiError(413, "PAYLOAD_TOO_LARGE", "Declared size exceeds the configured maximum");
      const id = randomUUID();
      tx(db, () => {
        let ver = one(db, "SELECT id FROM app_versions WHERE application_id = ? AND version = ?", app.id, version);
        if (!ver) {
          ver = { id: randomUUID() };
          run(db, "INSERT INTO app_versions(id, application_id, version, created_at) VALUES (?,?,?,?)", ver.id, app.id, version, ts());
        }
        if (one(db, "SELECT 1 FROM packages WHERE app_version_id = ? AND status <> 'rejected'", ver.id)) throw conflict("A package for this application version already exists");
        run(db, "INSERT INTO packages(id, app_version_id, filename, installer_type, declared_sha256, declared_size, detection, silent_install_args, silent_uninstall_args, expected_publisher, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
          id, ver.id, meta.file, meta.installerType, sha256, meta.size, json(meta.detection), json(meta.silentInstallArgs ?? []), json(meta.silentUninstallArgs ?? []), meta.expectedPublisher ?? null, actor.actorId, ts(), ts());
      });
      audit.append({ ...actor, action: "package.create", targetType: "package", targetId: id, detail: { application: app.name, version, sha256 } });
      return toPackage(pkgRow(id));
    },
    // Withdraws a package: it leaves every catalog and assigned list and its download is refused. Assignments are kept for history.
    revoke(id, body, actor) {
      const row = pkgRow(id);
      if (row.revoked_at) throw conflict("Package is already revoked", "PACKAGE_ALREADY_REVOKED");
      const reason = str(object(body ?? {}), "reason", { max: 500 });
      run(db, "UPDATE packages SET revoked_at = ?, revoked_reason = ?, updated_at = ? WHERE id = ?", ts(), reason, ts(), id);
      audit.append({ ...actor, action: "package.revoke", targetType: "package", targetId: id, detail: { reason } });
      return toPackage(pkgRow(id));
    },
    // Streams the artifact to controlled storage, checks size and sha256 against the declared values, then signs the manifest.
    async upload(id, stream, actor) {
      const row = pkgRow(id);
      if (row.status === "verified") throw conflict("Package artifact is already verified; create a new version instead", "PACKAGE_ALREADY_VERIFIED");
      let received;
      try {
        received = await receiveArtifact(stream, { declaredSha256: row.declared_sha256, declaredSize: row.declared_size });
      } catch (err) {
        audit.append({ ...actor, action: "package.upload.failed", targetType: "package", targetId: id, detail: { code: err.code ?? "ERROR" } });
        throw err;
      }
      if (!received.ok) {
        rmSync(received.tmp, { force: true });
        const detail = received.sha256 !== row.declared_sha256 ? "sha256 mismatch" : "size mismatch";
        run(db, "UPDATE packages SET status = 'rejected', status_detail = ?, updated_at = ? WHERE id = ?", detail, ts(), id);
        audit.append({ ...actor, action: "package.rejected", targetType: "package", targetId: id, detail: { reason: detail, declared: row.declared_sha256, actual: received.sha256 } });
        throw new ApiError(422, "HASH_MISMATCH", `Artifact ${detail}; the package was refused`);
      }
      const storageName = `${id}-${received.sha256}.bin`;
      renameSync(received.tmp, filePath(storageName));
      const record = { id, name: row.app_name, version: row.version, file: row.filename, size: received.size, sha256: received.sha256, installerType: row.installer_type, expectedPublisher: row.expected_publisher ?? undefined, detection: JSON.parse(row.detection) };
      const manifest = core.buildManifest(record, now());
      const signed = core.signManifest(manifest, signingKey.privateKey);
      run(db, "UPDATE packages SET sha256 = ?, size = ?, manifest = ?, signature = ?, storage_name = ?, status = 'verified', status_detail = NULL, updated_at = ? WHERE id = ?", received.sha256, received.size, json(manifest), signed.signature, storageName, ts(), id);
      audit.append({ ...actor, action: "package.verified", targetType: "package", targetId: id, detail: { sha256: received.sha256, size: received.size } });
      return toPackage(pkgRow(id));
    },
    // Full re-verification before anything is handed to a device: manifest signature, then the stored bytes.
    async verifyStored(id) {
      const row = pkgRow(id);
      const fail = (reason) => {
        audit.append({ actorType: "system", action: "package.integrity_failure", targetType: "package", targetId: id, detail: { reason } });
        return new ApiError(409, "PACKAGE_INTEGRITY_FAILED", `Package refused: ${reason}`);
      };
      if (row.revoked_at) throw fail("package has been revoked");
      if (row.status !== "verified" || !row.manifest || !row.signature || !row.storage_name) throw fail("package is not verified");
      const manifest = JSON.parse(row.manifest);
      const m = manifestValid("packages", row.id, manifest, row.signature);
      if (!m.valid) throw fail(`manifest ${m.reason}`);
      if (manifest.sha256 !== row.sha256 || manifest.packageId !== row.id) throw fail("manifest does not match the stored record");
      const path = filePath(row.storage_name);
      if (!existsSync(path)) throw fail("artifact file is missing");
      const a = await core.verifyArtifact(createReadStream(path), manifest);
      if (!a.valid) throw fail(`artifact ${a.reason}`);
      return { row, manifest, path };
    },
    assignments: {
      list: (packageId) => all(db, `SELECT id, package_id AS packageId, target_type AS targetType, target_id AS targetId, ${TARGET_NAME}, required, source, created_at AS createdAt FROM package_assignments WHERE package_id = ? ORDER BY created_at`, packageId).map((a) => ({ ...a, required: Boolean(a.required) })),
      create(packageId, body, actor) {
        pkgRow(packageId);
        object(body);
        const targetType = oneOf(body, "targetType", TARGETS);
        const targetId = targetType === "all" ? "*" : str(body, "targetId", { max: 200 });
        if (targetType === "os" && !PLATFORMS.includes(targetId)) throw new ApiError(422, "INVALID_TARGET", `os target must be one of ${PLATFORMS.join(", ")}`);
        const table = { employee: "employees", department: "departments", device: "devices" }[targetType];
        if (table && !one(db, `SELECT 1 FROM ${table} WHERE id = ?`, targetId)) throw notFound(`Target ${targetType}`);
        const required = bool(body, "required") ?? false;
        if (one(db, "SELECT 1 FROM package_assignments WHERE package_id = ? AND target_type = ? AND target_id = ?", packageId, targetType, targetId)) throw conflict("Assignment already exists");
        const id = randomUUID();
        run(db, "INSERT INTO package_assignments(id, package_id, target_type, target_id, required, source, created_by, created_at) VALUES (?,?,?,?,?, 'admin', ?, ?)", id, packageId, targetType, targetId, required, actor.actorId, ts());
        audit.append({ ...actor, action: "package.assign", targetType: "package", targetId: packageId, detail: { targetType, targetId, required } });
        return { id, packageId, targetType, targetId, required };
      },
      remove(id, actor) {
        const r = one(db, "SELECT * FROM package_assignments WHERE id = ?", id);
        if (!r) throw notFound("Package assignment");
        run(db, "DELETE FROM package_assignments WHERE id = ?", id);
        audit.append({ ...actor, action: "package.unassign", targetType: "package", targetId: r.package_id, detail: { targetType: r.target_type, targetId: r.target_id } });
      },
    },
  };

  // Application-level gates: lifecycle (draft and retired are never offered; deprecated still is), soft delete and availability rules.
  function appAllows(row, subject) {
    if (row.app_deleted_at || !["published", "deprecated"].includes(row.app_lifecycle)) return false;
    const av = row.app_availability ? JSON.parse(row.app_availability) : null;
    if (!av) return true;
    if (!av.all && av.departments.length && ![...subject.departments].some((d) => av.departments.includes(d))) return false;
    if (av.platforms.length && subject.platform && !av.platforms.includes(subject.platform)) return false;
    return true;
  }

  // Latest install report of a package on a device.
  const lastStatus = (deviceId, packageId) => one(db, "SELECT status FROM install_status WHERE device_id = ? AND package_id = ? ORDER BY reported_at DESC, rowid DESC LIMIT 1", deviceId, packageId)?.status ?? null;
  const OK_STATUS = new Set(["installed", "success", "succeeded", "updated"]);
  const BAD_STATUS = new Set(["failed", "failure", "error", "rolled_back"]);

  // Staged rollout gate for one package and subject. No rollout row: everyone matched. Devices that already installed it keep it
  // (so "uninstall unassigned" never removes a working install because a rollout was paused).
  function rolloutAllows(packageId, subject) {
    const row = one(db, "SELECT rollout FROM package_rollouts WHERE package_id = ?", packageId);
    if (!row) return true;
    if (!subject.deviceId) return true; // employee-only view (portal catalog without a device) lists it; installs need a device
    const r = JSON.parse(row.rollout);
    if (r.state === "completed") return true;
    if (r.state === "rolled-back") return false;
    if (OK_STATUS.has(lastStatus(subject.deviceId, packageId))) return true;
    const dev = one(db, "SELECT id, ring FROM devices WHERE id = ?", subject.deviceId);
    return Boolean(dev) && core.shouldReceive(r, { id: dev.id, ring: dev.ring }).eligible;
  }

  // Verified packages whose assignments reach this subject. `required` if any matching assignment is required.
  function resolveFor(subject) {
    const byPkg = new Map();
    for (const a of all(db, "SELECT * FROM package_assignments")) {
      if (!matches(a, subject)) continue;
      const cur = byPkg.get(a.package_id) ?? { required: false };
      cur.required ||= Boolean(a.required);
      byPkg.set(a.package_id, cur);
    }
    const out = [];
    for (const [pid, info] of byPkg) {
      const r = one(db, `${PKG_SELECT} WHERE p.id = ?`, pid);
      if (r && r.status === "verified" && !r.revoked_at && appAllows(r, subject) && rolloutAllows(pid, subject)) out.push({ row: r, required: info.required });
    }
    // A rolled-back package with a previous package: devices it would have reached are offered the previous one instead.
    for (const ro of all(db, "SELECT package_id, rollout, previous_package_id FROM package_rollouts WHERE previous_package_id IS NOT NULL")) {
      if (JSON.parse(ro.rollout).state !== "rolled-back" || out.some((x) => x.row.id === ro.previous_package_id)) continue;
      const hit = byPkg.get(ro.package_id);
      const prev = one(db, `${PKG_SELECT} WHERE p.id = ?`, ro.previous_package_id);
      if (hit && prev && prev.status === "verified" && !prev.revoked_at && appAllows(prev, subject)) out.push({ row: prev, required: true });
    }
    return out;
  }

  // Per-package install summary from agent install reports: targeted devices (approved devices whose assignments reach the
  // package, ignoring rollout staging), and the latest report per device.
  function installSummary(packageId) {
    const sum = { targeted: 0, installed: 0, failed: 0, pending: 0 };
    const assignments = all(db, "SELECT * FROM package_assignments WHERE package_id = ?", packageId);
    if (!assignments.length) return sum;
    for (const d of all(db, "SELECT id, employee_id FROM devices WHERE status = 'approved'")) {
      const subject = subjectFor(db, { deviceId: d.id, employeeId: d.employee_id });
      if (!assignments.some((a) => matches(a, subject))) continue;
      sum.targeted++;
      const st = lastStatus(d.id, packageId);
      if (OK_STATUS.has(st)) sum.installed++; else if (BAD_STATUS.has(st)) sum.failed++; else sum.pending++;
    }
    return sum;
  }

  // ----- per-package staged rollouts (same core state machine as agent releases)
  const toPkgRollout = (row) => {
    if (!row) return null;
    const r = JSON.parse(row.rollout);
    return { packageId: row.package_id, previousPackageId: row.previous_package_id, ...r, install: installSummary(row.package_id), createdAt: row.created_at, updatedAt: row.updated_at };
  };
  const rollouts = {
    get(packageId, { optional = false } = {}) {
      const row = one(db, "SELECT * FROM package_rollouts WHERE package_id = ?", packageId);
      if (!row) { if (optional) return null; throw notFound("Package rollout"); }
      return toPkgRollout(row);
    },
    list: () => all(db, "SELECT * FROM package_rollouts ORDER BY created_at DESC").map(toPkgRollout),
    start(packageId, body, actor) {
      const p = pkgRow(packageId);
      if (p.status !== "verified" || p.revoked_at) throw conflict("Only a verified, non-revoked package can be rolled out", "PACKAGE_NOT_VERIFIED");
      object(body);
      const existing = one(db, "SELECT rollout FROM package_rollouts WHERE package_id = ?", packageId);
      if (existing && !["completed", "rolled-back"].includes(JSON.parse(existing.rollout).state)) throw conflict("This package already has a rollout in progress", "ROLLOUT_EXISTS");
      const strategy = object(body.strategy ?? { type: "percentage", percent: 10 }, "strategy");
      const prev = str(body, "previousPackageId", { required: false, max: 200 });
      let prevRow = null;
      if (prev) {
        prevRow = pkgRow(prev);
        if (prevRow.application_id !== p.application_id) throw conflict("The previous package must belong to the same application", "PREVIOUS_PACKAGE_MISMATCH");
      }
      let r;
      try {
        r = core.createRollout({ id: packageId, target: "application", packageId, version: p.version, previousVersion: prevRow?.version, strategy, failureThreshold: body.failureThreshold, by: actor.actorId, now: now() });
      } catch (err) { throw new ApiError(422, "INVALID_ROLLOUT", err.message); }
      tx(db, () => {
        run(db, "DELETE FROM package_rollouts WHERE package_id = ?", packageId);
        run(db, "INSERT INTO package_rollouts(package_id, rollout, previous_package_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?)", packageId, json(r), prev ?? null, actor.actorId, ts(), ts());
      });
      audit.append({ ...actor, action: "package_rollout.start", targetType: "package", targetId: packageId, detail: { strategy: r.strategy } });
      return rollouts.get(packageId);
    },
    control(packageId, body, actor) {
      object(body);
      const row = one(db, "SELECT * FROM package_rollouts WHERE package_id = ?", packageId);
      if (!row) throw notFound("Package rollout");
      const action = oneOf(body, "action", ["advance", "pause", "resume", "rollback"]);
      const cur = JSON.parse(row.rollout);
      let next;
      try {
        if (action === "advance") next = core.advance(cur, actor.actorId, integer(body, "percent", { required: false, min: 0, max: 100 }), now());
        else if (action === "pause") next = core.pause(cur, actor.actorId, str(body, "reason", { required: false }), now());
        else if (action === "resume") next = core.resume(cur, actor.actorId, now());
        else next = core.rollback(cur.previousVersion ? cur : { ...cur, previousVersion: "withdrawn" }, actor.actorId, str(body, "reason", { max: 500 }), now());
      } catch (err) {
        if (err instanceof ApiError) throw err;
        throw conflict(err.message, "INVALID_ROLLOUT_ACTION");
      }
      run(db, "UPDATE package_rollouts SET rollout = ?, updated_at = ? WHERE package_id = ?", json(next), ts(), packageId);
      audit.append({ ...actor, action: `package_rollout.${action}`, targetType: "package", targetId: packageId, detail: { state: next.state, strategy: next.strategy } });
      return rollouts.get(packageId);
    },
  };

  // ----- agent: assigned packages and download
  function assignedFor(device) {
    const subject = subjectFor(db, { deviceId: device.id, employeeId: device.employee_id });
    const items = [];
    for (const { row, required } of resolveFor(subject)) {
      const manifest = JSON.parse(row.manifest);
      const mv = manifestValid("packages", row.id, manifest, row.signature);
      if (!mv.valid) continue; // never offer an unverifiable package
      row.signature = mv.signature;
      items.push({
        packageId: row.id, applicationId: row.application_id, name: row.app_name, version: row.version, file: row.filename, installerType: row.installer_type,
        size: row.size, sha256: row.sha256, required, silentInstallArgs: JSON.parse(row.silent_install_args), silentUninstallArgs: JSON.parse(row.silent_uninstall_args),
        detection: JSON.parse(row.detection), expectedPublisher: row.expected_publisher, manifest, signature: row.signature,
        downloadUrl: `/api/v1/agent/packages/${row.id}/download`,
        // Unsigned hints for the agent (it validates them strictly; they are not covered by the manifest signature).
        silentArgs: JSON.parse(row.silent_install_args).join(" "), detectionName: row.app_name, installMode: required ? "required" : "optional",
      });
    }
    return items;
  }

  async function downloadFor(device, packageId, actor) {
    const subject = subjectFor(db, { deviceId: device.id, employeeId: device.employee_id });
    if (!resolveFor(subject).some((x) => x.row.id === packageId)) throw forbidden("Package is not assigned to this device", "PACKAGE_NOT_ASSIGNED");
    const { row, manifest, path } = await packages.verifyStored(packageId);
    audit.append({ ...actor, action: "package.download", targetType: "package", targetId: packageId, detail: { deviceId: device.id } });
    return { path, size: row.size, headers: { "x-package-sha256": row.sha256, "x-package-signature": row.signature, "x-package-manifest": Buffer.from(json(manifest)).toString("base64url") } };
  }

  // ----- install status
  const STATUS = /^[a-z][a-z_-]{1,31}$/;
  function recordInstallStatus(device, body, actor) {
    object(body);
    const packageId = str(body, "packageId", { max: 200 });
    const version = str(body, "version", { required: false, max: 64 });
    const status = str(body, "status", { max: 32 }).toLowerCase();
    if (!STATUS.test(status)) throw new ApiError(400, "VALIDATION_ERROR", "status: has an invalid format");
    const detail = str(body, "detail", { required: false, max: 2000 });
    if (packageId.startsWith("agent@")) {
      const rel = one(db, "SELECT * FROM agent_releases WHERE version = ?", packageId.slice(6));
      if (!rel) throw notFound("Agent release");
      const result = ["installed", "success", "succeeded", "updated"].includes(status) ? "success" : ["failed", "failure", "error", "rolled_back"].includes(status) ? "failure" : null;
      if (result) {
        const next = core.recordResult(JSON.parse(rel.rollout), { deviceId: device.id, status: result, detail }, now());
        run(db, "UPDATE agent_releases SET rollout = ?, updated_at = ? WHERE id = ?", json(next), ts(), rel.id);
        if (next.state === "halted") audit.append({ actorType: "system", action: "agent_release.auto_halted", targetType: "agent_release", targetId: rel.version, detail: { deviceId: device.id } });
      }
    } else if (!resolveFor(subjectFor(db, { deviceId: device.id, employeeId: device.employee_id })).some((x) => x.row.id === packageId)) {
      throw forbidden("Package is not assigned to this device", "PACKAGE_NOT_ASSIGNED");
    }
    // Package rollout: installs count as results and a crossed failure threshold halts the rollout automatically.
    const pr = !packageId.startsWith("agent@") && one(db, "SELECT rollout FROM package_rollouts WHERE package_id = ?", packageId);
    if (pr) {
      const result = OK_STATUS.has(status) ? "success" : BAD_STATUS.has(status) && status !== "rolled_back" ? "failure" : null;
      if (result) {
        const next = core.recordResult(JSON.parse(pr.rollout), { deviceId: device.id, status: result, detail }, now());
        run(db, "UPDATE package_rollouts SET rollout = ?, updated_at = ? WHERE package_id = ?", json(next), ts(), packageId);
        if (next.state === "halted") audit.append({ actorType: "system", action: "package_rollout.auto_halted", targetType: "package", targetId: packageId, detail: { deviceId: device.id } });
      }
    }
    const id = randomUUID();
    run(db, "INSERT INTO install_status(id, device_id, package_id, version, status, detail, reported_at) VALUES (?,?,?,?,?,?,?)", id, device.id, packageId, version, status, detail, ts());
    audit.append({ ...actor, action: "install.status", targetType: "package", targetId: packageId, detail: { deviceId: device.id, status, version } });
    return { accepted: true, id };
  }

  // ----- employee portal
  function trustedDeviceFor(employee, deviceId) {
    if (!deviceId) return null;
    const d = one(db, "SELECT * FROM devices WHERE id = ?", deviceId);
    if (!d || d.employee_id !== employee.id) return null;
    return d;
  }
  const isTrusted = (d) => Boolean(d && d.status === "approved");
  // Compliance gate: a trusted device whose latest agent report is non-compliant may not start new optional installs
  // (required, admin-assigned packages still flow so the device can be remediated). "unknown" is not gated.
  const isNonCompliant = (d) => one(db, "SELECT overall FROM compliance WHERE device_id = ? ORDER BY id DESC LIMIT 1", d.id)?.overall === "non_compliant";

  function portalCatalog(employee, deviceId) {
    const device = trustedDeviceFor(employee, deviceId);
    const trusted = isTrusted(device);
    const gated = trusted && isNonCompliant(device);
    const subject = subjectFor(db, { deviceId: trusted ? device.id : null, employeeId: employee.id });
    const items = resolveFor(subject).map(({ row, required }) => {
      const last = trusted ? one(db, "SELECT status, detail, reported_at FROM install_status WHERE device_id = ? AND package_id = ? ORDER BY reported_at DESC LIMIT 1", device.id, row.id) : null;
      return { packageId: row.id, applicationId: row.application_id, name: row.app_name, publisher: row.app_publisher, category: row.app_category, description: row.app_description, deprecated: row.app_lifecycle === "deprecated", version: row.version, required, installable: trusted && !gated, installStatus: last?.status ?? null, installStatusAt: last?.reported_at ?? null };
    });
    return { device: device ? { id: device.id, name: device.hostname, os: device.os_name, status: device.status, trusted } : null, deviceTrusted: trusted, deviceCompliance: trusted ? (gated ? "non_compliant" : "ok") : undefined, note: trusted ? (gated ? "This device is not compliant with company policy; fix the failing checks before installing more apps" : undefined) : "Installs require an enrolled, approved device; signing in does not make a device trusted", items };
  }

  function requestInstall(employee, body, actor) {
    object(body);
    const packageId = str(body, "packageId");
    const deviceId = str(body, "deviceId");
    const device = trustedDeviceFor(employee, deviceId);
    const deny = (status, code, message, reason) => {
      if (device) run(db, "INSERT INTO install_requests(id, employee_id, device_id, package_id, status, reason, created_at) SELECT ?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM packages WHERE id = ?)", randomUUID(), employee.id, device.id, packageId, "denied", reason, ts(), packageId);
      audit.append({ ...actor, action: "install_request.denied", targetType: "package", targetId: packageId, detail: { deviceId, reason } });
      throw new ApiError(status, code, message);
    };
    if (!device) deny(403, "DEVICE_NOT_TRUSTED", "The device is not enrolled for this employee", "device not owned or unknown");
    if (!isTrusted(device)) deny(403, "DEVICE_NOT_TRUSTED", `The device is not trusted (status: ${device.status}); an employee login does not make a device trusted`, `device ${device.status}`);
    if (isNonCompliant(device)) deny(403, "DEVICE_NON_COMPLIANT", "The device is not compliant with company policy; fix the failing checks before installing more apps", "device non-compliant");
    const subject = subjectFor(db, { deviceId: device.id, employeeId: employee.id });
    const hit = resolveFor(subject).find((x) => x.row.id === packageId);
    if (!hit) deny(403, "NOT_AVAILABLE", "This application is not available to you and this device", "not in catalog");
    const id = randomUUID();
    tx(db, () => {
      if (!hit.required && !one(db, "SELECT 1 FROM package_assignments WHERE package_id = ? AND target_type = 'device' AND target_id = ?", packageId, device.id)) {
        run(db, "INSERT INTO package_assignments(id, package_id, target_type, target_id, required, source, created_by, created_at) VALUES (?,?, 'device', ?, 1, 'install_request', ?, ?)", randomUUID(), packageId, device.id, employee.id, ts());
      }
      run(db, "INSERT INTO install_requests(id, employee_id, device_id, package_id, status, created_at) VALUES (?,?,?,?, 'approved', ?)", id, employee.id, device.id, packageId, ts());
    });
    audit.append({ ...actor, action: "install_request.approved", targetType: "package", targetId: packageId, detail: { deviceId: device.id, requestId: id } });
    return { id, status: "approved", packageId, deviceId: device.id };
  }

  function history(employee) {
    return {
      requests: all(db, "SELECT r.id, r.package_id AS packageId, r.device_id AS deviceId, r.status, r.reason, r.created_at AS createdAt, a.name AS application, v.version FROM install_requests r JOIN packages p ON p.id = r.package_id JOIN app_versions v ON v.id = p.app_version_id JOIN applications a ON a.id = v.application_id WHERE r.employee_id = ? ORDER BY r.created_at DESC LIMIT 200", employee.id),
      installs: all(db, "SELECT s.package_id AS packageId, s.device_id AS deviceId, s.version, s.status, s.detail, s.reported_at AS reportedAt FROM install_status s JOIN devices d ON d.id = s.device_id WHERE d.employee_id = ? ORDER BY s.reported_at DESC LIMIT 200", employee.id),
    };
  }

  // ----- agent update releases (staged rollout via core rollout state machine)
  const toRelease = (r) => r && { id: r.id, version: r.version, file: r.filename, installerType: r.installer_type, sha256: r.sha256, size: r.size, status: r.status, rollout: JSON.parse(r.rollout), createdAt: r.created_at, updatedAt: r.updated_at };
  const relRow = (version) => {
    const r = one(db, "SELECT * FROM agent_releases WHERE version = ?", version);
    if (!r) throw notFound("Agent release");
    return r;
  };
  const releases = {
    list: () => all(db, "SELECT * FROM agent_releases ORDER BY created_at DESC").map(toRelease),
    get: (version) => toRelease(relRow(version)),
    create(body, actor) {
      object(body);
      const version = str(body, "version", { pattern: SEMVER, max: 64 });
      if (one(db, "SELECT 1 FROM agent_releases WHERE version = ?", version)) throw conflict("Agent release already exists");
      const sha256 = str(body, "sha256", { pattern: SHA256_HEX, max: 64 }).toLowerCase();
      const size = integer(body, "size", { min: 1 });
      const installerType = oneOf(body, "installerType", ["msi", "exe", "msix", "zip"]);
      const strategy = object(body.strategy ?? { type: "rings", stage: "pilot" }, "strategy");
      const prev = str(body, "previousVersion", { required: false, max: 64, pattern: SEMVER });
      if (prev) relRow(prev);
      let rollout;
      try {
        rollout = core.createRollout({ id: version, target: "agent", packageId: `agent@${version}`, version, previousVersion: prev, strategy, failureThreshold: body.failureThreshold, by: actor.actorId, now: now() });
      } catch (err) {
        throw new ApiError(422, "INVALID_ROLLOUT", err.message);
      }
      const id = randomUUID();
      run(db, "INSERT INTO agent_releases(id, version, filename, installer_type, declared_sha256, declared_size, rollout, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)", id, version, str(body, "file", { max: 255, pattern: /^[A-Za-z0-9._ -]+$/ }), installerType, sha256, size, json(rollout), actor.actorId, ts(), ts());
      audit.append({ ...actor, action: "agent_release.create", targetType: "agent_release", targetId: version, detail: { sha256, strategy: rollout.strategy } });
      return releases.get(version);
    },
    async upload(version, stream, actor) {
      const row = relRow(version);
      let received;
      try {
        received = await receiveArtifact(stream, { declaredSha256: row.declared_sha256, declaredSize: row.declared_size });
      } catch (err) {
        audit.append({ ...actor, action: "agent_release.upload.failed", targetType: "agent_release", targetId: version, detail: { code: err.code ?? "ERROR" } });
        throw err;
      }
      if (!received.ok) {
        rmSync(received.tmp, { force: true });
        audit.append({ ...actor, action: "agent_release.rejected", targetType: "agent_release", targetId: version, detail: { actual: received.sha256 } });
        throw new ApiError(422, "HASH_MISMATCH", "Artifact does not match the declared sha256 or size; the release was refused");
      }
      const storageName = `agent-${version}-${received.sha256}.bin`;
      renameSync(received.tmp, filePath(storageName));
      const manifest = core.buildManifest({ id: `agent@${version}`, version, sha256: received.sha256, size: received.size, installerType: row.installer_type }, now());
      const signed = core.signManifest(manifest, signingKey.privateKey);
      run(db, "UPDATE agent_releases SET sha256 = ?, size = ?, manifest = ?, signature = ?, storage_name = ?, status = 'ready', updated_at = ? WHERE id = ?", received.sha256, received.size, json(manifest), signed.signature, storageName, ts(), row.id);
      audit.append({ ...actor, action: "agent_release.verified", targetType: "agent_release", targetId: version, detail: { sha256: received.sha256 } });
      return releases.get(version);
    },
    // Rollout controls map onto the core state machine: advance (next ring / larger percentage), pause, resume, rollback.
    control(version, body, actor) {
      object(body);
      const row = relRow(version);
      const action = oneOf(body, "action", ["advance", "pause", "resume", "rollback"]);
      const cur = JSON.parse(row.rollout);
      let next;
      try {
        if (action === "advance") next = core.advance(cur, actor.actorId, integer(body, "percent", { required: false, min: 0, max: 100 }), now());
        else if (action === "pause") next = core.pause(cur, actor.actorId, str(body, "reason", { required: false }), now());
        else if (action === "resume") next = core.resume(cur, actor.actorId, now());
        else next = core.rollback(cur, actor.actorId, str(body, "reason", { max: 500 }), now());
      } catch (err) {
        if (err instanceof ApiError) throw err;
        throw conflict(err.message, "INVALID_ROLLOUT_ACTION");
      }
      run(db, "UPDATE agent_releases SET rollout = ?, updated_at = ? WHERE id = ?", json(next), ts(), row.id);
      audit.append({ ...actor, action: `agent_release.${action}`, targetType: "agent_release", targetId: version, detail: { state: next.state, strategy: next.strategy } });
      return releases.get(version);
    },
    // Newest ready release the rollout offers this device (stage/percentage, or the previous version after rollback).
    offerFor(device) {
      const devView = { id: device.id, ring: device.ring };
      const rows = all(db, "SELECT * FROM agent_releases WHERE status = 'ready'").sort((a, b) => core.compareVersions(b.version, a.version));
      for (const r of rows) {
        const rollout = JSON.parse(r.rollout);
        const offer = core.offerFor(rollout, devView);
        if (offer.action !== "install") continue;
        const target = rollout.state === "rolled-back" ? rows.find((x) => x.version === offer.version) : r;
        if (!target || target.version === device.agent_version) continue;
        if (rollout.state !== "rolled-back" && device.agent_version && core.compareVersions(target.version, device.agent_version) <= 0) continue;
        return { release: target, offer, rollout };
      }
      return null;
    },
    manifestFor(device) {
      const hit = releases.offerFor(device);
      if (!hit) return null;
      const r = hit.release;
      const url = `/api/v1/agent/update/${r.version}/download`;
      // The server already decided eligibility (ring or percentage), so the agent-side bucket check is told 100.
      return { version: r.version, url, sha256: r.sha256, size: r.size, signature: core.signJson({ version: r.version, url, sha256: r.sha256 }, signingKey.privateKey), rollout: { percent: 100, strategy: hit.rollout.strategy, state: hit.rollout.state, reason: hit.offer.reason }, manifest: JSON.parse(r.manifest), manifestSignature: r.signature };
    },
    async downloadFor(device, version, actor) {
      const hit = releases.offerFor(device);
      if (!hit || hit.release.version !== version) throw forbidden("This agent release is not offered to this device", "UPDATE_NOT_OFFERED");
      const r = hit.release;
      const manifest = JSON.parse(r.manifest);
      const fail = (reason) => new ApiError(409, "PACKAGE_INTEGRITY_FAILED", `Agent release refused: ${reason}`);
      if (!manifestValid("agent_releases", r.id, manifest, r.signature).valid) throw fail("manifest signature invalid");
      const path = filePath(r.storage_name);
      if (!existsSync(path)) throw fail("artifact file is missing");
      const a = await core.verifyArtifact(createReadStream(path), manifest);
      if (!a.valid) throw fail(`artifact ${a.reason}`);
      audit.append({ ...actor, action: "agent_release.download", targetType: "agent_release", targetId: version, detail: { deviceId: device.id } });
      return { path, size: r.size, headers: { "x-package-sha256": r.sha256, "x-package-signature": r.signature, "x-package-manifest": Buffer.from(json(manifest)).toString("base64url") } };
    },
  };

  return { applications, packages, rollouts, installSummary, assignedFor, downloadFor, recordInstallStatus, portalCatalog, requestInstall, history, releases };
}
