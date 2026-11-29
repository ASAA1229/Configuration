// Application catalog: applications and versions, lifecycle, availability rules and catalogFor(). In-memory, pure logic.
import { clone, compareVersions } from "./util.mjs";

export const LIFECYCLE = ["draft", "approved", "deprecated", "retired"];
const TRANSITIONS = { draft: ["approved"], approved: ["deprecated"], deprecated: ["approved", "retired"], retired: [] };
const OSES = ["windows", "macos", "linux"];
const ARCHES = ["x64", "arm64", "x86"];

const req = (cond, msg) => { if (!cond) throw new Error(msg); };

/**
 * Availability rule: `{effect: "allow"|"deny", departments?, roles?, employees?, devices?, all?: true}`.
 * A subject matches a rule if it matches ANY listed dimension (or `all`). Deny beats allow; no matching allow = not available.
 * @param {object[]} rules @param {{id?: string, department?: string, role?: string}} employee @param {{id?: string}} device
 * @returns {boolean}
 */
export function isAvailable(rules, employee, device) {
  const matches = (r) => r.all === true || r.departments?.includes(employee?.department) || r.roles?.includes(employee?.role) || r.employees?.includes(employee?.id) || r.devices?.includes(device?.id);
  const hit = (rules ?? []).filter(matches);
  return hit.some((r) => r.effect === "allow") && !hit.some((r) => r.effect === "deny");
}

/**
 * Compatibility: `{os?: string[], arch?: string[], minOsVersion?: string}` against device `{os, arch, osVersion}`.
 * @returns {{compatible: boolean, reasons: string[]}}
 */
export function checkCompatibility(compat, device) {
  const reasons = [];
  if (compat?.os && !compat.os.includes(device?.os)) reasons.push("os");
  if (compat?.arch && !compat.arch.includes(device?.arch)) reasons.push("arch");
  if (compat?.minOsVersion && (!device?.osVersion || compareVersions(device.osVersion, compat.minOsVersion) < 0)) reasons.push("min-os-version");
  return { compatible: reasons.length === 0, reasons };
}

/**
 * Creates an application catalog.
 * @returns {{
 *  addApplication(app: {id: string, name: string, publisher: string, category: string, license: string, homepage?: string, availability?: object[]}): object,
 *  setAvailability(appId: string, rules: object[]): void,
 *  addVersion(appId: string, v: {version: string, packageId?: string, compatibility?: object}): object,
 *  transition(appId: string, version: string, to: string, by: string, now?: Date): object,
 *  get(appId: string): object,
 *  catalogFor(employee: object, device: object): object[],
 *  history(appId: string): object[]
 * }}
 */
export function createCatalog() {
  const apps = new Map();
  const log = [];
  const getApp = (id) => { const a = apps.get(id); req(a, `unknown application ${id}`); return a; };
  return {
    addApplication(app) {
      for (const f of ["id", "name", "publisher", "category", "license"]) req(typeof app?.[f] === "string" && app[f].trim(), `application ${f} is required`);
      req(!apps.has(app.id), `application ${app.id} exists`);
      const a = { ...clone(app), availability: clone(app.availability ?? []), versions: [] };
      apps.set(a.id, a);
      return clone(a);
    },
    setAvailability(appId, rules) {
      for (const r of rules) req(["allow", "deny"].includes(r.effect), "availability effect must be allow or deny");
      getApp(appId).availability = clone(rules);
    },
    addVersion(appId, v) {
      const a = getApp(appId);
      req(/^\d+(\.\d+)*$/.test(v?.version ?? ""), "version must be dotted numeric");
      req(!a.versions.some((x) => x.version === v.version), `version ${v.version} exists`);
      const c = v.compatibility ?? {};
      req((c.os ?? []).every((o) => OSES.includes(o)) && (c.arch ?? []).every((o) => ARCHES.includes(o)), "unknown os or arch");
      const rec = { version: v.version, packageId: v.packageId, compatibility: clone(c), state: "draft" };
      a.versions.push(rec);
      return clone(rec);
    },
    transition(appId, version, to, by, now = new Date()) {
      const rec = getApp(appId).versions.find((x) => x.version === version);
      req(rec, `unknown version ${version}`);
      req(TRANSITIONS[rec.state]?.includes(to), `illegal lifecycle transition ${rec.state} -> ${to}`);
      log.push({ appId, version, from: rec.state, to, by, at: new Date(now).toISOString() });
      rec.state = to;
      return clone(rec);
    },
    get: (appId) => clone(getApp(appId)),
    history: (appId) => log.filter((l) => l.appId === appId).map(clone),
    /** Apps this employee/device may install: only approved, compatible versions; newest version offered. */
    catalogFor(employee, device) {
      const out = [];
      for (const a of [...apps.values()].sort((x, y) => (x.id < y.id ? -1 : 1))) {
        if (!isAvailable(a.availability, employee, device)) continue;
        const candidates = a.versions.filter((v) => v.state === "approved" && checkCompatibility(v.compatibility, device).compatible).sort((x, y) => compareVersions(y.version, x.version));
        if (!candidates.length) continue;
        out.push({ appId: a.id, name: a.name, publisher: a.publisher, category: a.category, license: a.license, homepage: a.homepage, version: candidates[0].version, packageId: candidates[0].packageId });
      }
      return out;
    },
  };
}
