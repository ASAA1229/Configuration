// Windows registry policy (policy type "registrySettings"): safety rules, keyed merge and drift evaluation.
// Pure functions, no I/O. The Windows agent re-applies the same safety rules (agent/windows/src/CfgAgent/Registry)
// before it reads or writes anything, so a bad policy cannot reach the registry even if the server is bypassed.
//
// Safety model (lock-out prevention):
//  - Only HKLM, and only under the two Group Policy-backed roots below. Nothing under Services, Lsa, SAM, Winlogon.
//  - Paths and value names that control sign-in (credential providers, Windows Hello / PIN, biometrics, Winlogon)
//    are refused outright, even under the allowed roots, so a policy cannot remove the owner's way to sign in.
//  - Remediation (writing) happens only on the agent, only when the merged registry policy says "enforce", and
//    never during an emergency override or local recovery mode. The default is audit (read and report only).

export const REGISTRY_HIVES = ["HKLM"];
export const REGISTRY_KINDS = ["dword", "qword", "string"];
export const REGISTRY_ALLOWED_ROOTS = ["SOFTWARE\\Policies\\", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\"];
/** Path segments (case-insensitive) that are never managed: sign-in and credential surfaces. */
export const REGISTRY_DENIED_SEGMENTS = ["credential providers", "winlogon", "passportforwork", "biometrics", "credentialsdelegation", "lsa"];
/** Value names (case-insensitive) that are never managed anywhere. */
export const REGISTRY_DENIED_NAMES = ["excludedcredentialproviders", "defaultcredentialprovider", "allowdomainpinlogon", "enablelua", "disablecad", "nolocalpasswordresetquestions", "autoadminlogon"];

const MAX_PATH = 255;
const DWORD_MAX = 0xffffffff;

/** Stable key of one registry value: "HKLM\\path\\name" lower-cased. */
export const registryKey = (v) => `${v.hive}\\${v.path}\\${v.name}`.toLowerCase();

/**
 * Safety and type checks for one registry value entry (the JSON schema checks the shape first).
 * @param {{hive: string, path: string, name: string, type: string, data: unknown}} v
 * @returns {string[]} problems; empty when the entry is safe to manage
 */
export function registryValueProblems(v) {
  const out = [];
  if (!REGISTRY_HIVES.includes(v.hive)) out.push(`hive must be one of ${REGISTRY_HIVES.join(", ")}`);
  const path = String(v.path ?? "");
  if (path.length === 0 || path.length > MAX_PATH) out.push("path length must be 1..255");
  if (/^[\\/]|[\\/]$|\\\\|\/|\.\.|[\x00-\x1f*?"<>|]/.test(path)) out.push("path must be a relative registry path without '/', '..', empty segments, wildcards or control characters");
  const lowerPath = path.toLowerCase() + "\\";
  if (!REGISTRY_ALLOWED_ROOTS.some((r) => lowerPath.startsWith(r.toLowerCase()) && lowerPath.length > r.length)) out.push(`path must be below ${REGISTRY_ALLOWED_ROOTS.join(" or ")}`);
  const segments = path.toLowerCase().split("\\");
  for (const d of REGISTRY_DENIED_SEGMENTS) if (segments.includes(d)) out.push(`path segment "${d}" controls sign-in and is never managed (lock-out protection)`);
  const name = String(v.name ?? "");
  if (name.length === 0 || name.length > 255 || /[\x00-\x1f\\]/.test(name)) out.push("name must be 1..255 characters without backslashes or control characters");
  if (REGISTRY_DENIED_NAMES.includes(name.toLowerCase())) out.push(`value "${name}" controls sign-in or elevation and is never managed (lock-out protection)`);
  switch (v.type) {
    case "dword": if (!Number.isInteger(v.data) || v.data < 0 || v.data > DWORD_MAX) out.push("dword data must be an integer 0..4294967295"); break;
    case "qword": if (!Number.isSafeInteger(v.data) || v.data < 0) out.push("qword data must be a non-negative safe integer"); break;
    case "string": if (typeof v.data !== "string" || v.data.length > 2048 || /\x00/.test(v.data)) out.push("string data must be a string of at most 2048 characters"); break;
    default: out.push(`type must be one of ${REGISTRY_KINDS.join(", ")}`);
  }
  return out;
}

/**
 * Semantic validation of a registrySettings document's settings (run after the JSON schema).
 * @param {{values?: object[]}} settings
 * @returns {Array<{path: string, message: string}>}
 */
export function validateRegistrySettings(settings) {
  const errors = [];
  const seen = new Set();
  (settings?.values ?? []).forEach((v, i) => {
    for (const m of registryValueProblems(v)) errors.push({ path: `$.settings.values[${i}]`, message: m });
    const k = registryKey(v);
    if (seen.has(k)) errors.push({ path: `$.settings.values[${i}]`, message: `duplicate registry value ${v.hive}\\${v.path}\\${v.name}` });
    seen.add(k);
  });
  return errors;
}

/**
 * Keyed merge for registry values: the union of all entries; for the same hive\path\name the most specific
 * assignment wins (callers pass lists in ascending specificity). Output is sorted by key for stable signing.
 * @param {Array<Array<object>>} lists
 */
export function mergeRegistryValues(lists) {
  const byKey = new Map();
  for (const list of lists) for (const v of list ?? []) byKey.set(registryKey(v), { hive: v.hive, path: v.path, name: v.name, type: v.type, data: v.data });
  return [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
}

/**
 * Drift evaluation of observed registry state against desired values (what the agent does locally; also used
 * by the server to explain an agent report). Unsafe desired entries are reported as "rejected", never compared.
 * @param {Array<object>} desired
 * @param {Array<{hive: string, path: string, name: string, exists: boolean, type?: string, data?: unknown}>} observed
 * @returns {{compliant: boolean, results: Array<{key: string, state: "compliant"|"drift"|"missing"|"rejected", expected: unknown, actual?: unknown, problems?: string[]}>}}
 */
export function evaluateRegistryDrift(desired, observed) {
  const obs = new Map((observed ?? []).map((o) => [registryKey(o), o]));
  const results = [];
  for (const v of desired ?? []) {
    const key = registryKey(v);
    const problems = registryValueProblems(v);
    if (problems.length) { results.push({ key, state: "rejected", expected: v.data, problems }); continue; }
    const o = obs.get(key);
    if (!o || !o.exists) results.push({ key, state: "missing", expected: v.data });
    else if (o.type !== v.type || o.data !== v.data) results.push({ key, state: "drift", expected: v.data, actual: o.data, ...(o.type !== v.type ? { actualType: o.type } : {}) });
    else results.push({ key, state: "compliant", expected: v.data, actual: o.data });
  }
  return { compliant: results.every((r) => r.state === "compliant"), results };
}
