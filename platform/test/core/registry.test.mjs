// Registry policy (registrySettings): lock-out safety rules, keyed merge, conflicts, compliance and drift.
// TEMPORARY / TEST DATA: all values are synthetic.
import test from "node:test";
import assert from "node:assert/strict";
import { validatePolicy, effectivePolicy, evaluateCompliance, evaluateRegistryDrift, registryValueProblems, mergeRegistryValues } from "../../core/index.mjs";

const v = (path, name, data, type = "dword") => ({ hive: "HKLM", path, name, type, data });
const doc = (values, mode) => ({ type: "registrySettings", name: "TEST registry", settings: { values }, ...(mode ? { mode } : {}) });
const asg = (id, level, tid, policy) => ({ id, policy, target: { level, id: tid } });
const SMARTSCREEN = "SOFTWARE\\Policies\\Microsoft\\Windows\\System";

test("a registry value under a Group Policy root validates", () => {
  assert.deepEqual(validatePolicy(doc([v(SMARTSCREEN, "EnableSmartScreen", 1), v("SOFTWARE\\Policies\\Microsoft\\Edge", "HomepageLocation", "https://intranet.test.invalid", "string")])), { valid: true, errors: [] });
});

test("paths outside the Group Policy roots are refused", () => {
  for (const p of ["SYSTEM\\CurrentControlSet\\Services\\WinDefend", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "SOFTWARE\\Policies", "SOFTWARE\\Policies\\", "SOFTWARE\\Policies\\..\\Classes", "\\SOFTWARE\\Policies\\X", "SOFTWARE/Policies/X", "SOFTWARE\\Policies\\\\X"]) {
    const r = validatePolicy(doc([v(p, "X", 1)]));
    assert.equal(r.valid, false, p);
  }
});

test("sign-in surfaces are never managed (lock-out protection)", () => {
  const cases = [
    v("SOFTWARE\\Policies\\Microsoft\\Windows\\System", "ExcludedCredentialProviders", "{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}", "string"),
    v("SOFTWARE\\Policies\\Microsoft\\PassportForWork", "Enabled", 0),
    v("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", 0),
    v("SOFTWARE\\Policies\\Microsoft\\Biometrics", "Enabled", 0),
    v("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Winlogon", "X", 1),
    v("SOFTWARE\\Policies\\Microsoft\\Windows\\System", "AllowDomainPINLogon", 0),
  ];
  for (const c of cases) {
    const r = validatePolicy(doc([c]));
    assert.equal(r.valid, false, `${c.path}\\${c.name}`);
    assert.match(r.errors.map((e) => e.message).join(" "), /lock-out protection/);
  }
});

test("data must match the declared type; duplicates and unknown hives are refused", () => {
  assert.equal(validatePolicy(doc([v(SMARTSCREEN, "A", -1)])).valid, false);
  assert.equal(validatePolicy(doc([v(SMARTSCREEN, "A", 2 ** 32)])).valid, false);
  assert.equal(validatePolicy(doc([v(SMARTSCREEN, "A", "1")])).valid, false);
  assert.equal(validatePolicy(doc([v(SMARTSCREEN, "A", 1, "string")])).valid, false);
  assert.equal(validatePolicy(doc([v(SMARTSCREEN, "A", 1), v(SMARTSCREEN, "a", 2)])).valid, false, "keys are case-insensitive");
  assert.equal(validatePolicy(doc([{ ...v(SMARTSCREEN, "A", 1), hive: "HKCU" }])).valid, false);
  assert.equal(validatePolicy(doc([])).valid, false, "at least one value");
  assert.deepEqual(registryValueProblems(v(SMARTSCREEN, "A", 7)), []);
});

test("merge: union of values, the most specific target wins per value, conflicts are reported per value", () => {
  const org = asg("a-org", "organization", "*", doc([v(SMARTSCREEN, "EnableSmartScreen", 1), v(SMARTSCREEN, "Shared", 1)], "audit"));
  const dev = asg("a-dev", "device", "dev-1", doc([v(SMARTSCREEN, "Shared", 0), v(SMARTSCREEN, "DeviceOnly", 5)], "enforce"));
  const eff = effectivePolicy({ id: "dev-1" }, { id: "e" }, [dev, org]);
  const r = eff.policy.registrySettings;
  assert.equal(r.mode, "enforce", "any enforce contribution makes the merged policy enforce");
  assert.deepEqual(r.settings.values.map((x) => `${x.name}=${x.data}`), ["DeviceOnly=5", "EnableSmartScreen=1", "Shared=0"]);
  const c = eff.conflicts.filter((x) => x.type === "registrySettings");
  assert.equal(c.length, 1);
  assert.equal(c[0].resolution, "per-value-precedence");
  assert.match(c[0].field, /shared\]$/);
  assert.deepEqual(c[0].winner, { type: "dword", data: 0 });
  assert.deepEqual(mergeRegistryValues([[v(SMARTSCREEN, "B", 1)], [v(SMARTSCREEN, "b", 2)]]).map((x) => x.data), [2]);
});

test("compliance: an assigned registry policy requires the registry-baseline check", () => {
  const eff = effectivePolicy({ id: "d" }, { id: "e" }, [asg("a", "organization", "*", doc([v(SMARTSCREEN, "A", 1)], "enforce"))]);
  const missing = evaluateCompliance(eff, { checks: [] });
  assert.equal(missing.compliant, false);
  assert.deepEqual(missing.failures, [{ id: "registry-baseline", reason: "missing" }]);
  assert.equal(missing.mode, "enforce");
  assert.equal(evaluateCompliance(eff, { checks: [{ id: "registry-baseline", status: "pass" }] }).compliant, true);
  assert.equal(evaluateCompliance(eff, { checks: [{ id: "registry-baseline", status: "fail", detail: "1 drifted" }] }).compliant, false);
});

test("drift: compliant, drift (value and type), missing, and unsafe desired entries rejected without comparison", () => {
  const desired = [v(SMARTSCREEN, "Ok", 1), v(SMARTSCREEN, "Val", 1), v(SMARTSCREEN, "Typ", 1), v(SMARTSCREEN, "Gone", 1), v("SYSTEM\\Setup", "X", 1)];
  const observed = [
    { hive: "HKLM", path: SMARTSCREEN, name: "ok", exists: true, type: "dword", data: 1 },
    { hive: "HKLM", path: SMARTSCREEN, name: "Val", exists: true, type: "dword", data: 0 },
    { hive: "HKLM", path: SMARTSCREEN, name: "Typ", exists: true, type: "string", data: "1" },
    { hive: "HKLM", path: SMARTSCREEN, name: "Gone", exists: false },
  ];
  const r = evaluateRegistryDrift(desired, observed);
  assert.equal(r.compliant, false);
  assert.deepEqual(r.results.map((x) => x.state), ["compliant", "drift", "drift", "missing", "rejected"]);
  assert.equal(r.results[2].actualType, "string");
  assert.equal(evaluateRegistryDrift([v(SMARTSCREEN, "Ok", 1)], observed).compliant, true);
});
