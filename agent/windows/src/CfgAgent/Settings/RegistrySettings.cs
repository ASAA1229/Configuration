using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Cfg.Agent.Settings;

/// <summary>One desired registry value from the signed policy ("registry.values"). Data is a long (dword/qword) or a string.</summary>
public sealed record RegistryRule(string Hive, string Path, string Name, string Kind, object Data)
{
    public string Key => $"{Hive}\\{Path}\\{Name}".ToLowerInvariant();

    public static RegistryRule? From(JsonNode? n)
    {
        if (n is not JsonObject o) return null;
        var kind = (string?)o["type"];
        object? data = o["data"] is JsonValue v
            ? (v.TryGetValue<long>(out var l) ? l : v.TryGetValue<string>(out var s) ? s : null)
            : null;
        if ((string?)o["hive"] is not { } hive || (string?)o["path"] is not { } path || (string?)o["name"] is not { } name || kind == null || data == null) return null;
        return new RegistryRule(hive, path, name, kind, data);
    }
}

/// <summary>
/// Lock-out protection. Mirrors platform/core/registry.mjs: HKLM only, Group Policy roots only, and never any sign-in
/// surface (credential providers, Windows Hello/PIN, biometrics, Winlogon, UAC). The agent applies this itself so a
/// server-side bypass still cannot write outside these limits.
/// </summary>
public static class RegistrySafety
{
    public static readonly string[] AllowedRoots = { @"SOFTWARE\Policies\", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\" };
    static readonly HashSet<string> DeniedSegments = new(StringComparer.OrdinalIgnoreCase) { "credential providers", "winlogon", "passportforwork", "biometrics", "credentialsdelegation", "lsa" };
    static readonly HashSet<string> DeniedNames = new(StringComparer.OrdinalIgnoreCase) { "excludedcredentialproviders", "defaultcredentialprovider", "allowdomainpinlogon", "enablelua", "disablecad", "nolocalpasswordresetquestions", "autoadminlogon" };

    public static List<string> Problems(RegistryRule r)
    {
        var p = new List<string>();
        if (r.Hive != "HKLM") p.Add("hive must be HKLM");
        var path = r.Path ?? "";
        if (path.Length == 0 || path.Length > 255) p.Add("path length must be 1..255");
        if (path.StartsWith('\\') || path.EndsWith('\\') || path.Contains(@"\\") || path.Contains('/') || path.Contains("..") || path.Any(c => c < 0x20 || "*?\"<>|".Contains(c)))
            p.Add("path is not a plain relative registry path");
        var lp = path + "\\";
        if (!AllowedRoots.Any(root => lp.StartsWith(root, StringComparison.OrdinalIgnoreCase) && lp.Length > root.Length)) p.Add("path is outside the Group Policy roots");
        foreach (var seg in path.Split('\\')) if (DeniedSegments.Contains(seg)) p.Add($"path segment \"{seg}\" controls sign-in (lock-out protection)");
        if (string.IsNullOrEmpty(r.Name) || r.Name.Length > 255 || r.Name.Contains('\\') || r.Name.Any(c => c < 0x20)) p.Add("invalid value name");
        else if (DeniedNames.Contains(r.Name)) p.Add($"value \"{r.Name}\" controls sign-in or elevation (lock-out protection)");
        switch (r.Kind)
        {
            case "dword": if (r.Data is not long d || d < 0 || d > uint.MaxValue) p.Add("dword data out of range"); break;
            case "qword": if (r.Data is not long q || q < 0) p.Add("qword data out of range"); break;
            case "string": if (r.Data is not string s || s.Length > 2048 || s.Contains('\0')) p.Add("string data invalid"); break;
            default: p.Add("unsupported type"); break;
        }
        return p;
    }
}

public sealed record RegistryObservation(bool Exists, string? Kind, object? Data);

/// <summary>Registry access, abstracted so the drift/remediation logic is testable without touching the machine.</summary>
public interface IRegistryAccess
{
    RegistryObservation Read(string path, string name);
    void Write(RegistryRule rule);
    void Restore(string path, string name, RegistryObservation prior);
}

/// <summary>HKLM 64-bit view. Reads work for any user under the Group Policy roots; writes need the service (SYSTEM).</summary>
public sealed class WindowsRegistryAccess : IRegistryAccess
{
    static RegistryKey Hklm() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public RegistryObservation Read(string path, string name)
    {
        using var root = Hklm();
        using var k = root.OpenSubKey(path, writable: false);
        if (k == null || !k.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase)) return new(false, null, null);
        var kind = k.GetValueKind(name);
        var v = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return kind switch
        {
            RegistryValueKind.DWord => new(true, "dword", (long)(uint)(int)v!),
            RegistryValueKind.QWord => new(true, "qword", (long)v!),
            RegistryValueKind.String => new(true, "string", (string)v!),
            _ => new(true, kind.ToString().ToLowerInvariant(), v?.ToString()),
        };
    }

    public void Write(RegistryRule r)
    {
        if (RegistrySafety.Problems(r).Count > 0) throw new InvalidOperationException("refusing unsafe registry write");
        using var root = Hklm();
        using var k = root.CreateSubKey(r.Path, writable: true) ?? throw new IOException("cannot open " + r.Path);
        switch (r.Kind)
        {
            case "dword": k.SetValue(r.Name, unchecked((int)(uint)(long)r.Data), RegistryValueKind.DWord); break;
            case "qword": k.SetValue(r.Name, (long)r.Data, RegistryValueKind.QWord); break;
            default: k.SetValue(r.Name, (string)r.Data, RegistryValueKind.String); break;
        }
    }

    public void Restore(string path, string name, RegistryObservation prior)
    {
        using var root = Hklm();
        using var k = root.OpenSubKey(path, writable: true);
        if (k == null) return;
        if (!prior.Exists) { k.DeleteValue(name, throwOnMissingValue: false); return; }
        switch (prior.Kind)
        {
            case "dword": k.SetValue(name, unchecked((int)(uint)Convert.ToInt64(prior.Data)), RegistryValueKind.DWord); break;
            case "qword": k.SetValue(name, Convert.ToInt64(prior.Data), RegistryValueKind.QWord); break;
            case "string": k.SetValue(name, prior.Data?.ToString() ?? "", RegistryValueKind.String); break;
            default: throw new InvalidOperationException($"cannot restore a {prior.Kind} value");
        }
    }
}

public sealed record RegistryFinding(string Key, string State, string Expected, string? Actual, string? Detail = null);

/// <summary>Prior value captured before the agent first changed a key, so an administrator can restore it.</summary>
public sealed class RegistryJournalEntry
{
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public bool Existed { get; set; }
    public string? Kind { get; set; }
    public string? Data { get; set; }
    public DateTimeOffset ChangedAt { get; set; }
}

public sealed record RegistryOutcome(List<RegistryFinding> Before, List<RegistryFinding> Remediated, List<RegistryFinding> Failed, List<RegistryFinding> After)
{
    public bool Compliant => After.All(f => f.State == "compliant");
}

public static class RegistryEnforcer
{
    public const string CheckId = "registry-baseline";

    static string Show(object? d) => d switch { null => "(none)", string s => "\"" + s + "\"", _ => d.ToString()! };

    static bool Same(RegistryRule r, RegistryObservation o) => o.Exists && o.Kind == r.Kind && (r.Data is string s ? (o.Data as string) == s : o.Data is long l && l == (long)r.Data);

    /// <summary>Read-only drift evaluation. Unsafe rules are "rejected" and never read or written.</summary>
    public static List<RegistryFinding> Evaluate(IEnumerable<RegistryRule> rules, IRegistryAccess reg)
    {
        var res = new List<RegistryFinding>();
        foreach (var r in rules)
        {
            var problems = RegistrySafety.Problems(r);
            if (problems.Count > 0) { res.Add(new(r.Key, "rejected", Show(r.Data), null, string.Join("; ", problems))); continue; }
            RegistryObservation o;
            try { o = reg.Read(r.Path, r.Name); }
            catch (Exception ex) { res.Add(new(r.Key, "unknown", Show(r.Data), null, "read failed: " + ex.Message)); continue; }
            var state = !o.Exists ? "missing" : Same(r, o) ? "compliant" : "drift";
            res.Add(new(r.Key, state, Show(r.Data), o.Exists ? (o.Kind != r.Kind ? $"{o.Kind}:{Show(o.Data)}" : Show(o.Data)) : null));
        }
        return res;
    }

    /// <summary>
    /// Evaluate, and only when <paramref name="enforcing"/> is true write the desired value for drifted/missing keys,
    /// journaling the prior value first (only the first time a key is changed), then re-read to confirm.
    /// </summary>
    public static RegistryOutcome Apply(IReadOnlyList<RegistryRule> rules, IRegistryAccess reg, bool enforcing, IDictionary<string, RegistryJournalEntry> journal, DateTimeOffset now)
    {
        var before = Evaluate(rules, reg);
        var remediated = new List<RegistryFinding>(); var failed = new List<RegistryFinding>();
        if (enforcing)
        {
            foreach (var f in before.Where(f => f.State is "drift" or "missing"))
            {
                var r = rules.First(x => x.Key == f.Key);
                try
                {
                    if (!journal.ContainsKey(r.Key))
                    {
                        var prior = reg.Read(r.Path, r.Name);
                        journal[r.Key] = new RegistryJournalEntry { Path = r.Path, Name = r.Name, Existed = prior.Exists, Kind = prior.Kind, Data = prior.Data?.ToString(), ChangedAt = now };
                    }
                    reg.Write(r);
                    remediated.Add(f);
                }
                catch (Exception ex) { failed.Add(f with { Detail = "write failed: " + ex.Message }); }
            }
        }
        var after = enforcing && remediated.Count > 0 ? Evaluate(rules, reg) : before;
        return new RegistryOutcome(before, remediated, failed, after);
    }

    /// <summary>Restore every journaled value to what it was before the agent changed it. Returns restored keys.</summary>
    public static List<string> RestoreAll(IDictionary<string, RegistryJournalEntry> journal, IRegistryAccess reg)
    {
        var done = new List<string>();
        foreach (var (key, e) in journal.ToList())
        {
            object? data = e.Kind is "dword" or "qword" && long.TryParse(e.Data, out var l) ? l : e.Data;
            reg.Restore(e.Path, e.Name, new RegistryObservation(e.Existed, e.Kind, data));
            journal.Remove(key); done.Add(key);
        }
        return done;
    }

    /// <summary>The compliance check reported to the server (id "registry-baseline").</summary>
    public static Checks.CheckResult ToCheck(RegistryOutcome o, string mode)
    {
        var bad = o.After.Where(f => f.State != "compliant").ToList();
        if (bad.Count == 0)
            return new(CheckId, "pass", $"{o.After.Count} value(s) compliant" + (o.Remediated.Count > 0 ? $"; {o.Remediated.Count} remediated" : ""));
        var detail = string.Join("; ", bad.Take(10).Select(f => $"{f.Key} {f.State} expected {f.Expected} found {f.Actual ?? "(none)"}" + (f.Detail != null ? $" ({f.Detail})" : "")));
        return new(CheckId, "fail", $"{bad.Count} not compliant [{mode}{(mode == "enforce" ? "" : ": not remediated")}]: {detail}");
    }
}
