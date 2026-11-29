using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Cfg.Agent.Policy;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Apps;

public sealed record AppFinding(InstalledApp App, string Verdict, string Reason);

public static class AppEvaluator
{
    public const string Allowed = "allowed", Unauthorized = "unauthorized", Blocklisted = "blocklisted", UnmanagedInstall = "unmanaged-install";

    /// <summary>
    /// Evaluate inventory against the effective policy. Allowlist: absent = no restriction; present-but-empty = nothing allowed.
    /// Apps installed through the agent (source "managed") are always allowed unless blocklisted.
    /// </summary>
    public static List<AppFinding> Evaluate(IEnumerable<InstalledApp> apps, EffectivePolicy p)
    {
        var res = new List<AppFinding>();
        foreach (var a in apps)
        {
            if (p.Blocklist.FirstOrDefault(r => r.Matches(a.Name, a.Publisher, null)) is { } br)
            { res.Add(new(a, Blocklisted, $"matches blocklist rule {Describe(br)}")); continue; }
            bool managed = a.Source == "managed";
            if (p.Allowlist != null && !managed && !p.Allowlist.Any(r => r.Matches(a.Name, a.Publisher, null)))
            { res.Add(new(a, Unauthorized, "not on the allowlist")); continue; }
            if (p.FlagUnmanagedInstalls && !managed && (p.Allowlist == null || !p.Allowlist.Any(r => r.Matches(a.Name, a.Publisher, null))))
            { res.Add(new(a, UnmanagedInstall, "installed outside a managed channel")); continue; }
            res.Add(new(a, Allowed, ""));
        }
        return res;
    }

    static string Describe(AppRule r) => r.Name ?? r.Exe ?? r.Publisher ?? "?";
}

/// <summary>Generates an AppLocker policy in AUDIT-ONLY mode for admin review. It is written to disk, never applied by the agent.</summary>
public static class AppLockerPolicyGenerator
{
    static Guid Id(string seed) => new(MD5.HashData(Encoding.UTF8.GetBytes(seed)));

    public static string Generate(IEnumerable<AppRule> blocklist)
    {
        var everyone = "S-1-1-0";
        var exe = new XElement("RuleCollection", new XAttribute("Type", "Exe"), new XAttribute("EnforcementMode", "AuditOnly"),
            new XElement("FilePathRule", new XAttribute("Id", Id("allow-all")), new XAttribute("Name", "Allow all (baseline)"),
                new XAttribute("Description", ""), new XAttribute("UserOrGroupSid", everyone), new XAttribute("Action", "Allow"),
                new XElement("Conditions", new XElement("FilePathCondition", new XAttribute("Path", "*")))));
        foreach (var r in blocklist)
        {
            if (r.Exe != null)
                exe.Add(new XElement("FilePathRule", new XAttribute("Id", Id("exe:" + r.Exe)), new XAttribute("Name", "Block " + r.Exe),
                    new XAttribute("Description", "Generated from signed policy"), new XAttribute("UserOrGroupSid", everyone), new XAttribute("Action", "Deny"),
                    new XElement("Conditions", new XElement("FilePathCondition", new XAttribute("Path", "*\\" + r.Exe)))));
            else if (r.Publisher != null)
                exe.Add(new XElement("FilePublisherRule", new XAttribute("Id", Id("pub:" + r.Publisher)), new XAttribute("Name", "Block publisher " + r.Publisher),
                    new XAttribute("Description", "Generated from signed policy"), new XAttribute("UserOrGroupSid", everyone), new XAttribute("Action", "Deny"),
                    new XElement("Conditions", new XElement("FilePublisherCondition", new XAttribute("PublisherName", "*" + r.Publisher + "*"),
                        new XAttribute("ProductName", "*"), new XAttribute("BinaryName", "*"),
                        new XElement("BinaryVersionRange", new XAttribute("LowSection", "*"), new XAttribute("HighSection", "*"))))));
        }
        return new XDocument(new XElement("AppLockerPolicy", new XAttribute("Version", "1"), exe)).ToString();
    }
}

/// <summary>
/// Process-start watcher enforcing the blocklist by terminating matching executables. Only acts when the
/// caller says enforcement is active (signed policy says enforce, no override, no recovery mode). It never
/// touches system-critical or administrative recovery tools and never the agent itself.
/// </summary>
public sealed class ProcessGuard
{
    static readonly HashSet<string> Protected = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "explorer", "dwm", "fontdrvhost",
        "cmd", "powershell", "pwsh", "conhost", "mmc", "taskmgr", "regedit", "msiexec", "CfgAgent", "services.msc", "sc", "net", "eventvwr", "control",
    };
    readonly ILogger _log;
    public ProcessGuard(ILogger log) { _log = log; }

    public static bool IsProtected(string procName, string? path)
    {
        if (Protected.Contains(procName)) return true;
        if (path != null)
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (path.StartsWith(win, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static AppRule? Match(EffectivePolicy p, string procName, string? path)
    {
        var exe = procName + ".exe";
        return p.Blocklist.FirstOrDefault(r => r.Exe != null && (AppRule.Glob(r.Exe, exe) || (path != null && AppRule.Glob(r.Exe, Path.GetFileName(path)))));
    }

    /// <summary>One sweep. Returns the (process, killed) list of blocklisted processes found.</summary>
    public List<(string Name, string? Path, bool Killed)> Sweep(EffectivePolicy p, bool enforcing)
    {
        var found = new List<(string, string?, bool)>();
        if (p.Blocklist.All(r => r.Exe == null)) return found;
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    if (proc.Id == Environment.ProcessId) continue;
                    string? path = null;
                    try { path = proc.MainModule?.FileName; } catch (Exception) { }
                    if (IsProtected(proc.ProcessName, path) || Match(p, proc.ProcessName, path) == null) continue;
                    bool killed = false;
                    if (enforcing) { try { proc.Kill(true); killed = true; } catch (Exception ex) { _log.LogWarning("could not terminate {P}: {M}", proc.ProcessName, ex.Message); } }
                    found.Add((proc.ProcessName, path, killed));
                }
                catch (Exception) { }
            }
        }
        return found;
    }
}
