using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Cfg.Agent.Tamper;

/// <summary>integrity.json {"files":{"name":"sha256hex"}} is written by install.ps1 into the ACL-protected install directory.</summary>
public static class IntegrityChecker
{
    public sealed record Finding(string File, string Problem);

    public static List<Finding> Check(string installDir, string manifestPath)
    {
        var res = new List<Finding>();
        if (!File.Exists(manifestPath)) { res.Add(new("integrity.json", "manifest missing")); return res; }
        JsonObject? files;
        try { files = (JsonNode.Parse(File.ReadAllText(manifestPath)) as JsonObject)?["files"] as JsonObject; }
        catch (Exception) { res.Add(new("integrity.json", "manifest unreadable")); return res; }
        if (files == null) { res.Add(new("integrity.json", "manifest has no files")); return res; }
        foreach (var kv in files)
        {
            var path = Path.Combine(installDir, kv.Key);
            if (kv.Key.Contains("..") || Path.IsPathRooted(kv.Key)) { res.Add(new(kv.Key, "invalid path in manifest")); continue; }
            if (!File.Exists(path)) { res.Add(new(kv.Key, "missing")); continue; }
            try
            {
                if (!string.Equals(Packages.PackageVerifier.Sha256File(path), (string?)kv.Value, StringComparison.OrdinalIgnoreCase))
                    res.Add(new(kv.Key, "hash mismatch"));
            }
            catch (IOException) when (string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) { /* running image locked: hash via copy not needed, FileShare.Read works normally */ }
            catch (Exception ex) { res.Add(new(kv.Key, "unreadable: " + ex.Message)); }
        }
        return res;
    }

    public static void SetEntry(string manifestPath, string name, string sha256)
    {
        var root = File.Exists(manifestPath) ? JsonNode.Parse(File.ReadAllText(manifestPath)) as JsonObject ?? new() : new JsonObject();
        var files = root["files"] as JsonObject ?? new JsonObject();
        files[name] = sha256; root["files"] = files;
        File.WriteAllText(manifestPath, root.ToJsonString());
    }
}

public sealed record ServiceSnapshot(int? Start, int? DelayedAutostart, string? ImagePath, string? ObjectName, string? Sddl);

public static class ServiceGuard
{
    /// <summary>Service DACL: SYSTEM + Administrators full control; interactive/service users query-only. Non-admins cannot stop or reconfigure.</summary>
    public const string DesiredSddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    public static ServiceSnapshot Snapshot(string serviceName, string? sddl)
    {
        using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
        return new ServiceSnapshot(k?.GetValue("Start") as int?, k?.GetValue("DelayedAutostart") as int?,
            k?.GetValue("ImagePath") as string, k?.GetValue("ObjectName") as string, sddl);
    }

    public static string DaclOnly(string? sddl)
    {
        if (sddl == null) return "";
        var s = sddl.Trim(); var i = s.IndexOf("S:", StringComparison.Ordinal);
        return i > 0 ? s[..i] : s;
    }

    /// <summary>Compare a snapshot with the desired hardened configuration. sddl==null means it could not be read (skipped).</summary>
    public static List<string> Violations(ServiceSnapshot s, string expectedExePath)
    {
        var v = new List<string>();
        if (s.Start != 2) v.Add($"start type is {s.Start?.ToString() ?? "missing"}, expected automatic (2)");
        if (s.Start == 2 && s.DelayedAutostart != 1) v.Add("delayed auto-start disabled");
        if (!string.Equals(s.ObjectName, "LocalSystem", StringComparison.OrdinalIgnoreCase)) v.Add($"service account is {s.ObjectName ?? "missing"}, expected LocalSystem");
        if (s.ImagePath == null || !s.ImagePath.Trim('"').StartsWith(expectedExePath, StringComparison.OrdinalIgnoreCase)) v.Add($"ImagePath changed: {s.ImagePath}");
        if (s.Sddl != null && DaclOnly(s.Sddl) != DesiredSddl) v.Add("service security descriptor changed");
        return v;
    }

    public static async Task<string?> ReadSddlAsync(IProcessRunner run, string service)
    {
        var r = await run.RunAsync(Path.Combine(Environment.SystemDirectory, "sc.exe"), ["sdshow", service], TimeSpan.FromSeconds(15));
        var line = r.Output.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("D:"));
        return r.ExitCode == 0 ? line : null;
    }

    /// <summary>Re-apply the hardened settings. The service runs as SYSTEM so it may reconfigure itself; ImagePath/account are only reported.</summary>
    public static async Task ReapplyAsync(IProcessRunner run, string service)
    {
        var sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
        await run.RunAsync(sc, ["config", service, "start=", "delayed-auto"], TimeSpan.FromSeconds(15));
        await run.RunAsync(sc, ["sdset", service, DesiredSddl], TimeSpan.FromSeconds(15));
        await run.RunAsync(sc, ["failure", service, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/60000"], TimeSpan.FromSeconds(15));
    }
}

public sealed class TamperMonitor
{
    readonly AgentPaths _paths; readonly Outbox _outbox; readonly IProcessRunner _run; readonly ILogger _log;
    string _lastViolationKey = ""; string _lastIntegrityKey = "";
    public TamperMonitor(AgentPaths p, Outbox o, IProcessRunner r, ILogger l) { _paths = p; _outbox = o; _run = r; _log = l; }

    public async Task CheckAsync()
    {
        try
        {
            var findings = IntegrityChecker.Check(_paths.InstallDir, _paths.IntegrityManifest);
            var key = string.Join(";", findings.Select(f => f.File + ":" + f.Problem));
            if (findings.Count > 0 && key != _lastIntegrityKey)
                _outbox.AddEvent("tamper.integrity", "critical", new { findings = findings.Select(f => new { f.File, f.Problem }) });
            _lastIntegrityKey = key;

            if (Directory.Exists(_paths.InstallDir) && AclHelper.HasUnsafeWriteAccess(_paths.InstallDir))
            {
                _outbox.AddEvent("tamper.acl", "critical", new { path = _paths.InstallDir, problem = "non-admin write access; ACL restored" });
                AclHelper.LockDown(_paths.InstallDir, usersRead: true);
            }
            if (AclHelper.HasUnsafeWriteAccess(_paths.Root))
            {
                _outbox.AddEvent("tamper.acl", "critical", new { path = _paths.Root, problem = "non-admin write access; ACL restored" });
                AclHelper.LockDown(_paths.Root, usersRead: false);
            }

            var snap = ServiceGuard.Snapshot(AgentPaths.ServiceName, await ServiceGuard.ReadSddlAsync(_run, AgentPaths.ServiceName));
            if (snap.Start == null && snap.ImagePath == null) return; // not running as an installed service (dev run)
            var v = ServiceGuard.Violations(snap, _paths.ExePath);
            var vkey = string.Join(";", v);
            if (v.Count > 0 && vkey != _lastViolationKey)
            {
                _outbox.AddEvent("tamper.service_config", "critical", new { violations = v });
                await ServiceGuard.ReapplyAsync(_run, AgentPaths.ServiceName);
            }
            _lastViolationKey = vkey;
        }
        catch (Exception ex) { _log.LogWarning("tamper check: {M}", ex.Message); }
    }
}
