using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Policy;
using Microsoft.Win32;

namespace Cfg.Agent.Checks;

public sealed record CheckResult(string Id, string Status, string Detail);

/// <summary>Raw facts. Null means "could not be determined".</summary>
public sealed class ComplianceFacts
{
    public int? BitLockerProtectionStatus { get; set; }      // 0 off, 1 on, 2 unknown (Win32_EncryptableVolume)
    public bool? DefenderRealtime { get; set; }
    public int? DefenderSignatureAgeDays { get; set; }
    public bool? FirewallDomain { get; set; }
    public bool? FirewallPrivate { get; set; }
    public bool? FirewallPublic { get; set; }
    public int? OsBuild { get; set; }
    public int? ScreenLockSeconds { get; set; }
    public List<string>? LocalAdmins { get; set; }
    public bool? PendingReboot { get; set; }
}

public static class ComplianceEvaluator
{
    public const string DiskEncryption = "disk-encryption", DefenderRealtime = "defender-realtime", Firewall = "firewall",
        OsMinVersion = "os-min-version", ScreenLock = "screen-lock", LocalAdmin = "local-admin";

    static string Status(bool? ok) => ok == null ? "unknown" : ok.Value ? "pass" : "fail";

    public static List<CheckResult> Evaluate(ComplianceFacts f, EffectivePolicy p)
    {
        var r = new List<CheckResult>();

        // disk-encryption: BitLocker protection on the system volume
        r.Add(new(DiskEncryption, f.BitLockerProtectionStatus switch { 1 => "pass", null => "unknown", 2 => "unknown", _ => p.RequireDiskEncryption ? "fail" : "pass" },
            f.BitLockerProtectionStatus switch { 1 => "BitLocker protection on", 0 => "BitLocker protection off", null => "BitLocker status unavailable", _ => "BitLocker protection state unknown" }));

        // defender-realtime: real-time protection and signatures age
        {
            var det = new List<string>(); bool? ok = f.DefenderRealtime;
            det.Add(f.DefenderRealtime == null ? "real-time protection unknown" : f.DefenderRealtime.Value ? "real-time protection on" : "real-time protection off");
            if (p.MaxSignatureAgeDays is int max && f.DefenderSignatureAgeDays is int age)
            {
                det.Add($"signatures {age}d old (max {max}d)");
                if (age > max) ok = false;
            }
            else if (f.DefenderSignatureAgeDays is int a2) det.Add($"signatures {a2}d old");
            r.Add(new(DefenderRealtime, p.RequireDefender ? Status(ok) : "pass", string.Join("; ", det)));
        }

        // firewall: all three profiles
        {
            var profiles = new (string N, bool? V)[] { ("domain", f.FirewallDomain), ("private", f.FirewallPrivate), ("public", f.FirewallPublic) };
            var off = profiles.Where(x => x.V == false).Select(x => x.N).ToList();
            var unk = profiles.Where(x => x.V == null).Select(x => x.N).ToList();
            var st = off.Count > 0 ? "fail" : unk.Count > 0 ? "unknown" : "pass";
            r.Add(new(Firewall, p.RequireFirewall ? st : "pass", off.Count > 0 ? "disabled: " + string.Join(",", off) : unk.Count > 0 ? "unknown: " + string.Join(",", unk) : "all profiles enabled"));
        }

        // os-min-version: OS build vs policy minimum (and pending reboot when policy blocks on it)
        {
            bool? ok = p.MinOsBuild is int min && f.OsBuild is int b ? b >= min : (p.MinOsBuild == null ? true : null);
            var det = $"build {f.OsBuild?.ToString() ?? "?"}" + (p.MinOsBuild is int m ? $" (min {m})" : "");
            if (f.PendingReboot == true) { det += "; reboot pending"; if (p.BlockOnPendingReboot) ok = false; }
            r.Add(new(OsMinVersion, Status(ok), det));
        }

        // screen-lock
        {
            bool? ok = p.MaxScreenLockSeconds is int max
                ? (f.ScreenLockSeconds is int s ? s > 0 && s <= max : false)
                : true;
            r.Add(new(ScreenLock, Status(ok), f.ScreenLockSeconds is int s2 ? $"inactivity lock {s2}s" + (p.MaxScreenLockSeconds is int m2 ? $" (max {m2}s)" : "") : "no machine inactivity lock configured"));
        }

        // local-admin: membership vs allowed list (admin list absent => informational pass)
        {
            if (f.LocalAdmins == null) r.Add(new(LocalAdmin, "unknown", "local administrators unavailable"));
            else if (p.AllowedLocalAdmins == null) r.Add(new(LocalAdmin, "pass", $"{f.LocalAdmins.Count} members (no policy limit)"));
            else
            {
                var extra = f.LocalAdmins.Where(a => !p.AllowedLocalAdmins.Any(al => AppRule.Glob(al, a) || AppRule.Glob(al, a.Split('\\').Last()))).ToList();
                r.Add(new(LocalAdmin, extra.Count == 0 ? "pass" : "fail", extra.Count == 0 ? "only allowed members" : "unexpected: " + string.Join(",", extra)));
            }
        }
        return r;
    }

    public static bool AllPass(IEnumerable<CheckResult> checks) => checks.All(c => c.Status == "pass");
}

public interface IFactsProvider { Task<ComplianceFacts> CollectAsync(CancellationToken ct); }

public sealed class WindowsFactsProvider(IProcessRunner runner) : IFactsProvider
{
    // Constant script: no external input is ever interpolated.
    const string Script = @"
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$v=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter ""DriveLetter='$($env:SystemDrive)'""
$o.bitlocker = if($v){[int]$v.ProtectionStatus}else{$null}
$m=Get-MpComputerStatus
$o.defRt = if($m){[bool]$m.RealTimeProtectionEnabled}else{$null}
$o.defSigAge = if($m){[int]$m.AntivirusSignatureAge}else{$null}
$o.admins = @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { $_.Name })
$o | ConvertTo-Json -Compress";

    public async Task<ComplianceFacts> CollectAsync(CancellationToken ct)
    {
        var f = new ComplianceFacts();
        try
        {
            var r = await ProcessRunner.RunPowerShell(runner, Script, TimeSpan.FromSeconds(90), ct);
            if (r.ExitCode == 0) ApplyPowerShellJson(f, r.Output);
        }
        catch (Exception) { /* leave unknown */ }
        ApplyRegistry(f);
        return f;
    }

    public static void ApplyPowerShellJson(ComplianceFacts f, string json)
    {
        var n = JsonNode.Parse(json) as JsonObject; if (n == null) return;
        f.BitLockerProtectionStatus = (int?)n["bitlocker"];
        f.DefenderRealtime = (bool?)n["defRt"];
        f.DefenderSignatureAgeDays = (int?)n["defSigAge"];
        f.LocalAdmins = n["admins"] switch
        {
            JsonArray a => a.Select(x => (string?)x).OfType<string>().ToList(),
            JsonValue v when v.TryGetValue<string>(out var s) => [s],
            _ => null,
        };
    }

    static void ApplyRegistry(ComplianceFacts f)
    {
        using var hk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        bool? Fw(string profile) => hk.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}")?.GetValue("EnableFirewall") is int i ? i == 1 : null;
        f.FirewallDomain = Fw("DomainProfile"); f.FirewallPrivate = Fw("StandardProfile"); f.FirewallPublic = Fw("PublicProfile");
        using (var cv = hk.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            f.OsBuild = int.TryParse(cv?.GetValue("CurrentBuildNumber") as string, out var b) ? b : null;
        var sys = hk.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
        f.ScreenLockSeconds = sys?.GetValue("InactivityTimeoutSecs") is int s ? s : null;
        f.PendingReboot =
            hk.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") != null ||
            hk.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") != null ||
            hk.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager")?.GetValue("PendingFileRenameOperations") != null;
    }
}
