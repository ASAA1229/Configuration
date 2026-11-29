using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Cfg.Agent.Core;
using Microsoft.Win32;

namespace Cfg.Agent.Apps;

public sealed record InstalledApp(string Name, string Version, string Publisher, string Source)
{
    public string Key => $"{Name}|{Version}|{Source}".ToLowerInvariant();
    public string? UninstallString { get; init; }
    public string? QuietUninstallString { get; init; }
}

/// <summary>Read-only registry abstraction so parsing can be tested with fixture .reg exports.</summary>
public interface IRegReader
{
    IEnumerable<string> SubKeys(string path);
    object? Value(string path, string name);
}

public sealed class WinRegReader(RegistryKey root) : IRegReader
{
    public IEnumerable<string> SubKeys(string path) { using var k = root.OpenSubKey(path); return k?.GetSubKeyNames() ?? []; }
    public object? Value(string path, string name) { using var k = root.OpenSubKey(path); return k?.GetValue(name); }
}

/// <summary>Parses a .reg export (text) into an IRegReader. Handles REG_SZ and REG_DWORD; other types are ignored.</summary>
public sealed class RegExportReader : IRegReader
{
    readonly Dictionary<string, Dictionary<string, object>> _keys = new(StringComparer.OrdinalIgnoreCase);
    readonly string _rootPrefix;

    /// <param name="rootPrefix">e.g. HKEY_LOCAL_MACHINE: stripped from key names so paths are relative like a RegistryKey root.</param>
    public RegExportReader(string regText, string rootPrefix)
    {
        _rootPrefix = rootPrefix.TrimEnd('\\') + "\\";
        Dictionary<string, object>? cur = null;
        var lines = regText.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var k = line[1..^1];
                if (k.StartsWith(_rootPrefix, StringComparison.OrdinalIgnoreCase)) k = k[_rootPrefix.Length..];
                else if (string.Equals(k, _rootPrefix.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) k = "";
                else { cur = null; continue; }
                if (!_keys.TryGetValue(k, out cur)) _keys[k] = cur = new(StringComparer.OrdinalIgnoreCase);
                continue;
            }
            if (cur == null || line.Length == 0 || line.StartsWith(';')) continue;
            var m = Regex.Match(line, "^(?:\"((?:[^\"\\\\]|\\\\.)*)\"|@)=(.*)$");
            if (!m.Success) continue;
            var name = m.Groups[1].Success ? Unescape(m.Groups[1].Value) : "";
            var val = m.Groups[2].Value.Trim();
            if (val.StartsWith('"') && val.EndsWith('"') && val.Length >= 2) cur[name] = Unescape(val[1..^1]);
            else if (val.StartsWith("dword:", StringComparison.OrdinalIgnoreCase)) cur[name] = unchecked((int)Convert.ToUInt32(val[6..], 16));
            else while (val.EndsWith('\\') && i + 1 < lines.Length) { val = lines[++i].Trim(); } // skip multi-line hex values
        }
    }

    static string Unescape(string s) => Regex.Replace(s, @"\\(.)", "$1");

    public IEnumerable<string> SubKeys(string path)
    {
        var prefix = path.Length == 0 ? "" : path.TrimEnd('\\') + "\\";
        return _keys.Keys.Where(k => k.Length > prefix.Length && k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .Select(k => k[prefix.Length..].Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    public object? Value(string path, string name) => _keys.TryGetValue(path, out var k) && k.TryGetValue(name, out var v) ? v : null;
}

public static class InventoryParser
{
    public const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    public const string UninstallPath32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    static readonly string[] Hidden = ["Update", "Security Update", "Hotfix", "Service Pack", "Update Rollup"];

    public static List<InstalledApp> ReadUninstall(IRegReader r, string uninstallPath, string source)
    {
        var apps = new List<InstalledApp>();
        foreach (var sub in r.SubKeys(uninstallPath))
        {
            var p = uninstallPath + "\\" + sub;
            var name = (r.Value(p, "DisplayName") as string)?.Trim();
            if (string.IsNullOrEmpty(name)) continue;
            if (r.Value(p, "SystemComponent") is int sc && sc == 1) continue;
            if (r.Value(p, "ParentKeyName") is string { Length: > 0 }) continue;
            if (r.Value(p, "ReleaseType") is string rt && Hidden.Contains(rt, StringComparer.OrdinalIgnoreCase)) continue;
            apps.Add(new InstalledApp(name, (r.Value(p, "DisplayVersion") as string)?.Trim() ?? "", (r.Value(p, "Publisher") as string)?.Trim() ?? "", source)
            {
                UninstallString = r.Value(p, "UninstallString") as string,
                QuietUninstallString = r.Value(p, "QuietUninstallString") as string,
            });
        }
        return apps;
    }

    /// <summary>Parses `Get-AppxPackage | Select Name,Version,Publisher | ConvertTo-Json` (single object or array).</summary>
    public static List<InstalledApp> ParseMsixJson(string json)
    {
        var list = new List<InstalledApp>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        var n = JsonNode.Parse(json);
        IEnumerable<JsonNode?> items = n is JsonArray a ? a : [n];
        foreach (var i in items)
        {
            if (i is not JsonObject o || (string?)o["Name"] is not { Length: > 0 } name) continue;
            var pub = (string?)o["Publisher"] ?? "";
            var cn = Regex.Match(pub, @"CN=([^,]+)");
            list.Add(new InstalledApp(name, (string?)o["Version"] ?? "", cn.Success ? cn.Groups[1].Value : pub, "msix"));
        }
        return list;
    }

    public static List<InstalledApp> Dedupe(IEnumerable<InstalledApp> apps) =>
        apps.GroupBy(a => a.Key).Select(g => g.First()).OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
}

public sealed record InventoryDiff(List<InstalledApp> Added, List<InstalledApp> Removed)
{
    public static InventoryDiff Compute(IEnumerable<InstalledApp> before, IEnumerable<InstalledApp> after)
    {
        var b = before.ToDictionary(a => a.Key, a => a); var a2 = after.ToDictionary(a => a.Key, a => a);
        return new InventoryDiff(a2.Where(k => !b.ContainsKey(k.Key)).Select(k => k.Value).ToList(), b.Where(k => !a2.ContainsKey(k.Key)).Select(k => k.Value).ToList());
    }
}

public interface IInventorySource { Task<List<InstalledApp>> CollectAsync(CancellationToken ct); }

public sealed class WindowsInventory(IProcessRunner runner) : IInventorySource
{
    const string MsixScript = "$ErrorActionPreference='SilentlyContinue'; Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' } | Select-Object Name,Version,Publisher | ConvertTo-Json -Compress";

    public async Task<List<InstalledApp>> CollectAsync(CancellationToken ct)
    {
        var apps = new List<InstalledApp>();
        using (var h64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        {
            var rd = new WinRegReader(h64);
            apps.AddRange(InventoryParser.ReadUninstall(rd, InventoryParser.UninstallPath, "hklm-64"));
            apps.AddRange(InventoryParser.ReadUninstall(rd, InventoryParser.UninstallPath32, "hklm-32"));
        }
        using (var hu = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
        {
            foreach (var sid in hu.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
            {
                try { apps.AddRange(InventoryParser.ReadUninstall(new WinRegReader(hu), sid + "\\" + InventoryParser.UninstallPath, "hku:" + sid)); }
                catch (Exception) { /* hive not accessible */ }
            }
        }
        try
        {
            var r = await ProcessRunner.RunPowerShell(runner, MsixScript, TimeSpan.FromSeconds(90), ct);
            if (r.ExitCode == 0) apps.AddRange(InventoryParser.ParseMsixJson(r.Output));
        }
        catch (Exception) { }
        return InventoryParser.Dedupe(apps);
    }
}

/// <summary>Signals when the Uninstall keys change (RegNotifyChangeKeyValue), so a scan runs promptly; polling remains the fallback.</summary>
public sealed class RegistryChangeWatcher : IDisposable
{
    readonly List<Thread> _threads = new(); readonly CancellationTokenSource _cts = new();
    public event Action? Changed;

    public void Start()
    {
        foreach (var (hive, view, path) in new[] {
            (RegistryHive.LocalMachine, RegistryView.Registry64, InventoryParser.UninstallPath),
            (RegistryHive.LocalMachine, RegistryView.Registry64, InventoryParser.UninstallPath32) })
        {
            var t = new Thread(() => Watch(hive, view, path)) { IsBackground = true, Name = "reg-watch" };
            t.Start(); _threads.Add(t);
        }
    }

    void Watch(RegistryHive hive, RegistryView view, string path)
    {
        try
        {
            using var bk = RegistryKey.OpenBaseKey(hive, view);
            using var key = bk.OpenSubKey(path);
            if (key == null) return;
            using var ev = new ManualResetEvent(false);
            while (!_cts.IsCancellationRequested)
            {
                ev.Reset();
                if (Native.RegNotifyChangeKeyValue(key.Handle, true, 5, ev.SafeWaitHandle.DangerousGetHandle(), true) != 0) return;
                var i = WaitHandle.WaitAny([ev, _cts.Token.WaitHandle]);
                if (i == 0) Changed?.Invoke();
            }
        }
        catch (Exception) { }
    }

    public void Dispose() { _cts.Cancel(); }
}
