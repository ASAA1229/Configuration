using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Cfg.Agent.Apps;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Net;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Packages;

public sealed record InstallOutcome(string Status, string Detail);

public sealed class PackageManager
{
    static readonly HashSet<string> SafeSwitches = new(StringComparer.OrdinalIgnoreCase)
        { "/S", "/silent", "/verysilent", "/quiet", "/qn", "/q", "/passive", "/norestart", "/noreboot", "/sp-", "/suppressmsgboxes", "/nocancel", "/allusers" };
    const long MaxPackageBytes = 2L * 1024 * 1024 * 1024;

    readonly AgentPaths _paths; readonly StateStore _store; readonly ILogger _log; readonly IProcessRunner _run;
    readonly IAuthenticode _auth; readonly IInventorySource _inv; readonly SemaphoreSlim _gate = new(1, 1);

    public PackageManager(AgentPaths paths, StateStore store, ILogger log, IProcessRunner run, IAuthenticode auth, IInventorySource inv)
    { _paths = paths; _store = store; _log = log; _run = run; _auth = auth; _inv = inv; }

    /// <summary>Server-supplied silent args are unsigned, so only a fixed allowlist of switches is accepted.</summary>
    public static string[] SafeArgs(string? requested, string installerType)
    {
        var def = installerType.Equals("msi", StringComparison.OrdinalIgnoreCase) ? new[] { "/qn", "/norestart" } : new[] { "/S" };
        if (string.IsNullOrWhiteSpace(requested)) return def;
        var toks = requested.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return toks.All(SafeSwitches.Contains) ? toks : def;
    }

    public static bool Succeeded(int exit) => exit is 0 or 3010 or 1641;

    public async Task<InstallOutcome> InstallAsync(AssignedPackage pkg, ApiClient api, byte[] serverKey, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (!Regex.IsMatch(pkg.PackageId, "^[A-Za-z0-9._-]{1,64}$") || !Regex.IsMatch(pkg.Version, "^[A-Za-z0-9._+-]{1,64}$"))
                return new("failed", "invalid package id or version");
            var type = pkg.InstallerType.ToLowerInvariant();
            if (type is not ("msi" or "exe" or "msix")) return new("failed", "unsupported installer type " + pkg.InstallerType);
            try { PackageVerifier.VerifyManifestSignature(pkg, pkg.Signature, serverKey); }
            catch (PackageVerificationException ex) { return new("failed", ex.Message); }

            var dir = Path.Combine(_paths.Packages, pkg.PackageId, pkg.Version);
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "installer." + type);
            var stage = Path.Combine(_paths.Staging, Guid.NewGuid().ToString("N") + ".part");
            try
            {
                var (status, sha, size, headers) = await api.DownloadAsync($"/api/v1/agent/packages/{Uri.EscapeDataString(pkg.PackageId)}/download", stage,
                    pkg.Size > 0 ? pkg.Size : MaxPackageBytes, ct);
                if (status != HttpStatusCode.OK) return new("failed", $"download returned {(int)status}");
                headers.TryGetValue("X-Package-Sha256", out var hSha); headers.TryGetValue("X-Package-Signature", out var hSig);
                PackageVerifier.Verify(pkg, stage, sha, size, hSha, hSig, serverKey, _auth);
                File.Move(stage, file, overwrite: true);
            }
            catch (PackageVerificationException ex) { return new("failed", "verification failed: " + ex.Message); }
            catch (ApiUnavailableException) { return new("failed", "server unreachable during download"); }
            catch (InvalidDataException ex) { return new("failed", ex.Message); }
            finally { try { File.Delete(stage); } catch { } }

            var st = _store.Load();
            st.Packages.TryGetValue(pkg.PackageId, out var prev);
            var outcome = await RunInstallAndDetect(pkg, file, type, ct);
            if (outcome.Status == "installed")
            {
                _store.Update(s =>
                {
                    s.Packages[pkg.PackageId] = new InstalledPackage
                    {
                        PackageId = pkg.PackageId, Name = pkg.DetectionName ?? pkg.Name ?? pkg.PackageId, Version = pkg.Version, InstallerType = type,
                        File = file, Sha256 = pkg.Sha256, InstalledAt = DateTimeOffset.UtcNow,
                        PreviousVersion = prev?.Version, PreviousFile = prev?.File, PreviousSha256 = prev?.Sha256, PreviousInstallerType = prev?.InstallerType,
                    };
                });
                return outcome;
            }
            // failure: roll back to the previous version when we have one
            if (prev != null && File.Exists(prev.File) && PackageVerifier.Sha256File(prev.File) == prev.Sha256)
            {
                _log.LogWarning("install of {Id} {V} failed ({D}); rolling back to {P}", pkg.PackageId, pkg.Version, outcome.Detail, prev.Version);
                var prevPkg = new AssignedPackage { PackageId = prev.PackageId, Name = prev.Name, Version = prev.Version, InstallerType = prev.InstallerType, DetectionName = prev.Name };
                var rb = await RunInstallAndDetect(prevPkg, prev.File, prev.InstallerType, ct);
                return rb.Status == "installed"
                    ? new("rolled_back", $"{outcome.Detail}; restored {prev.Version}")
                    : new("failed", $"{outcome.Detail}; rollback to {prev.Version} also failed: {rb.Detail}");
            }
            return outcome;
        }
        finally { _gate.Release(); }
    }

    async Task<InstallOutcome> RunInstallAndDetect(AssignedPackage pkg, string file, string type, CancellationToken ct)
    {
        // re-hash immediately before execution (the packages directory is admin-only, this narrows the TOCTOU window further)
        if (pkg.Sha256.Length > 0 && PackageVerifier.Sha256File(file) != pkg.Sha256) return new("failed", "installer changed on disk");
        ProcResult r;
        try
        {
            r = type switch
            {
                "msi" => await _run.RunAsync(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                    ["/i", file, .. SafeArgs(pkg.SilentArgs, "msi"), "/l*v", Path.Combine(_paths.Logs, $"msi-{pkg.PackageId}.log")], TimeSpan.FromMinutes(30), ct),
                "msix" => await ProcessRunner.RunPowerShell(_run, "Add-AppxPackage -ErrorAction Stop -Path '" + file.Replace("'", "''") + "'", TimeSpan.FromMinutes(15), ct),
                _ => await _run.RunAsync(file, SafeArgs(pkg.SilentArgs, "exe"), TimeSpan.FromMinutes(30), ct),
            };
        }
        catch (Exception ex) { return new("failed", "could not run installer: " + ex.Message); }
        if (r.TimedOut) return new("failed", "installer timed out");
        if (!Succeeded(r.ExitCode)) return new("failed", $"installer exit code {r.ExitCode}");
        return await DetectAsync(pkg, ct);
    }

    /// <summary>Detection rule: the product must appear in inventory (name match; version must match when parseable).</summary>
    public async Task<InstallOutcome> DetectAsync(AssignedPackage pkg, CancellationToken ct)
    {
        var name = pkg.DetectionName ?? pkg.Name;
        if (name == null) return new("installed", "installer succeeded (no detection rule supplied)");
        var apps = await _inv.CollectAsync(ct);
        var hit = apps.FirstOrDefault(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (hit == null) return new("failed", "detection failed: product not found after install");
        if (Version.TryParse(hit.Version, out var have) && Version.TryParse(pkg.Version, out var want) && have < want)
            return new("failed", $"detection failed: found {hit.Version}, expected {pkg.Version}");
        return new("installed", "detected " + hit.Version);
    }

    /// <summary>Uninstall a package the agent itself installed, using the product's registered uninstaller.</summary>
    public async Task<InstallOutcome> UninstallAsync(string packageId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var st = _store.Load();
            if (!st.Packages.TryGetValue(packageId, out var ip)) return new("failed", "not installed by this agent");
            var apps = await _inv.CollectAsync(ct);
            var app = apps.FirstOrDefault(a => a.Name.Equals(ip.Name, StringComparison.OrdinalIgnoreCase));
            if (app == null) { _store.Update(s => s.Packages.Remove(packageId)); return new("uninstalled", "already absent"); }
            var cmd = BuildUninstall(app);
            if (cmd == null) return new("failed", "no safe uninstall command registered");
            var r = await _run.RunAsync(cmd.Value.File, cmd.Value.Args, TimeSpan.FromMinutes(30), ct);
            if (!Succeeded(r.ExitCode)) return new("failed", $"uninstaller exit code {r.ExitCode}");
            _store.Update(s => s.Packages.Remove(packageId));
            return new("uninstalled", "removed");
        }
        finally { _gate.Release(); }
    }

    public static (string File, string[] Args)? BuildUninstall(InstalledApp app)
    {
        var u = app.UninstallString ?? "";
        var g = Regex.Match(u, @"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}");
        if (u.Contains("msiexec", StringComparison.OrdinalIgnoreCase) && g.Success)
            return (Path.Combine(Environment.SystemDirectory, "msiexec.exe"), ["/x", g.Value, "/qn", "/norestart"]);
        var q = app.QuietUninstallString;
        if (string.IsNullOrWhiteSpace(q)) return null;
        string file, rest;
        if (q.StartsWith('"')) { var e = q.IndexOf('"', 1); if (e < 0) return null; file = q[1..e]; rest = q[(e + 1)..]; }
        else { var sp = q.IndexOf(' '); file = sp < 0 ? q : q[..sp]; rest = sp < 0 ? "" : q[sp..]; }
        if (!Path.IsPathFullyQualified(file) || !File.Exists(file)) return null;
        return (file, rest.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    public async Task ReportStatusAsync(Outbox outbox, string packageId, string version, InstallOutcome o, CancellationToken ct)
    {
        var body = new JsonObject { ["packageId"] = packageId, ["version"] = version, ["status"] = o.Status, ["detail"] = o.Detail }.ToJsonString();
        await outbox.SendOrQueueAsync("install-status", "/api/v1/agent/install-status", body, ct);
    }
}
