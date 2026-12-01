using System.Diagnostics;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Net;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Update;

public sealed record UpdateManifest(string Version, string Url, string Sha256, string Signature, int Rollout)
{
    public static UpdateManifest? Parse(string json)
    {
        try
        {
            var o = JsonNode.Parse(json) as JsonObject;
            if (o == null || (string?)o["version"] is not { } v || (string?)o["url"] is not { } u || (string?)o["sha256"] is not { } s || (string?)o["signature"] is not { } sig) return null;
            var ro = o["rollout"] switch { JsonValue x when x.TryGetValue<int>(out var i) => i, JsonObject ro2 => (int?)ro2["percent"] ?? 100, _ => 100 };
            return new UpdateManifest(v, u, s.ToLowerInvariant(), sig, Math.Clamp(ro, 0, 100));
        }
        catch (Exception) { return null; }
    }

    /// <summary>Signed payload: canonical {sha256, url, version} (documented assumption for contract v1).</summary>
    public string CanonicalPayload() => Canonical.Serialize(new JsonObject { ["version"] = Version, ["url"] = Url, ["sha256"] = Sha256 });

    public bool VerifySignature(byte[] serverKey)
    {
        try { return Ed25519.Verify(serverKey, Encoding.UTF8.GetBytes(CanonicalPayload()), Convert.FromBase64String(Signature)); }
        catch (FormatException) { return false; }
    }

    /// <summary>Deterministic staged rollout bucket 0..99 from the device id and target version.</summary>
    public bool InRollout(string deviceId)
    {
        var h = SHA256.HashData(Encoding.UTF8.GetBytes(deviceId + "|" + Version));
        return BitConverter.ToUInt32(h, 0) % 100 < Rollout;
    }
}

public static class UpdateDecider
{
    /// <summary>Only strictly newer, previously-unfailed versions inside the rollout, never a downgrade.</summary>
    public static bool ShouldUpdate(Version current, UpdateManifest m, string deviceId, ISet<string> badVersions) =>
        Version.TryParse(m.Version, out var v) && v > current && !badVersions.Contains(m.Version) && m.InRollout(deviceId);
}

public sealed class UpdateJournal
{
    public string FromVersion { get; set; } = "";
    public string ToVersion { get; set; } = "";
    public string NewFile { get; set; } = "";
    public string BackupFile { get; set; } = "";
    public string TargetExe { get; set; } = "";
    public string ServiceName { get; set; } = AgentPaths.ServiceName;
    public string HealthFile { get; set; } = "";
    public string BadVersionsFile { get; set; } = "";
    public int HealthTimeoutSeconds { get; set; } = 90;
    /// <summary>staged | committed | rolled_back | failed</summary>
    public string Status { get; set; } = "staged";
    public string? Detail { get; set; }
}

public interface IUpdateHost
{
    bool StopService(TimeSpan timeout);
    bool StartService(TimeSpan timeout);
    void Copy(string src, string dst);
    bool WaitHealthy(string version, DateTimeOffset since, TimeSpan timeout);
}

public static class UpdateSwapper
{
    /// <summary>Stop, back up, swap, start, health-check; restore the backup if the new version does not come up healthy.</summary>
    public static string Execute(UpdateJournal j, IUpdateHost host, Action<string>? log = null)
    {
        log ??= _ => { };
        var since = DateTimeOffset.UtcNow;
        if (!host.StopService(TimeSpan.FromSeconds(60))) { j.Status = "failed"; j.Detail = "could not stop service; nothing changed"; return j.Status; }
        bool swapped = false;
        try
        {
            host.Copy(j.TargetExe, j.BackupFile);
            host.Copy(j.NewFile, j.TargetExe);
            swapped = true;
            if (host.StartService(TimeSpan.FromSeconds(60)) && host.WaitHealthy(j.ToVersion, since, TimeSpan.FromSeconds(j.HealthTimeoutSeconds)))
            { j.Status = "committed"; j.Detail = "health check passed"; return j.Status; }
            j.Detail = "new version failed its health check";
        }
        catch (Exception ex) { j.Detail = "swap error: " + ex.Message; }

        // roll back
        try
        {
            host.StopService(TimeSpan.FromSeconds(30));
            if (swapped || File.Exists(j.BackupFile)) host.Copy(j.BackupFile, j.TargetExe);
            host.StartService(TimeSpan.FromSeconds(60));
            j.Status = "rolled_back";
            try { File.AppendAllText(j.BadVersionsFile, j.ToVersion + Environment.NewLine); } catch (Exception) { }
        }
        catch (Exception ex) { j.Status = "failed"; j.Detail += "; rollback error: " + ex.Message; }
        log(j.Status + ": " + j.Detail);
        return j.Status;
    }
}

public sealed class WindowsUpdateHost : IUpdateHost
{
    readonly string _service; readonly string _healthFile;
    public WindowsUpdateHost(string service, string healthFile) { _service = service; _healthFile = healthFile; }

    public bool StopService(TimeSpan t)
    {
        using var sc = new ServiceController(_service);
        if (sc.Status == ServiceControllerStatus.Stopped) return true;
        try { sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, t); } catch (Exception) { return false; }
        return sc.Status == ServiceControllerStatus.Stopped;
    }

    public bool StartService(TimeSpan t)
    {
        using var sc = new ServiceController(_service);
        try { sc.Start(); sc.WaitForStatus(ServiceControllerStatus.Running, t); } catch (Exception) { return false; }
        return true;
    }

    public void Copy(string src, string dst) => File.Copy(src, dst, true);

    public bool WaitHealthy(string version, DateTimeOffset since, TimeSpan timeout)
    {
        var end = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < end)
        {
            try
            {
                var n = JsonNode.Parse(File.ReadAllText(_healthFile));
                if (Version.TryParse((string?)n?["version"], out var hv) && Version.TryParse(version, out var tv) && hv == tv && DateTimeOffset.Parse((string)n!["at"]!) > since) return true;
            }
            catch (Exception) { }
            Thread.Sleep(2000);
        }
        return false;
    }
}

public sealed class SelfUpdater
{
    readonly AgentPaths _paths; readonly ILogger _log; readonly Outbox _outbox;
    public SelfUpdater(AgentPaths paths, ILogger log, Outbox outbox) { _paths = paths; _log = log; _outbox = outbox; }

    public static Version CurrentVersion => typeof(SelfUpdater).Assembly.GetName().Version ?? new Version(1, 0, 0);

    public ISet<string> BadVersions()
    {
        var f = Path.Combine(_paths.Root, "bad-versions.txt");
        return File.Exists(f) ? File.ReadAllLines(f).Select(l => l.Trim()).Where(l => l.Length > 0).ToHashSet() : new HashSet<string>();
    }

    public Task<bool> CheckAsync(ApiClient api, byte[] serverKey, string deviceId, CancellationToken ct) => CheckAsync(api, new[] { serverKey }, deviceId, ct);

    public async Task<bool> CheckAsync(ApiClient api, IReadOnlyList<byte[]> serverKeys, string deviceId, CancellationToken ct)
    {
        ApiResult r;
        try { r = await api.GetAsync("/api/v1/agent/update", ct); } catch (ApiUnavailableException) { return false; }
        if (!r.Ok) return false;
        var m = UpdateManifest.Parse(r.Text);
        if (m == null) return false;
        if (!serverKeys.Any(m.VerifySignature)) { _outbox.AddEvent("update.rejected", "critical", new { reason = "bad manifest signature", version = m.Version }); return false; }
        if (!UpdateDecider.ShouldUpdate(CurrentVersion, m, deviceId, BadVersions())) return false;
        // The backend (CFG-I04 live finding) offers a server-relative URL, which needs the device-signed request; absolute https URLs stay supported unsigned.
        var relative = m.Url.StartsWith("/api/v1/agent/update/", StringComparison.Ordinal) && !m.Url.Contains("..");
        if (!relative && !Uri.TryCreate(m.Url, UriKind.Absolute, out _)) return false;

        Directory.CreateDirectory(_paths.Staging);
        var staged = Path.Combine(_paths.Staging, $"CfgAgent-{m.Version}.exe");
        try
        {
            var (status, sha, _, _) = await api.DownloadAsync(m.Url, staged, 512L * 1024 * 1024, ct, signed: relative);
            if (status != System.Net.HttpStatusCode.OK || sha != m.Sha256)
            {
                File.Delete(staged);
                _outbox.AddEvent("update.rejected", "critical", new { reason = status == System.Net.HttpStatusCode.OK ? "sha256 mismatch" : "download failed", version = m.Version });
                return false;
            }
        }
        catch (Exception ex) when (ex is ApiUnavailableException or ArgumentException or InvalidDataException) { return false; }

        // If the running binary is Authenticode-signed, the update must be too.
        if (Native.VerifyAuthenticode(Environment.ProcessPath ?? "") == 0 && Native.VerifyAuthenticode(staged) != 0)
        {
            File.Delete(staged);
            _outbox.AddEvent("update.rejected", "critical", new { reason = "update is not Authenticode-signed", version = m.Version });
            return false;
        }

        var journal = new UpdateJournal
        {
            FromVersion = CurrentVersion.ToString(), ToVersion = m.Version, NewFile = staged,
            BackupFile = Path.Combine(_paths.Root, "CfgAgent.previous.exe"), TargetExe = _paths.ExePath,
            HealthFile = _paths.HealthFile, BadVersionsFile = Path.Combine(_paths.Root, "bad-versions.txt"),
        };
        File.WriteAllText(_paths.UpdateJournal, JsonSerializer.Serialize(journal));
        _outbox.AddEvent("update.staged", "info", new { from = journal.FromVersion, to = m.Version });
        await _outbox.FlushAsync(ct);
        // the helper is the staged (verified) binary; it outlives this service process
        Process.Start(new ProcessStartInfo(staged) { ArgumentList = { "swap", "--journal", _paths.UpdateJournal }, UseShellExecute = false, CreateNoWindow = true });
        return true;
    }

    /// <summary>After a swap, the (new or restored) service reports the outcome recorded by the helper.</summary>
    public void ReportJournalOutcome()
    {
        try
        {
            if (!File.Exists(_paths.UpdateJournal)) return;
            var j = JsonSerializer.Deserialize<UpdateJournal>(File.ReadAllText(_paths.UpdateJournal));
            if (j == null || j.Status == "staged") return;
            _outbox.AddEvent("update." + j.Status, j.Status == "committed" ? "info" : "critical", new { from = j.FromVersion, to = j.ToVersion, detail = j.Detail });
            File.Delete(_paths.UpdateJournal);
            if (j.Status == "committed") try { File.Delete(j.NewFile); } catch (Exception) { }
        }
        catch (Exception ex) { _log.LogWarning("journal: {M}", ex.Message); }
    }
}
