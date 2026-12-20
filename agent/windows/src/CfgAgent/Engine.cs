using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Ipc;
using Cfg.Agent.Net;
using Cfg.Agent.Packages;
using Cfg.Agent.Policy;
using Cfg.Agent.Session;
using Cfg.Agent.Settings;
using Cfg.Agent.Update;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent;

public sealed class EngineOptions
{
    public IDeviceSigner? Signer { get; init; }
    public HttpMessageHandler? Handler { get; init; }
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan UpdateCheckInterval { get; init; } = TimeSpan.FromHours(6);
    public IProtector Protector { get; init; } = new DpapiProtector();
    /// <summary>Registry access for the registry policy; tests pass a fake. Default: the real HKLM (64-bit view).</summary>
    public IRegistryAccess Registry { get; init; } = new WindowsRegistryAccess();
    /// <summary>`run --console`: the agent never starts a self-update swap (that is a service/admin operation).</summary>
    public bool ConsoleMode { get; init; }
}

/// <summary>Orchestrates one sync cycle: policy, compliance, inventory, app evaluation, report, packages, update. Privileged work happens only here, in the service.</summary>
public sealed class AgentEngine : IStatusProvider
{
    readonly AgentPaths _paths; readonly StateStore _store; readonly ILogger _log; readonly IProcessRunner _run;
    readonly IFactsProvider _facts; readonly IInventorySource _inv; readonly EngineOptions _opt;
    readonly PolicyService _policy; readonly PackageManager _pkgs; readonly SelfUpdater _updater;
    public Outbox Outbox { get; }
    ApiClient? _api; string? _apiKey; IDeviceSigner? _signer;
    List<InstalledApp>? _lastInventory;
    readonly HashSet<string> _reportedFindings = new();
    readonly ConcurrentQueue<string> _installRequests = new();
    volatile EnforcementDecision _decision = new(false, "audit", "no policy yet");
    volatile EnforcementDecision _registryDecision = new(false, "audit", "no policy yet");
    volatile EffectivePolicy _effective = EffectivePolicy.Default;
    List<CheckResult> _checks = new();
    string _syncState = "never";

    public EnforcementDecision Decision => _decision;
    public EnforcementDecision RegistryDecision => _registryDecision;
    public EffectivePolicy Effective => _effective;
    public IReadOnlyList<CheckResult> Checks => _checks;
    public bool WakeRequested { get; set; }

    public AgentEngine(AgentPaths paths, StateStore store, ILogger log, IProcessRunner run, IFactsProvider facts, IInventorySource inv, IAuthenticode auth, EngineOptions? opt = null)
    {
        _paths = paths; _store = store; _log = log; _run = run; _facts = facts; _inv = inv; _opt = opt ?? new();
        Directory.CreateDirectory(paths.Queue);
        Outbox = new Outbox(new OfflineQueue(paths.Queue, _opt.Protector, 500), () => _api, log);
        _policy = new PolicyService(store, log, Outbox);
        _pkgs = new PackageManager(paths, store, log, run, auth, inv);
        _updater = new SelfUpdater(paths, log, Outbox);
    }


    ApiClient? Client(AgentState st)
    {
        if (st.Server == null || st.DeviceId == null) return null;
        var key = st.Server + "|" + st.DeviceId;
        if (_api != null && _apiKey == key) return _api;
        _signer ??= _opt.Signer ?? CngDeviceKey.TryOpen();
        if (_signer == null) { _log.LogError("device key not found"); return null; }
        _api?.Dispose();
        _api = new ApiClient(new ApiOptions
        {
            Server = st.Server, AllowLoopbackHttp = st.AllowLoopbackHttp, PinnedSpkiSha256 = st.PinnedCertSpkiSha256, BaseDelay = _opt.RetryDelay,
        }, _signer, st.DeviceId, _opt.Handler);
        _apiKey = key;
        return _api;
    }

    async Task SyncKeysAsync(ApiClient api, CancellationToken ct)
    {
        try
        {
            var r = await api.GetAsync("/api/v1/agent/keys", ct);
            if (!r.Ok) return;
            KeySetOutcome? outcome = null;
            _store.Update(s => outcome = KeyRollover.Apply(r.Text, s, DateTimeOffset.UtcNow));
            if (outcome == null || outcome.Kind == "no_change") return;
            Outbox.AddEvent(outcome.Rejected ? "key.rotation_rejected" : "key.rotation_" + outcome.Kind, outcome.Rejected ? "critical" : "info", new { detail = outcome.Detail });
        }
        catch (Exception ex) { _log.LogWarning("key set sync: {M}", ex.Message); }
    }

    byte[]? ServerKey(AgentState st) => st.ServerSigningPublicKeyPem == null ? null : Ed25519.ParseSpkiPem(st.ServerSigningPublicKeyPem);

    static string? Read(string path) { try { return File.Exists(path) ? File.ReadAllText(path) : null; } catch (Exception) { return null; } }

    public void RefreshEnforcement()
    {
        var st = _store.Load();
        // Any trusted server key may have signed an emergency override (pinned key, or the next key once active).
        EnforcementDecision d = new(false, "audit", "no policy yet"), rd = d;
        // The registry policy has its own mode but the same override / recovery gates.
        var regView = new EffectivePolicy { EnforceMode = _effective.RegistryEnforce, OverrideEnvelope = _effective.OverrideEnvelope };
        foreach (var k in KeyRollover.TrustedKeys(st, DateTimeOffset.UtcNow).Cast<byte[]?>().DefaultIfEmpty(null))
        {
            d = EnforcementGate.Decide(_effective, k, st.DeviceId, DateTimeOffset.UtcNow, Read(_paths.OverrideFile), Read(_paths.RecoveryFlag));
            rd = EnforcementGate.Decide(regView, k, st.DeviceId, DateTimeOffset.UtcNow, Read(_paths.OverrideFile), Read(_paths.RecoveryFlag));
            if (d.Mode == "override" || rd.Mode == "override") break;
        }
        if (rd.Mode != _registryDecision.Mode) Outbox.AddEvent("registry.mode", rd.Mode == "enforce" ? "warning" : "info", new { mode = rd.Mode, reason = rd.Reason });
        _registryDecision = rd;
        if (d.Mode != _decision.Mode) Outbox.AddEvent("enforcement.mode", d.Mode == "enforce" ? "warning" : "info", new { mode = d.Mode, reason = d.Reason });
        _decision = d;
    }

    /// <returns>how long to wait before the next cycle</returns>
    public async Task<TimeSpan> RunCycleAsync(CancellationToken ct)
    {
        var normal = TimeSpan.FromMinutes(15); var retry = TimeSpan.FromSeconds(60);
        var st = _store.Load();
        var api = Client(st);
        if (api == null) return retry;
        _updater.ReportJournalOutcome();
        await SyncKeysAsync(api, ct); // server key roll-over announcement, before anything is verified this cycle
        st = _store.Load();

        SyncResult sync;
        try { sync = await _policy.SyncAsync(api, ct); } catch (Exception ex) { _log.LogError(ex, "policy sync"); sync = SyncResult.Offline; }
        _syncState = sync.ToString();
        if (sync == SyncResult.Pending) { _log.LogInformation("device not approved yet; waiting"); return retry; }
        st = _store.Load();
        var cached = _policy.LoadCached(st);
        _effective = cached?.Effective ?? EffectivePolicy.Default;
        RefreshEnforcement();

        // compliance
        try
        {
            var facts = await _facts.CollectAsync(ct);
            _checks = ComplianceEvaluator.Evaluate(facts, _effective);
            _store.Update(s => s.LastComplianceJson = JsonSerializer.Serialize(_checks));
        }
        catch (Exception ex) { _log.LogError(ex, "compliance"); }

        // registry policy: drift detection always; remediation only when the registry policy enforces (no override/recovery)
        try { ApplyRegistryPolicy(); } catch (Exception ex) { _log.LogError(ex, "registry"); }

        // inventory + evaluation
        List<InstalledApp> apps = _lastInventory ?? new();
        try
        {
            apps = MarkManaged(await _inv.CollectAsync(ct), st);
            if (_lastInventory != null)
            {
                var diff = InventoryDiff.Compute(_lastInventory, apps);
                foreach (var a in diff.Added) Outbox.AddEvent("app.installed", "info", new { a.Name, a.Version, a.Publisher, a.Source });
                foreach (var a in diff.Removed) Outbox.AddEvent("app.removed", "info", new { a.Name, a.Version, a.Publisher, a.Source });
            }
            _lastInventory = apps;
            foreach (var f in AppEvaluator.Evaluate(apps, _effective).Where(f => f.Verdict != AppEvaluator.Allowed))
            {
                if (!_reportedFindings.Add(f.App.Key + "|" + f.Verdict)) continue;
                Outbox.AddEvent("app." + f.Verdict, f.Verdict == AppEvaluator.Blocklisted ? "critical" : "warning",
                    new { f.App.Name, f.App.Version, f.App.Publisher, f.App.Source, f.Reason, mode = _decision.Mode });
            }
            if (_effective.Blocklist.Count > 0)
                File.WriteAllText(_paths.AppLockerAudit, AppLockerPolicyGenerator.Generate(_effective.Blocklist));
        }
        catch (Exception ex) { _log.LogError(ex, "inventory"); }

        // report
        var report = new JsonObject
        {
            ["inventory"] = new JsonObject { ["installedApps"] = new JsonArray(apps.Select(a => (JsonNode)new JsonObject { ["name"] = a.Name, ["version"] = a.Version, ["publisher"] = a.Publisher, ["source"] = a.Source }).ToArray()) },
            ["compliance"] = new JsonObject { ["checks"] = new JsonArray(_checks.Select(c => (JsonNode)new JsonObject { ["id"] = c.Id, ["status"] = c.Status, ["detail"] = c.Detail }).ToArray()) },
            ["agentVersion"] = SelfUpdater.CurrentVersion.ToString(3),
        };
        await Outbox.SendOrQueueAsync("report", "/api/v1/agent/report", report.ToJsonString(), ct);

        // packages
        try { await ProcessPackagesAsync(api, st, ct); } catch (Exception ex) { _log.LogError(ex, "packages"); }

        // self-update
        try
        {
            var keys = KeyRollover.TrustedKeys(st, DateTimeOffset.UtcNow);
            if (keys.Count > 0 && !_opt.ConsoleMode && sync != SyncResult.Offline && (st.LastUpdateCheck == null || DateTimeOffset.UtcNow - st.LastUpdateCheck > _opt.UpdateCheckInterval))
            {
                _store.Update(s => s.LastUpdateCheck = DateTimeOffset.UtcNow);
                await _updater.CheckAsync(api, keys, st.DeviceId!, ct);
            }
        }
        catch (Exception ex) { _log.LogError(ex, "update"); }

        await Outbox.FlushAsync(ct);
        return sync == SyncResult.Offline ? retry : normal;
    }

    void ApplyRegistryPolicy()
    {
        var rules = _effective.RegistryRules;
        if (rules == null || rules.Count == 0) return;
        var enforcing = _registryDecision.Enforcing;
        RegistryOutcome? outcome = null;
        _store.Update(s => outcome = RegistryEnforcer.Apply(rules, _opt.Registry, enforcing, s.RegistryJournal, DateTimeOffset.UtcNow));
        foreach (var f in outcome!.Before.Where(f => f.State != "compliant"))
            if (_reportedFindings.Add("reg|" + f.Key + "|" + f.State + "|" + f.Actual))
                Outbox.AddEvent(f.State == "rejected" ? "registry.rule_rejected" : "registry.drift", f.State == "rejected" ? "error" : "warning",
                    new { key = f.Key, state = f.State, expected = f.Expected, actual = f.Actual, detail = f.Detail, mode = _registryDecision.Mode });
        foreach (var f in outcome.Remediated) Outbox.AddEvent("registry.remediated", "info", new { key = f.Key, expected = f.Expected, previous = f.Actual });
        foreach (var f in outcome.Failed) Outbox.AddEvent("registry.remediation_failed", "error", new { key = f.Key, detail = f.Detail });
        _checks = _checks.Where(c => c.Id != RegistryEnforcer.CheckId).Append(RegistryEnforcer.ToCheck(outcome, _registryDecision.Mode)).ToList();
        _store.Update(s => s.LastComplianceJson = JsonSerializer.Serialize(_checks));
    }

    static List<InstalledApp> MarkManaged(List<InstalledApp> apps, AgentState st) =>
        apps.Select(a => st.Packages.Values.Any(p => p.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase)) ? a with { Source = "managed" } : a).ToList();

    async Task ProcessPackagesAsync(ApiClient api, AgentState st, CancellationToken ct)
    {
        var keys = KeyRollover.TrustedKeys(st, DateTimeOffset.UtcNow); if (keys.Count == 0) return;
        byte[] KeyFor(AssignedPackage p) { foreach (var k in keys) { try { PackageVerifier.VerifyManifestSignature(p, p.Signature, k); return k; } catch (Exception) { /* try the next trusted key */ } } return keys[0]; }
        var r = await api.GetAsync("/api/v1/agent/packages/assigned", ct);
        if (!r.Ok) return;
        _store.Update(s => s.LastAssignedJson = r.Text);
        var assigned = AssignedPackage.ParseList(r.Text);
        var requested = new HashSet<string>();
        while (_installRequests.TryDequeue(out var id)) requested.Add(id);
        var installed = _store.Load().Packages;
        foreach (var pkg in assigned)
        {
            if (installed.TryGetValue(pkg.PackageId, out var ip) && ip.Version == pkg.Version) continue;
            if (pkg.Optional && !requested.Contains(pkg.PackageId)) continue;
            await _pkgs.ReportStatusAsync(Outbox, pkg.PackageId, pkg.Version, new("installing", "starting"), ct);
            var o = await _pkgs.InstallAsync(pkg, api, KeyFor(pkg), ct);
            Outbox.AddEvent("package." + o.Status, o.Status == "installed" ? "info" : "warning", new { pkg.PackageId, pkg.Version, o.Detail });
            await _pkgs.ReportStatusAsync(Outbox, pkg.PackageId, pkg.Version, o, ct);
        }
        if (_effective.UninstallUnassigned && assigned.Count > 0)
            foreach (var id in installed.Keys.Where(k => assigned.All(a => a.PackageId != k)).ToList())
            {
                var o = await _pkgs.UninstallAsync(id, ct);
                await _pkgs.ReportStatusAsync(Outbox, id, installed[id].Version, o, ct);
            }
    }

    // ---- logon (CFG-09) ----
    public async Task OnLogonAsync(int sessionId, string user, CancellationToken ct)
    {
        var st = _store.Load();
        var rec = SessionEvaluator.Evaluate(user, sessionId, DateTimeOffset.UtcNow, st, _checks);
        _store.Update(s => s.LastSession = rec);
        Outbox.AddEvent("session.logon", rec.Managed ? "info" : "warning", new { user, sessionId, managed = rec.Managed, reasons = rec.Reasons });
        if (!rec.Managed && _effective.RestrictUnmanagedSessions) Outbox.AddEvent("session.unmanaged", "warning", new { user, restrictedManagedAccess = true });
        var portal = SessionEvaluator.PortalToLaunch(rec, _effective);
        if (portal != null && !Native.OpenUrlInUserSession((uint)sessionId, portal)) _log.LogWarning("could not launch company portal in session {S}", sessionId);
        try { await Outbox.FlushAsync(ct); } catch (Exception) { }
    }

    // ---- IPC ----
    public JsonObject Status()
    {
        var st = _store.Load();
        return new JsonObject
        {
            ["agentVersion"] = SelfUpdater.CurrentVersion.ToString(3), ["deviceId"] = st.DeviceId, ["enrollment"] = st.EnrollmentStatus,
            ["policyVersion"] = st.LastPolicyVersion, ["lastSync"] = st.LastPolicySyncAt?.ToString("O"), ["syncState"] = _syncState,
            ["enforcementMode"] = _decision.Mode, ["managedAccess"] = SessionEvaluator.ManagedAccessAllowed(st.LastSession, _effective),
            ["compliant"] = _checks.Count > 0 && ComplianceEvaluator.AllPass(_checks),
            ["checks"] = new JsonArray(_checks.Select(c => (JsonNode)new JsonObject { ["id"] = c.Id, ["status"] = c.Status, ["detail"] = c.Detail }).ToArray()),
            ["queued"] = Outbox.Queue.Count,
        };
    }

    public (bool Accepted, string Message) RequestInstall(string catalogId, string caller)
    {
        var st = _store.Load();
        if (st.EnrollmentStatus != "approved" || st.LastAssignedJson == null) return (false, "catalog unavailable");
        var hit = AssignedPackage.ParseList(st.LastAssignedJson).FirstOrDefault(p => p.PackageId == catalogId);
        if (hit == null) return (false, "item is not in the approved catalog");
        _installRequests.Enqueue(catalogId);
        WakeRequested = true;
        Outbox.AddEvent("package.install_requested", "info", new { catalogId, caller });
        return (true, "queued");
    }
}
