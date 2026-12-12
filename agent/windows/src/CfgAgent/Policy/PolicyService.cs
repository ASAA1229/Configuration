using System.Net;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Net;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Policy;

public enum SyncResult { Updated, Unchanged, Rejected, Pending, Offline, NotEnrolled }

public sealed class PolicyService
{
    readonly StateStore _store; readonly ILogger _log; readonly Outbox? _outbox;
    public PolicyService(StateStore store, ILogger log, Outbox? outbox = null) { _store = store; _log = log; _outbox = outbox; }

    /// <summary>The last verified policy from the offline cache (re-verified on every load), or defaults.</summary>
    public VerifiedPolicy? LoadCached(AgentState? st = null)
    {
        st ??= _store.Load();
        if (st.LastPolicyJson == null || st.ServerSigningPublicKeyPem == null) return null;
        try { return VerifyWithAny(st.LastPolicyJson, st); }
        catch (Exception ex) { _log.LogError(ex, "cached policy failed verification; ignoring it"); return null; }
    }

    /// <summary>Verifies with the pinned key, and with the announced next key once it is active (server key roll-over).</summary>
    static VerifiedPolicy VerifyWithAny(string envelopeJson, AgentState st)
    {
        Exception? last = null;
        foreach (var key in KeyRollover.TrustedKeys(st, DateTimeOffset.UtcNow))
        {
            try { return PolicyVerifier.Verify(envelopeJson, key); } catch (InvalidDataException ex) { last = ex; }
        }
        throw last ?? new InvalidDataException("no trusted server key");
    }

    public async Task<SyncResult> SyncAsync(ApiClient api, CancellationToken ct)
    {
        var st = _store.Load();
        if (st.DeviceId == null || st.ServerSigningPublicKeyPem == null) return SyncResult.NotEnrolled;
        ApiResult r;
        try { r = await api.GetAsync("/api/v1/agent/policy", ct); }
        catch (ApiUnavailableException) { return SyncResult.Offline; }

        if (r.Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.Conflict or HttpStatusCode.Locked or HttpStatusCode.NotFound)
        {
            var revoked = r.Text.Contains("revoked", StringComparison.OrdinalIgnoreCase) || r.Text.Contains("disabled", StringComparison.OrdinalIgnoreCase);
            _store.Update(s => s.EnrollmentStatus = revoked ? "revoked" : (s.EnrollmentStatus == "approved" ? "approved" : "pending_approval"));
            return SyncResult.Pending;
        }
        if (!r.Ok) return SyncResult.Offline;

        VerifiedPolicy v;
        try { v = VerifyWithAny(r.Text, st); }
        catch (Exception ex)
        {
            _log.LogError("policy rejected: {Msg}", ex.Message);
            _outbox?.AddEvent("policy.rejected", "critical", new { reason = ex.Message });
            return SyncResult.Rejected;
        }
        var cached = LoadCached(st);
        if (PolicyVerifier.IsRollback(st.LastPolicyVersion, cached?.IssuedAt, v))
        {
            _outbox?.AddEvent("policy.rollback_rejected", "warning", new { version = v.Version, current = st.LastPolicyVersion });
            return SyncResult.Rejected;
        }
        bool changed = st.LastPolicyVersion != v.Version;
        _store.Update(s => { s.LastPolicyJson = r.Text; s.LastPolicyVersion = v.Version; s.LastPolicySyncAt = DateTimeOffset.UtcNow; s.EnrollmentStatus = "approved"; });
        return changed ? SyncResult.Updated : SyncResult.Unchanged;
    }
}
