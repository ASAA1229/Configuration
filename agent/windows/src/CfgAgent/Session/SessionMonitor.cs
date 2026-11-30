using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Policy;

namespace Cfg.Agent.Session;

public static class SessionEvaluator
{
    /// <summary>
    /// Logon trust decision (CFG-09). The session is "managed" only when the device is enrolled+approved, a verified
    /// policy has been synced at least once, and no required compliance check is failing.
    /// </summary>
    public static SessionRecord Evaluate(string user, int sessionId, DateTimeOffset now, AgentState st, IReadOnlyList<CheckResult> checks)
    {
        var reasons = new List<string>();
        if (st.DeviceId == null) reasons.Add("device not enrolled");
        else if (st.EnrollmentStatus != "approved") reasons.Add($"device not trusted ({st.EnrollmentStatus})");
        if (st.LastPolicySyncAt == null) reasons.Add("no verified policy synced yet");
        var failing = checks.Where(c => c.Status == "fail").Select(c => c.Id).ToList();
        if (failing.Count > 0) reasons.Add("non-compliant: " + string.Join(",", failing));
        return new SessionRecord { User = user, SessionId = sessionId, At = now, Managed = reasons.Count == 0, Reasons = reasons };
    }

    /// <summary>The portal opens only for managed sessions with an https portal URL from the signed policy.</summary>
    public static Uri? PortalToLaunch(SessionRecord s, EffectivePolicy p) =>
        s.Managed && p.PortalUrl != null && Uri.TryCreate(p.PortalUrl, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? u : null;

    /// <summary>Managed app access is restricted when the session is unmanaged and policy says to restrict.</summary>
    public static bool ManagedAccessAllowed(SessionRecord? s, EffectivePolicy p) => s == null || s.Managed || !p.RestrictUnmanagedSessions;
}

/// <summary>Polls the console session (WTS). Fires when a different user becomes active on the console.</summary>
public sealed class SessionMonitor
{
    uint _lastSession = uint.MaxValue; string? _lastUser;
    public Func<int, string, Task>? OnLogon { get; set; }

    public async Task PollAsync()
    {
        var sid = Native.WTSGetActiveConsoleSessionId();
        if (sid == uint.MaxValue) { _lastSession = sid; _lastUser = null; return; }
        var user = Native.SessionUserName(sid);
        if (user == null) { _lastUser = null; return; }
        if (sid == _lastSession && user == _lastUser) return;
        _lastSession = sid; _lastUser = user;
        if (OnLogon != null) await OnLogon((int)sid, user);
    }
}
