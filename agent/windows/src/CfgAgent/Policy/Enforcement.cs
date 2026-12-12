using System.Text.Json.Nodes;

namespace Cfg.Agent.Policy;

public sealed record EnforcementDecision(bool Enforcing, string Mode, string Reason);

/// <summary>
/// Decides whether blocking is active. Default is audit. Enforcement requires the signed policy to say
/// "enforce" AND no valid emergency override AND no active local admin recovery mode.
/// </summary>
public static class EnforcementGate
{
    public static readonly TimeSpan MaxRecovery = TimeSpan.FromHours(24);

    public static EnforcementDecision Decide(EffectivePolicy p, byte[]? serverKey, string? deviceId, DateTimeOffset now,
        string? overrideFileJson, string? recoveryFlagContent)
    {
        if (!p.EnforceMode) return new(false, "audit", "policy is in audit mode");
        if (RecoveryActive(recoveryFlagContent, now)) return new(false, "recovery", "local admin recovery mode active");
        if (serverKey != null)
        {
            var env = p.OverrideEnvelope;
            if (env == null && overrideFileJson != null) { try { env = JsonNode.Parse(overrideFileJson) as JsonObject; } catch (Exception) { } }
            var o = OverrideValidator.Validate(env, serverKey, deviceId, now);
            if (o.Active) return new(false, "override", $"emergency override until {o.ExpiresAt:O}");
            // a file-supplied token may differ from the policy one
            if (overrideFileJson != null && env == p.OverrideEnvelope)
            {
                try { var o2 = OverrideValidator.Validate(JsonNode.Parse(overrideFileJson) as JsonObject, serverKey, deviceId, now); if (o2.Active) return new(false, "override", $"emergency override until {o2.ExpiresAt:O}"); } catch (Exception) { }
            }
        }
        return new(true, "enforce", "policy enforce");
    }

    /// <summary>Recovery flag file content: an ISO-8601 expiry. Only admins can write the flag (ACL). Capped at 24h from now.</summary>
    public static bool RecoveryActive(string? content, DateTimeOffset now) =>
        content != null && DateTimeOffset.TryParse(content.Trim(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var exp)
        && exp > now && exp - now <= MaxRecovery + TimeSpan.FromMinutes(1);
}
