using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Cfg.Agent.Crypto;
using Cfg.Agent.Settings;

namespace Cfg.Agent.Policy;

public sealed record AppRule(string? Name, string? Publisher, string? Exe)
{
    public bool Matches(string? name, string? publisher, string? exe)
    {
        bool any = false;
        if (Name != null) { any = true; if (!Glob(Name, name)) return false; }
        if (Publisher != null) { any = true; if (!Glob(Publisher, publisher)) return false; }
        if (Exe != null) { any = true; if (!Glob(Exe, exe)) return false; }
        return any;
    }

    public static bool Glob(string pattern, string? value)
    {
        if (value == null) return false;
        var rx = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
        return Regex.IsMatch(value, rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    }

    public static AppRule? From(JsonNode? n) => n switch
    {
        JsonValue v when v.TryGetValue<string>(out var s) => s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? new AppRule(null, null, s) : new AppRule(s, null, null),
        JsonObject o => new AppRule((string?)o["name"], (string?)o["publisher"], (string?)o["exe"]),
        _ => null,
    };
}

/// <summary>
/// The agent's interpretation of the signed "policies" object. Unknown keys are ignored; anything
/// absent falls back to the safe default (audit mode, no restriction, no checks required).
/// Allowlist semantics (contract): absent = no restriction, present-but-empty = nothing allowed.
/// </summary>
public sealed class EffectivePolicy
{
    public string Version { get; init; } = "0";
    public bool EnforceMode { get; init; }
    public List<AppRule>? Allowlist { get; init; }
    public List<AppRule> Blocklist { get; init; } = new();
    public bool FlagUnmanagedInstalls { get; init; }
    public int? MinOsBuild { get; init; }
    public int? MaxScreenLockSeconds { get; init; }
    public int? MaxSignatureAgeDays { get; init; }
    public bool RequireDiskEncryption { get; init; } = true;
    public bool RequireDefender { get; init; } = true;
    public bool RequireFirewall { get; init; } = true;
    public bool BlockOnPendingReboot { get; init; }
    public List<string>? AllowedLocalAdmins { get; init; }
    public bool RestrictUnmanagedSessions { get; init; } = true;
    public string? PortalUrl { get; init; }
    public JsonObject? OverrideEnvelope { get; init; }
    public bool UninstallUnassigned { get; init; }
    /// <summary>Desired registry values (signed "registry" block). Null when no registry policy is assigned.</summary>
    public List<RegistryRule>? RegistryRules { get; init; }
    /// <summary>Registry policy mode is "enforce" (remediation still also needs no override and no recovery mode).</summary>
    public bool RegistryEnforce { get; init; }

    public static EffectivePolicy Default { get; } = new();

    public static EffectivePolicy Parse(string version, JsonNode? policies)
    {
        var root = policies as JsonObject ?? new JsonObject();
        var apps = root["apps"] as JsonObject ?? root["applications"] as JsonObject ?? new JsonObject();
        var comp = root["compliance"] as JsonObject ?? new JsonObject();
        var ses = root["session"] as JsonObject ?? new JsonObject();
        var reg = root["registry"] as JsonObject;
        List<AppRule>? allow = apps["allowlist"] is JsonArray al ? al.Select(AppRule.From).OfType<AppRule>().ToList() : null;
        var block = apps["blocklist"] is JsonArray bl ? bl.Select(AppRule.From).OfType<AppRule>().ToList() : new();
        var portal = (string?)ses["portalUrl"];
        if (portal != null && !(Uri.TryCreate(portal, UriKind.Absolute, out var pu) && pu.Scheme == Uri.UriSchemeHttps)) portal = null;
        return new EffectivePolicy
        {
            Version = version,
            EnforceMode = string.Equals((string?)apps["mode"], "enforce", StringComparison.OrdinalIgnoreCase),
            Allowlist = allow, Blocklist = block,
            FlagUnmanagedInstalls = (bool?)apps["flagUnmanagedInstalls"] ?? false,
            MinOsBuild = (int?)comp["minOsBuild"], MaxScreenLockSeconds = (int?)comp["maxScreenLockSeconds"],
            MaxSignatureAgeDays = (int?)comp["maxSignatureAgeDays"],
            RequireDiskEncryption = (bool?)comp["requireDiskEncryption"] ?? true,
            RequireDefender = (bool?)comp["requireDefender"] ?? true,
            RequireFirewall = (bool?)comp["requireFirewall"] ?? true,
            BlockOnPendingReboot = (bool?)comp["blockOnPendingReboot"] ?? false,
            AllowedLocalAdmins = comp["allowedLocalAdmins"] is JsonArray la ? la.Select(x => (string?)x).OfType<string>().ToList() : null,
            RestrictUnmanagedSessions = (bool?)ses["restrictUnmanaged"] ?? true,
            PortalUrl = portal,
            OverrideEnvelope = root["override"] as JsonObject,
            RegistryRules = reg?["values"] is JsonArray rv ? rv.Select(RegistryRule.From).OfType<RegistryRule>().ToList() : null,
            RegistryEnforce = reg != null && string.Equals((string?)reg["mode"], "enforce", StringComparison.OrdinalIgnoreCase),
            UninstallUnassigned = ((root["packages"] as JsonObject)?["uninstallUnassigned"] is JsonNode un && (bool?)un == true),
        };
    }
}

public sealed record VerifiedPolicy(string Version, DateTimeOffset IssuedAt, JsonNode? Policies, EffectivePolicy Effective);

public static class PolicyVerifier
{
    public static string CanonicalPayload(string version, string issuedAt, JsonNode? policies) =>
        Canonical.Serialize(new JsonObject { ["version"] = JsonValue.Create(version), ["issuedAt"] = issuedAt, ["policies"] = policies?.DeepClone() });

    /// <summary>Verifies the Ed25519 signature over canonical {version, issuedAt, policies}. Throws on any failure.</summary>
    public static VerifiedPolicy Verify(string envelopeJson, byte[] serverKey)
    {
        var env = JsonNode.Parse(envelopeJson) as JsonObject ?? throw new InvalidDataException("policy envelope is not an object");
        var sigB64 = (string?)env["signature"] ?? throw new InvalidDataException("policy has no signature");
        var versionNode = env["version"] ?? throw new InvalidDataException("policy has no version");
        // version may be a number or a string; canonicalise it exactly as received
        var payloadObj = new JsonObject { ["version"] = versionNode.DeepClone(), ["issuedAt"] = env["issuedAt"]?.DeepClone(), ["policies"] = env["policies"]?.DeepClone() };
        byte[] sig;
        try { sig = Convert.FromBase64String(sigB64); } catch (FormatException) { throw new InvalidDataException("policy signature is not base64"); }
        if (!Ed25519.Verify(serverKey, System.Text.Encoding.UTF8.GetBytes(Canonical.Serialize(payloadObj)), sig))
            throw new InvalidDataException("policy signature invalid");
        var version = versionNode.ToString();
        var issued = DateTimeOffset.Parse((string?)env["issuedAt"] ?? throw new InvalidDataException("policy has no issuedAt"), System.Globalization.CultureInfo.InvariantCulture);
        if (issued > DateTimeOffset.UtcNow.AddDays(1)) throw new InvalidDataException("policy issuedAt is in the future");
        return new VerifiedPolicy(version, issued, env["policies"], EffectivePolicy.Parse(version, env["policies"]));
    }

    /// <summary>Anti-rollback: a numeric version must not decrease; otherwise issuedAt must not move back.</summary>
    public static bool IsRollback(string? cachedVersion, DateTimeOffset? cachedIssuedAt, VerifiedPolicy candidate)
    {
        if (cachedVersion == null) return false;
        if (long.TryParse(cachedVersion, out var a) && long.TryParse(candidate.Version, out var b)) return b < a;
        return cachedIssuedAt != null && candidate.IssuedAt < cachedIssuedAt;
    }
}

public sealed record OverrideStatus(bool Active, string? Reason, DateTimeOffset? ExpiresAt);

/// <summary>Emergency override: Ed25519-signed token, max lifetime 72 hours, optional deviceId scope.</summary>
public static class OverrideValidator
{
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(72);

    /// <param name="envelope">{ "token": {issuedAt?, expiresAt, deviceId?, reason?, nonce?}, "signature": "base64" }</param>
    public static OverrideStatus Validate(JsonObject? envelope, byte[] serverKey, string? deviceId, DateTimeOffset now)
    {
        try
        {
            if (envelope?["token"] is not JsonObject token || (string?)envelope["signature"] is not { } sigB64) return new(false, null, null);
            if (!Ed25519.Verify(serverKey, System.Text.Encoding.UTF8.GetBytes(Canonical.Serialize(token)), Convert.FromBase64String(sigB64)))
                return new(false, "bad signature", null);
            var exp = DateTimeOffset.Parse((string)token["expiresAt"]!, System.Globalization.CultureInfo.InvariantCulture);
            var issued = token["issuedAt"] is { } i ? DateTimeOffset.Parse((string)i!, System.Globalization.CultureInfo.InvariantCulture) : (DateTimeOffset?)null;
            if (exp <= now) return new(false, "expired", exp);
            if (exp - (issued ?? now) > MaxLifetime) return new(false, "lifetime exceeds 72h", exp);
            if (issued > now.AddMinutes(5)) return new(false, "issued in the future", exp);
            if ((string?)token["deviceId"] is { } d && d != deviceId) return new(false, "different device", exp);
            return new(true, (string?)token["reason"], exp);
        }
        catch (Exception) { return new(false, "malformed", null); }
    }
}
