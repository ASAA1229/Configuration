using System.Text.Json.Nodes;
using Cfg.Agent.Core;

namespace Cfg.Agent.Crypto;

/// <summary>Outcome of processing a server key set. Rejected means nothing was changed.</summary>
public sealed record KeySetOutcome(string Kind, string Detail)
{
    public bool Rejected => Kind == "rejected";
}

/// <summary>
/// Server signing-key roll-over (CFG-O05) without re-enrolling devices. The agent pins one server key at enrollment. The backend
/// publishes a key set {current, next{activatesAt}, issuedAt, signature} signed by the key that is active when it is issued.
/// Rules: (1) a key set is only believed when its signature verifies with a key this device already trusts (the pinned key, or a
/// previously accepted next key once its activation time has passed); (2) a `next` key is only stored when it comes from such a
/// key set, and is trusted from its activation time on; (3) when a key set signed by the activated next key arrives, that key
/// becomes the pinned key. A forged key set (unknown signer, altered content, or a `current` that does not match what the signer
/// is allowed to assert) changes nothing.
/// </summary>
public static class KeyRollover
{
    public static readonly TimeSpan MaxClockSkew = TimeSpan.FromDays(1);

    static bool Activated(AgentState st, DateTimeOffset now) => st.PendingServerKeyPem != null && st.PendingServerKeyActivatesAt is { } at && now >= at;

    /// <summary>Keys that may verify server signatures right now: the pinned key, then the next key once it is active.</summary>
    public static IReadOnlyList<byte[]> TrustedKeys(AgentState st, DateTimeOffset now)
    {
        var keys = new List<byte[]>();
        if (st.ServerSigningPublicKeyPem != null) keys.Add(Ed25519.ParseSpkiPem(st.ServerSigningPublicKeyPem));
        if (Activated(st, now)) keys.Add(Ed25519.ParseSpkiPem(st.PendingServerKeyPem!));
        return keys;
    }

    static string NormalizePem(string pem) => pem.Replace("\r", "").Trim();

    /// <summary>Applies a key set to the state (the caller persists it). Never throws on bad input; returns Rejected instead.</summary>
    public static KeySetOutcome Apply(string json, AgentState st, DateTimeOffset now)
    {
        try
        {
            if (st.ServerSigningPublicKeyPem == null) return new("rejected", "device has no pinned server key");
            var env = JsonNode.Parse(json) as JsonObject ?? throw new InvalidDataException("key set is not an object");
            var sigB64 = (string?)env["signature"] ?? throw new InvalidDataException("key set has no signature");
            var current = env["current"] as JsonObject ?? throw new InvalidDataException("key set has no current key");
            var currentPem = (string?)current["publicKeyPem"] ?? throw new InvalidDataException("current key has no public key");
            var issuedAt = DateTimeOffset.Parse((string?)env["issuedAt"] ?? throw new InvalidDataException("key set has no issuedAt"), System.Globalization.CultureInfo.InvariantCulture);
            if (issuedAt > now + MaxClockSkew) return new("rejected", "key set issuedAt is in the future");
            var payload = new JsonObject { ["current"] = current.DeepClone(), ["next"] = env["next"]?.DeepClone(), ["issuedAt"] = (string?)env["issuedAt"] };
            var message = System.Text.Encoding.UTF8.GetBytes(Canonical.Serialize(payload));
            byte[] sig;
            try { sig = Convert.FromBase64String(sigB64); } catch (FormatException) { return new("rejected", "key set signature is not base64"); }

            var pinned = st.ServerSigningPublicKeyPem;
            bool signedByPinned = Ed25519.Verify(Ed25519.ParseSpkiPem(pinned), message, sig);
            bool signedByPending = !signedByPinned && Activated(st, now) && Ed25519.Verify(Ed25519.ParseSpkiPem(st.PendingServerKeyPem!), message, sig);
            if (!signedByPinned && !signedByPending) return new("rejected", "key set signature does not verify with a trusted key");

            // Parse everything before mutating anything, so a malformed key set never leaves a half-applied state.
            string? nextPem = null; DateTimeOffset nextAt = default;
            if (env["next"] is JsonObject nx)
            {
                nextPem = (string?)nx["publicKeyPem"] ?? throw new InvalidDataException("next key has no public key");
                nextAt = DateTimeOffset.Parse((string?)nx["activatesAt"] ?? throw new InvalidDataException("next key has no activatesAt"), System.Globalization.CultureInfo.InvariantCulture);
                Ed25519.ParseSpkiPem(nextPem); // must be a parseable Ed25519 key
            }

            string kind = "no_change";
            if (signedByPending)
            {
                // The new key vouches for itself only because the pinned key announced it earlier.
                if (NormalizePem(currentPem) != NormalizePem(st.PendingServerKeyPem!)) return new("rejected", "key set signed by the next key must name that key as current");
                st.ServerSigningPublicKeyPem = st.PendingServerKeyPem;
                st.PendingServerKeyPem = null; st.PendingServerKeyActivatesAt = null;
                kind = "promoted";
            }
            else if (NormalizePem(currentPem) != NormalizePem(pinned))
            {
                return new("rejected", "key set signed by the pinned key names a different current key");
            }

            if (nextPem != null)
            {
                if (NormalizePem(nextPem) != NormalizePem(st.ServerSigningPublicKeyPem!) && NormalizePem(nextPem) != NormalizePem(st.PendingServerKeyPem ?? ""))
                {
                    st.PendingServerKeyPem = nextPem; st.PendingServerKeyActivatesAt = nextAt;
                    kind = "scheduled";
                }
                else if (NormalizePem(nextPem) == NormalizePem(st.PendingServerKeyPem ?? "")) st.PendingServerKeyActivatesAt = nextAt;
            }
            else if (st.PendingServerKeyPem != null && !Activated(st, now))
            {
                st.PendingServerKeyPem = null; st.PendingServerKeyActivatesAt = null; // the pinned key cancelled the announced roll-over
                kind = "cancelled";
            }
            return new(kind, kind);
        }
        catch (Exception ex) when (ex is InvalidDataException or FormatException or System.Text.Json.JsonException or ArgumentException)
        {
            return new("rejected", ex.Message);
        }
    }
}
