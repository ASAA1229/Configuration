using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Packages;

namespace Cfg.Agent.Tests;

/// <summary>Tiny test runner (no third-party test framework).</summary>
public static class T
{
    public static readonly List<(string Name, Func<Task> Body)> All = new();
    public static void Add(string name, Action body) => All.Add((name, () => { body(); return Task.CompletedTask; }));
    public static void Add(string name, Func<Task> body) => All.Add((name, body));

    public static void True(bool c, string? msg = null) { if (!c) throw new Exception("assertion failed" + (msg != null ? ": " + msg : "")); }
    public static void False(bool c, string? msg = null) => True(!c, msg);
    public static void Eq<X>(X expected, X actual, string? msg = null)
    { if (!EqualityComparer<X>.Default.Equals(expected, actual)) throw new Exception($"expected <{expected}> but was <{actual}>" + (msg != null ? " - " + msg : "")); }
    public static void Throws<E>(Action a, string? contains = null) where E : Exception
    {
        try { a(); } catch (E ex) { if (contains != null && !ex.Message.Contains(contains, StringComparison.OrdinalIgnoreCase)) throw new Exception($"wrong message: {ex.Message}"); return; }
        throw new Exception("expected " + typeof(E).Name);
    }
}

public sealed class EcSigner : IDeviceSigner, IDisposable
{
    readonly ECDsa _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public string PublicKeyPem => _ec.ExportSubjectPublicKeyInfoPem();
    public byte[] SignDer(byte[] data) => _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    public void Dispose() => _ec.Dispose();
}

public sealed class IdentityProtector : IProtector
{
    public byte[] Protect(byte[] d) => d;
    public byte[] Unprotect(byte[] d) => d;
}

/// <summary>Plays the backend's signing role.</summary>
public sealed class ServerKeys
{
    public byte[] Seed = RandomNumberGenerator.GetBytes(32);
    public byte[] Pub => Ed25519.PublicKeyFromSeed(Seed);
    public string Pem => Ed25519.ToSpkiPem(Pub);
    public string SignB64(string canonical) => Convert.ToBase64String(Ed25519.Sign(Seed, Encoding.UTF8.GetBytes(canonical)));

    public string PolicyEnvelope(object version, string issuedAt, string policiesJson)
    {
        var policies = JsonNode.Parse(policiesJson);
        var payload = new JsonObject { ["version"] = JsonValue.Create(version), ["issuedAt"] = issuedAt, ["policies"] = policies!.DeepClone() };
        var env = new JsonObject { ["version"] = JsonValue.Create(version), ["issuedAt"] = issuedAt, ["policies"] = policies.DeepClone(), ["signature"] = SignB64(Canonical.Serialize(payload)) };
        return env.ToJsonString();
    }

    public AssignedPackage Package(string id, string version, byte[] content, string type = "msi", string? publisher = null, string? name = null)
    {
        var p = new AssignedPackage
        {
            PackageId = id, Version = version, Sha256 = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant(), Size = content.Length,
            InstallerType = type, CreatedAt = "2026-11-01T00:00:00.000Z", ExpectedPublisher = publisher, Name = name, DetectionName = name,
        };
        return new AssignedPackage
        {
            PackageId = p.PackageId, Version = p.Version, Sha256 = p.Sha256, Size = p.Size, InstallerType = type, CreatedAt = p.CreatedAt,
            ExpectedPublisher = publisher, Name = name, DetectionName = name, Signature = SignB64(p.CanonicalManifest()),
        };
    }

    public string OverrideEnvelope(string expiresAt, string? issuedAt = null, string? deviceId = null)
    {
        var token = new JsonObject { ["expiresAt"] = expiresAt, ["reason"] = "incident" };
        if (issuedAt != null) token["issuedAt"] = issuedAt;
        if (deviceId != null) token["deviceId"] = deviceId;
        return new JsonObject { ["token"] = token.DeepClone(), ["signature"] = SignB64(Canonical.Serialize(token)) }.ToJsonString();
    }
}

public sealed class FakeAuth(bool trusted, string? subject) : IAuthenticode
{
    public bool IsTrusted(string path) => trusted;
    public string? SignerSubject(string path) => subject;
}

public sealed class FakeRunner(Func<string, IReadOnlyList<string>, ProcResult> f) : IProcessRunner
{
    public List<(string File, string[] Args)> Calls { get; } = new();
    public Task<ProcResult> RunAsync(string file, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default)
    { Calls.Add((file, args.ToArray())); return Task.FromResult(f(file, args)); }
}

public sealed class FakeInventory : IInventorySource
{
    public List<InstalledApp> Apps { get; } = new();
    public Task<List<InstalledApp>> CollectAsync(CancellationToken ct) => Task.FromResult(Apps.ToList());
}

public sealed class FakeFacts : IFactsProvider
{
    public ComplianceFacts Facts { get; set; } = new()
    {
        BitLockerProtectionStatus = 1, DefenderRealtime = true, DefenderSignatureAgeDays = 1, FirewallDomain = true, FirewallPrivate = true,
        FirewallPublic = true, OsBuild = 26100, ScreenLockSeconds = 300, LocalAdmins = ["PC\\Administrator"], PendingReboot = false,
    };
    public Task<ComplianceFacts> CollectAsync(CancellationToken ct) => Task.FromResult(Facts);
}

public static class Tmp
{
    public static string Dir()
    {
        var d = Path.Combine(Path.GetTempPath(), "cfgagent-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d); return d;
    }
}
