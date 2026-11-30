using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;

namespace Cfg.Agent.Packages;

public sealed class PackageVerificationException(string msg) : Exception(msg);

public sealed class AssignedPackage
{
    public string PackageId { get; init; } = "";
    public string? Name { get; init; }
    public string Version { get; init; } = "";
    public string Sha256 { get; init; } = "";
    public long Size { get; init; }
    public string InstallerType { get; init; } = "";
    public string CreatedAt { get; init; } = "";
    public string? ExpectedPublisher { get; init; }
    public string? Signature { get; init; }
    /// <summary>UNSIGNED hints (not covered by the manifest signature): only used after strict validation.</summary>
    public string? SilentArgs { get; init; }
    public string? DetectionName { get; init; }
    public bool Optional { get; init; }

    /// <summary>Accepts either a flat entry or {manifest:{...}, signature}. Returns null when required fields are missing.</summary>
    public static AssignedPackage? From(JsonNode? n)
    {
        if (n is not JsonObject o) return null;
        var m = o["manifest"] as JsonObject ?? o;
        var id = (string?)m["packageId"] ?? (string?)m["id"];
        if (id == null || (string?)m["version"] is not { } v || (string?)m["sha256"] is not { } sha || (string?)m["installerType"] is not { } t) return null;
        return new AssignedPackage
        {
            PackageId = id, Version = v, Sha256 = sha.ToLowerInvariant(), InstallerType = t,
            Size = (long?)m["size"] ?? 0, CreatedAt = (string?)m["createdAt"] ?? "",
            ExpectedPublisher = (string?)m["expectedPublisher"],
            Name = (string?)o["name"] ?? (string?)m["name"],
            Signature = (string?)o["signature"] ?? (string?)m["signature"],
            SilentArgs = (string?)o["silentArgs"], DetectionName = (string?)o["detectionName"] ?? (string?)o["name"],
            Optional = string.Equals((string?)o["installMode"], "optional", StringComparison.OrdinalIgnoreCase),
        };
    }

    public static List<AssignedPackage> ParseList(string json)
    {
        var n = JsonNode.Parse(json);
        var arr = n as JsonArray ?? (n as JsonObject)?["packages"] as JsonArray ?? (n as JsonObject)?["items"] as JsonArray;
        return arr?.Select(From).OfType<AssignedPackage>().ToList() ?? new();
    }

    /// <summary>Canonical manifest {packageId, version, sha256, size, installerType, createdAt[, expectedPublisher]}.</summary>
    public string CanonicalManifest()
    {
        var o = new JsonObject
        {
            ["packageId"] = PackageId, ["version"] = Version, ["sha256"] = Sha256, ["size"] = Size,
            ["installerType"] = InstallerType, ["createdAt"] = CreatedAt,
        };
        if (ExpectedPublisher != null) o["expectedPublisher"] = ExpectedPublisher;
        return Canonical.Serialize(o);
    }
}

public interface IAuthenticode
{
    bool IsTrusted(string path);
    string? SignerSubject(string path);
}

public sealed class WindowsAuthenticode : IAuthenticode
{
    public bool IsTrusted(string path) => Native.VerifyAuthenticode(path) == 0;
#pragma warning disable SYSLIB0057
    public string? SignerSubject(string path)
    {
        try { return X509CertificateLoader.LoadCertificate(X509Certificate.CreateFromSignedFile(path).GetRawCertData()).Subject; } catch (Exception) { return null; }
    }
}

public static class PackageVerifier
{
    static string Cn(string subject) =>
        subject.Split(',').Select(s => s.Trim()).FirstOrDefault(s => s.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))?[3..] ?? subject;

    public static void VerifyManifestSignature(AssignedPackage pkg, string? signatureB64, byte[] serverKey)
    {
        if (string.IsNullOrEmpty(signatureB64)) throw new PackageVerificationException("manifest signature missing");
        byte[] sig;
        try { sig = Convert.FromBase64String(signatureB64); } catch (FormatException) { throw new PackageVerificationException("manifest signature not base64"); }
        if (!Ed25519.Verify(serverKey, Encoding.UTF8.GetBytes(pkg.CanonicalManifest()), sig))
            throw new PackageVerificationException("manifest signature invalid");
    }

    /// <summary>Full chain: manifest signature -> download headers agree -> size and sha256 -> Authenticode + publisher when expected.</summary>
    public static void Verify(AssignedPackage pkg, string file, string computedSha256, long size, string? headerSha256, string? headerSignature,
        byte[] serverKey, IAuthenticode authenticode)
    {
        VerifyManifestSignature(pkg, pkg.Signature ?? headerSignature, serverKey);
        if (headerSignature != null && pkg.Signature != null && headerSignature != pkg.Signature)
            throw new PackageVerificationException("download signature differs from the assigned manifest signature");
        if (headerSha256 != null && !string.Equals(headerSha256, pkg.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new PackageVerificationException("download sha256 header differs from the signed manifest");
        if (!string.Equals(computedSha256, pkg.Sha256, StringComparison.OrdinalIgnoreCase)) throw new PackageVerificationException("sha256 mismatch");
        if (pkg.Size > 0 && size != pkg.Size) throw new PackageVerificationException("size mismatch");
        if (pkg.ExpectedPublisher != null)
        {
            if (!authenticode.IsTrusted(file)) throw new PackageVerificationException("Authenticode signature not valid");
            var subj = authenticode.SignerSubject(file) ?? throw new PackageVerificationException("signer unknown");
            if (!string.Equals(Cn(subj), pkg.ExpectedPublisher, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(subj, pkg.ExpectedPublisher, StringComparison.OrdinalIgnoreCase))
                throw new PackageVerificationException($"publisher mismatch (got {Cn(subj)})");
        }
    }

    public static string Sha256File(string path)
    {
        using var s = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
    }
}
