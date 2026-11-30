using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Cfg.Agent.Crypto;

public interface IDeviceSigner
{
    string PublicKeyPem { get; }
    /// <summary>ECDSA P-256 / SHA-256, DER-encoded signature.</summary>
    byte[] SignDer(byte[] data);
}

public sealed record SignedHeaders(string DeviceId, string Timestamp, string Nonce, string Signature);

public static class RequestSigner
{
    public static string BodyHashHex(byte[] body) => Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant();

    /// <summary>METHOD\nPATH\nTIMESTAMP\nNONCE\nhex(sha256(body))</summary>
    public static string StringToSign(string method, string path, string timestamp, string nonce, byte[] body) =>
        $"{method.ToUpperInvariant()}\n{path}\n{timestamp}\n{nonce}\n{BodyHashHex(body)}";

    public static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    public static string Timestamp(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    public static SignedHeaders Sign(IDeviceSigner signer, string deviceId, string method, string path, byte[] body, DateTimeOffset now, string? nonce = null)
    {
        var ts = Timestamp(now);
        nonce ??= NewNonce();
        var sig = signer.SignDer(Encoding.UTF8.GetBytes(StringToSign(method, path, ts, nonce, body)));
        return new SignedHeaders(deviceId, ts, nonce, Convert.ToBase64String(sig));
    }

    /// <summary>Server-side check, used by the fake server in tests.</summary>
    public static bool VerifyDer(string publicKeyPem, string stringToSign, string signatureB64)
    {
        using var ec = ECDsa.Create();
        ec.ImportFromPem(publicKeyPem);
        return ec.VerifyData(Encoding.UTF8.GetBytes(stringToSign), Convert.FromBase64String(signatureB64),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }
}
