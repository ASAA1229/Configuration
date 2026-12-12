using System.Numerics;
using System.Security.Cryptography;

namespace Cfg.Agent.Crypto;

/// <summary>
/// Ed25519 (RFC 8032) verification. The .NET BCL has no Ed25519 type, so this is a BigInteger
/// implementation (not constant time: it only handles PUBLIC data - public keys, signatures,
/// messages). Sign() exists for tests and the in-process fake server only.
/// </summary>
public static class Ed25519
{
    readonly record struct Pt(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    static readonly BigInteger D = Mod(-121665 * Inv(121666));
    static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    static readonly Pt B = MakeBase();

    static BigInteger Mod(BigInteger a) { var r = a % P; return r.Sign < 0 ? r + P : r; }
    static BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

    static Pt MakeBase()
    {
        var y = Mod(4 * Inv(5));
        var x = RecoverX(y, 0) ?? throw new InvalidOperationException("base point");
        return new Pt(x, y, 1, Mod(x * y));
    }

    static BigInteger? RecoverX(BigInteger y, int sign)
    {
        if (y >= P) return null;
        var x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
        if (x2.IsZero) return sign == 1 ? null : BigInteger.Zero;
        var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
        if (!Mod(x * x - x2).IsZero) return null;
        if ((int)(x & 1) != sign) x = P - x;
        return x;
    }

    static Pt Add(Pt p, Pt q)
    {
        var a = Mod((p.Y - p.X) * (q.Y - q.X));
        var b = Mod((p.Y + p.X) * (q.Y + q.X));
        var c = Mod(p.T * 2 * D * q.T);
        var d = Mod(p.Z * 2 * q.Z);
        var e = b - a; var f = d - c; var g = d + c; var h = b + a;
        return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    static Pt Mul(BigInteger s, Pt pt)
    {
        var q = new Pt(0, 1, 1, 0);
        while (s > 0)
        {
            if (!s.IsEven) q = Add(q, pt);
            pt = Add(pt, pt);
            s >>= 1;
        }
        return q;
    }

    static byte[] Encode(Pt p)
    {
        var zi = Inv(p.Z);
        var x = Mod(p.X * zi); var y = Mod(p.Y * zi);
        var bytes = new byte[32];
        y.ToByteArray(isUnsigned: true, isBigEndian: false).CopyTo(bytes, 0);
        if (!x.IsEven) bytes[31] |= 0x80;
        return bytes;
    }

    static Pt? Decode(ReadOnlySpan<byte> s)
    {
        if (s.Length != 32) return null;
        var tmp = s.ToArray();
        int sign = tmp[31] >> 7;
        tmp[31] &= 0x7f;
        var y = new BigInteger(tmp, isUnsigned: true, isBigEndian: false);
        var x = RecoverX(y, sign);
        if (x is null) return null;
        return new Pt(x.Value, y, 1, Mod(x.Value * y));
    }

    static BigInteger HashToScalar(params byte[][] parts)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        foreach (var p in parts) h.AppendData(p);
        return new BigInteger(h.GetHashAndReset(), isUnsigned: true, isBigEndian: false) % L;
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        try
        {
            if (publicKey is not { Length: 32 } || signature is not { Length: 64 }) return false;
            var a = Decode(publicKey);
            var r = Decode(signature.AsSpan(0, 32));
            if (a is null || r is null) return false;
            var s = new BigInteger(signature.AsSpan(32), isUnsigned: true, isBigEndian: false);
            if (s >= L) return false;
            var h = HashToScalar(signature[..32], publicKey, message);
            var lhs = Encode(Mul(s, B));
            var rhs = Encode(Add(r.Value, Mul(h, a.Value)));
            return CryptographicOperations.FixedTimeEquals(lhs, rhs);
        }
        catch { return false; }
    }

    static (BigInteger A, byte[] Prefix) ExpandSeed(byte[] seed)
    {
        var h = SHA512.HashData(seed);
        var a = h[..32];
        a[0] &= 248; a[31] &= 127; a[31] |= 64;
        return (new BigInteger(a, isUnsigned: true, isBigEndian: false), h[32..]);
    }

    internal static byte[] PublicKeyFromSeed(byte[] seed) => Encode(Mul(ExpandSeed(seed).A, B));

    internal static byte[] Sign(byte[] seed, byte[] message)
    {
        var (a, prefix) = ExpandSeed(seed);
        var pub = Encode(Mul(a, B));
        var r = HashToScalar(prefix, message);
        var rEnc = Encode(Mul(r, B));
        var k = HashToScalar(rEnc, pub, message);
        var s = (r + k * a) % L;
        var sig = new byte[64];
        rEnc.CopyTo(sig, 0);
        s.ToByteArray(isUnsigned: true, isBigEndian: false).CopyTo(sig, 32);
        return sig;
    }

    static readonly byte[] SpkiPrefix = Convert.FromHexString("302a300506032b6570032100");

    /// <summary>Parse an Ed25519 SubjectPublicKeyInfo PEM into the raw 32-byte key.</summary>
    public static byte[] ParseSpkiPem(string pem)
    {
        var b64 = string.Concat(pem.Split('\n', '\r').Where(l => !l.StartsWith("-----") && l.Trim().Length > 0)).Trim();
        var der = Convert.FromBase64String(b64);
        if (der.Length != 44 || !der.AsSpan(0, 12).SequenceEqual(SpkiPrefix))
            throw new FormatException("not an Ed25519 SPKI public key");
        return der[12..];
    }

    internal static string ToSpkiPem(byte[] raw) =>
        "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String([.. SpkiPrefix, .. raw]) + "\n-----END PUBLIC KEY-----\n";
}
