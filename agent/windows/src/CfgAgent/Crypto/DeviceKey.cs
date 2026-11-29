using System.Security.Cryptography;

namespace Cfg.Agent.Crypto;

/// <summary>
/// Device identity: ECDSA P-256, NON-exportable, CNG machine key store. Uses the Platform Crypto
/// Provider (TPM) when available, else the Microsoft Software Key Storage Provider. The private key
/// is never exportable and never written to disk by this agent.
/// </summary>
public sealed class CngDeviceKey : IDeviceSigner, IDisposable
{
    public const string KeyName = "ASAA-Configuration-DeviceKey";
    static readonly CngProvider Tpm = new("Microsoft Platform Crypto Provider");
    readonly ECDsaCng _ec;
    public string Provider { get; }
    public string PublicKeyPem { get; }

    CngDeviceKey(CngKey key, string provider)
    {
        _ec = new ECDsaCng(key);
        Provider = provider;
        PublicKeyPem = _ec.ExportSubjectPublicKeyInfoPem();
    }

    public static CngDeviceKey? TryOpen()
    {
        foreach (var p in new[] { Tpm, CngProvider.MicrosoftSoftwareKeyStorageProvider })
        {
            try
            {
                if (CngKey.Exists(KeyName, p, CngKeyOpenOptions.MachineKey))
                    return new CngDeviceKey(CngKey.Open(KeyName, p, CngKeyOpenOptions.MachineKey), p.Provider);
            }
            catch (CryptographicException) { }
        }
        return null;
    }

    public static CngDeviceKey Create(bool preferTpm)
    {
        if (TryOpen() != null) throw new InvalidOperationException("device key already exists; refusing to replace it");
        var providers = preferTpm ? new[] { Tpm, CngProvider.MicrosoftSoftwareKeyStorageProvider } : new[] { CngProvider.MicrosoftSoftwareKeyStorageProvider };
        Exception? last = null;
        foreach (var p in providers)
        {
            try
            {
                var key = CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters
                {
                    Provider = p,
                    KeyUsage = CngKeyUsages.Signing,
                    KeyCreationOptions = CngKeyCreationOptions.MachineKey,
                    ExportPolicy = CngExportPolicies.None,
                });
                return new CngDeviceKey(key, p.Provider);
            }
            catch (CryptographicException ex) { last = ex; }
        }
        throw new InvalidOperationException("could not create device key", last);
    }

    public byte[] SignDer(byte[] data) => _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    public void Dispose() => _ec.Dispose();
}
