using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Packages;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cfg.Agent.Tests;

/// <summary>
/// Drives the REAL agent engine (enroll, signed requests, policy verification, compliance, package download + verification)
/// against a real local backend, one step per process so a Node test can interleave admin actions.
/// DRY RUN ONLY: every process, registry and inventory source is a fake; nothing is applied to this machine.
/// Key material in --dir is TEMPORARY / TEST DATA.
/// Usage: CfgAgent.Tests e2e enroll|cycle --server URL --dir DIR [--token T] [--noncompliant] [--serial S]
/// </summary>
public static class E2eDriver
{
    sealed class FileSigner : IDeviceSigner, IDisposable
    {
        readonly ECDsa _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public FileSigner(string file)
        {
            if (File.Exists(file)) _ec.ImportFromPem(File.ReadAllText(file)); else File.WriteAllText(file, _ec.ExportPkcs8PrivateKeyPem());
        }
        public string PublicKeyPem => _ec.ExportSubjectPublicKeyInfoPem();
        public byte[] SignDer(byte[] data) => _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        public void Dispose() => _ec.Dispose();
    }

    static string? Opt(string[] a, string n) { for (int i = 0; i < a.Length - 1; i++) if (a[i] == n) return a[i + 1]; return null; }

    public static async Task<int> Run(string[] args)
    {
        var step = args[1];
        var server = Opt(args, "--server")!; var dir = Opt(args, "--dir")!;
        Directory.CreateDirectory(dir);
        var paths = new AgentPaths(Path.Combine(dir, "data"), Path.Combine(dir, "install")) { ApplyAcl = false };
        var store = new StateStore(paths.StateFile, new IdentityProtector());
        using var signer = new FileSigner(Path.Combine(dir, "device-key.pem"));
        var serial = Opt(args, "--serial") ?? "E2E-TEST-0001";
        var inv = new FakeInventory(); inv.Apps.Add(new("Good App", "1.0", "ACME", "hklm-64"));
        var runner = new FakeRunner((f, a) =>
        {
            if (f.EndsWith("msiexec.exe")) { inv.Apps.Add(new("E2E Package App", "1.0.0", "TEST Publisher", "hklm-64")); return new ProcResult(0, "", false); }
            if (f.Contains("powershell", StringComparison.OrdinalIgnoreCase) || f.EndsWith("pwsh.exe"))
                return new ProcResult(0, JsonSerializer.Serialize(new { serial, manufacturer = "TEST", model = "TEST DATA", osName = "Windows 11 (TEST)", tpm = false }), false);
            return new ProcResult(1, "", false);
        });
        var facts = new FakeFacts();
        if (args.Contains("--noncompliant")) facts.Facts.BitLockerProtectionStatus = 0;
        if (step == "enroll")
        {
            var r = await Enroller.EnrollAsync(paths, store, server, Opt(args, "--token")!, true, [], runner, signer, null, CancellationToken.None);
            Console.WriteLine(new JsonObject { ["deviceId"] = r.DeviceId, ["status"] = r.Status }.ToJsonString());
            return 0;
        }
        var engine = new AgentEngine(paths, store, NullLogger.Instance, runner, facts, inv, new FakeAuth(true, null),
            new EngineOptions { Signer = signer, RetryDelay = TimeSpan.FromMilliseconds(5), Protector = new IdentityProtector(), UpdateCheckInterval = TimeSpan.FromHours(1) });
        await engine.RunCycleAsync(CancellationToken.None);
        var st = store.Load();
        var o = engine.Status();
        o["installedPackages"] = new JsonArray(st.Packages.Keys.Select(k => (JsonNode)k).ToArray());
        o["enforcing"] = engine.Decision.Enforcing;
        o["msiexecCalls"] = runner.Calls.Count(c => c.File.EndsWith("msiexec.exe"));
        Console.WriteLine(o.ToJsonString());
        return 0;
    }
}
