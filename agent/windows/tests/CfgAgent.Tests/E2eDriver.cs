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
///   cycle extras: --add-app "Name|Version|Publisher" (inventory refresh), --tamper (integrity manifest mismatch, reported by the real
///   TamperMonitor), --update (check for a signed agent update now), --offline (server unreachable: shows the cached policy and the
///   enforcement state a restarted agent comes up with), --real-inventory (read-only Windows registry inventory instead of the fake).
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

    sealed class DeadHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) => throw new HttpRequestException("server unreachable (offline test)");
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
        if (Opt(args, "--add-app") is { } addApp) { var p = addApp.Split('|'); inv.Apps.Add(new(p[0], p.Length > 1 ? p[1] : "1.0", p.Length > 2 ? p[2] : "TEST Publisher", "hklm-64")); }
        IInventorySource invSource = args.Contains("--real-inventory") ? new WindowsInventory(new ProcessRunner()) : inv;
        if (args.Contains("--noncompliant")) facts.Facts.BitLockerProtectionStatus = 0;
        if (step == "enroll")
        {
            var r = await Enroller.EnrollAsync(paths, store, server, Opt(args, "--token")!, true, [], runner, signer, null, CancellationToken.None);
            Console.WriteLine(new JsonObject { ["deviceId"] = r.DeviceId, ["status"] = r.Status }.ToJsonString());
            return 0;
        }
        var engine = new AgentEngine(paths, store, NullLogger.Instance, runner, facts, invSource, new FakeAuth(true, null),
            new EngineOptions { Signer = signer, RetryDelay = TimeSpan.FromMilliseconds(5), Protector = new IdentityProtector(), UpdateCheckInterval = args.Contains("--update") ? TimeSpan.Zero : TimeSpan.FromHours(1), Handler = args.Contains("--offline") ? new DeadHandler() : null });
        await engine.RunCycleAsync(CancellationToken.None);
        var st = store.Load();
        var tamperFindings = 0;
        if (args.Contains("--tamper"))
        {
            // Install dir with an integrity manifest whose recorded hash does not match the file: what a modified agent binary looks like.
            Directory.CreateDirectory(paths.InstallDir);
            File.WriteAllText(Path.Combine(paths.InstallDir, "CfgAgent.exe"), "TEMPORARY / TEST DATA modified binary");
            File.WriteAllText(paths.IntegrityManifest, new JsonObject { ["files"] = new JsonObject { ["CfgAgent.exe"] = new string('0', 64) } }.ToJsonString());
            tamperFindings = Cfg.Agent.Tamper.IntegrityChecker.Check(paths.InstallDir, paths.IntegrityManifest).Count;
            await new Cfg.Agent.Tamper.TamperMonitor(paths, engine.Outbox, runner, NullLogger.Instance).CheckAsync();
            await engine.Outbox.FlushAsync(CancellationToken.None);
        }
        var o = engine.Status();
        o["installedPackages"] = new JsonArray(st.Packages.Keys.Select(k => (JsonNode)k).ToArray());
        o["enforcing"] = engine.Decision.Enforcing;
        o["mode"] = engine.Decision.Mode;
        var st2 = store.Load();
        o["pinnedKeyPem"] = st2.ServerSigningPublicKeyPem;
        o["pendingKeyPem"] = st2.PendingServerKeyPem;
        o["tamperFindings"] = tamperFindings;
        o["stagedUpdate"] = Directory.Exists(paths.Staging) ? new JsonArray(Directory.GetFiles(paths.Staging).Select(f => (JsonNode)Path.GetFileName(f)).ToArray()) : new JsonArray();
        o["queuedEvents"] = engine.Outbox.Queue.Items().Count;
        o["msiexecCalls"] = runner.Calls.Count(c => c.File.EndsWith("msiexec.exe"));
        Console.WriteLine(o.ToJsonString());
        return 0;
    }
}
