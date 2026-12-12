using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Packages;
using Cfg.Agent.Policy;
using Cfg.Agent.Update;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent;

/// <summary>Parsed options of `run --console` (dedicated test machine E2E, CFG-I04). Never used by the installed service.</summary>
public sealed record ConsoleOptions(string DataDir, bool AllowLoopbackHttp, string? Server, string? Token, bool Once);

/// <summary>
/// Gate for the console run mode. The installed service must never be influenceable through it:
///  - the options (--data-dir, --allow-loopback-http, --server, --token, --once) are refused unless --console is present;
///  - --console is refused when the process is a Windows service;
///  - --data-dir is mandatory, must be an absolute path, must not be (or be under) ProgramData, Program Files, the Windows
///    directory or a drive root, and no existing part of it may be a junction or symbolic link (which could point there).
/// Pure functions with injectable environment so the gating is unit-tested without touching the machine.
/// </summary>
public static class ConsoleGate
{
    static readonly string[] ConsoleOnly = ["--data-dir", "--allow-loopback-http", "--server", "--token", "--token-file", "--once"];

    public sealed record Result(bool IsConsole, ConsoleOptions? Options, string? Error);

    public static Result Evaluate(string[] args, bool isWindowsService, IReadOnlyList<string>? protectedRoots = null)
    {
        bool console = args.Contains("--console");
        if (!console)
        {
            var stray = ConsoleOnly.FirstOrDefault(o => args.Contains(o));
            return stray != null ? new(false, null, $"{stray} is only valid together with --console") : new(false, null, null);
        }
        if (isWindowsService) return new(true, null, "refusing: --console cannot be used by the installed Windows service");
        var dir = Opt(args, "--data-dir");
        if (string.IsNullOrWhiteSpace(dir)) return new(true, null, "--console requires --data-dir <directory>");
        if (!Path.IsPathFullyQualified(dir)) return new(true, null, "--data-dir must be an absolute path");
        string full;
        try { full = Path.GetFullPath(dir); } catch (Exception) { return new(true, null, "--data-dir is not a valid path"); }
        var roots = protectedRoots ?? ProtectedRoots();
        if (Path.GetPathRoot(full)!.TrimEnd('\\', '/').Length == full.TrimEnd('\\', '/').Length) return new(true, null, "--data-dir must not be a drive root");
        foreach (var r in roots)
            if (IsSameOrUnder(full, r)) return new(true, null, $"refusing --data-dir under a protected location ({r}); the console mode never uses the service data or install directories");
        var link = FirstLinkedSegment(full);
        if (link != null) return new(true, null, $"--data-dir passes through a junction or symbolic link ({link}); refusing");
        var token = Opt(args, "--token") ?? (Opt(args, "--token-file") is { } tf && File.Exists(tf) ? File.ReadAllText(tf).Trim() : Environment.GetEnvironmentVariable("CFG_ENROLL_TOKEN"));
        return new(true, new ConsoleOptions(full, args.Contains("--allow-loopback-http"), Opt(args, "--server"), token, args.Contains("--once")), null);
    }

    public static IReadOnlyList<string> ProtectedRoots()
    {
        var l = new List<string>();
        foreach (var f in new[] { Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.Windows, Environment.SpecialFolder.System })
        {
            var p = Environment.GetFolderPath(f);
            if (!string.IsNullOrEmpty(p)) l.Add(Path.GetFullPath(p));
        }
        return l;
    }

    static bool IsSameOrUnder(string path, string root)
    {
        var a = path.TrimEnd('\\', '/') + "\\"; var b = root.TrimEnd('\\', '/') + "\\";
        return a.StartsWith(b, StringComparison.OrdinalIgnoreCase);
    }

    static string? FirstLinkedSegment(string full)
    {
        var cur = full;
        while (!string.IsNullOrEmpty(cur))
        {
            try
            {
                if ((Directory.Exists(cur) || File.Exists(cur)) && (File.GetAttributes(cur) & FileAttributes.ReparsePoint) != 0) return cur;
            }
            catch (Exception) { return cur; }
            var parent = Path.GetDirectoryName(cur);
            if (parent == cur) break;
            cur = parent;
        }
        return null;
    }

    static string? Opt(string[] a, string name) { for (int i = 0; i < a.Length - 1; i++) if (a[i] == name) return a[i + 1]; return null; }
}

/// <summary>Device key held in a file inside the console data directory (dev/test only; the service uses the CNG machine key).</summary>
public sealed class FileDeviceKey : IDeviceSigner, IDisposable
{
    readonly ECDsa _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public FileDeviceKey(string file)
    {
        if (File.Exists(file)) _ec.ImportFromPem(File.ReadAllText(file)); else File.WriteAllText(file, _ec.ExportPkcs8PrivateKeyPem());
    }
    public string PublicKeyPem => _ec.ExportSubjectPublicKeyInfoPem();
    public byte[] SignDer(byte[] data) => _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    public void Dispose() => _ec.Dispose();
}

public static class ConsoleRunner
{
    /// <summary>Console paths: everything lives under the data dir. Without ACL changes, so nothing outside it is touched.</summary>
    public static AgentPaths PathsFor(ConsoleOptions o) => new(Path.Combine(o.DataDir, "data"), Path.Combine(o.DataDir, "install")) { ApplyAcl = false };

    /// <summary>Enrolls when the data dir has no identity yet (needs --server and --token), then runs one cycle (--once) or the full agent.</summary>
    public static async Task<int> RunAsync(ConsoleOptions o, ILoggerFactory logs, CancellationToken ct)
    {
        Directory.CreateDirectory(o.DataDir);
        var paths = PathsFor(o);
        paths.EnsureCreated();
        var store = new StateStore(paths.StateFile);
        var runner = new ProcessRunner();
        using var signer = new FileDeviceKey(Path.Combine(o.DataDir, "device-key.pem"));
        if (store.Load().DeviceId == null)
        {
            if (string.IsNullOrWhiteSpace(o.Server) || string.IsNullOrWhiteSpace(o.Token)) { Console.Error.WriteLine("no identity in --data-dir: --server and --token are required for the first run"); return 64; }
            var r = await Enroller.EnrollAsync(paths, store, o.Server, o.Token, o.AllowLoopbackHttp, [], runner, signer, null, ct);
            Console.WriteLine($"enrolled: deviceId={r.DeviceId} status={r.Status}");
        }
        var log = logs.CreateLogger("Agent");
        var engine = new AgentEngine(paths, store, log, runner, new WindowsFactsProvider(runner), new WindowsInventory(runner), new WindowsAuthenticode(),
            new EngineOptions { Signer = signer, ConsoleMode = true });
        if (o.Once)
        {
            await engine.RunCycleAsync(ct);
            Console.WriteLine(engine.Status().ToJsonString());
            return 0;
        }
        var worker = new AgentWorker(engine, paths, runner, logs.CreateLogger<AgentWorker>(), consoleMode: true);
        await worker.StartAsync(ct);
        Console.WriteLine("agent running in console mode; press Ctrl+C to stop");
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await worker.StopAsync(CancellationToken.None);
        return 0;
    }
}
