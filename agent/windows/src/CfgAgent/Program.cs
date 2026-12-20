using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Cfg.Agent;
using Cfg.Agent.Apps;
using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Packages;
using Cfg.Agent.Policy;
using Cfg.Agent.Settings;
using Cfg.Agent.Tamper;
using Cfg.Agent.Update;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

static string? Opt(string[] a, string name)
{
    for (int i = 0; i < a.Length - 1; i++) if (a[i] == name) return a[i + 1];
    return null;
}
static bool Flag(string[] a, string name) => a.Contains(name);

if (args.Length == 0 || args[0] == "run")
{
    // `run --console --data-dir <dir>` is the dedicated-machine E2E mode; every console-only option is refused for the service.
    var gate = ConsoleGate.Evaluate(args, Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService());
    if (gate.Error != null) { Console.Error.WriteLine(gate.Error); return 64; }
    if (gate.IsConsole)
    {
        using var lf = LoggerFactory.Create(b => b.AddSimpleConsole());
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        try { return await ConsoleRunner.RunAsync(gate.Options!, lf, cts.Token); }
        catch (Exception ex) { Console.Error.WriteLine("console run failed: " + ex.Message); return 1; }
    }
    return await RunService(args);
}

var paths = AgentPaths.Default();
switch (args[0])
{
    case "version": Console.WriteLine(SelfUpdater.CurrentVersion.ToString(3)); return 0;

    case "enroll":
    {
        if (!AclHelper.IsAdministrator()) { Console.Error.WriteLine("enrollment requires an elevated administrator prompt"); return 2; }
        var server = Opt(args, "--server");
        var token = Opt(args, "--token") ?? (Opt(args, "--token-file") is { } tf ? File.ReadAllText(tf).Trim() : Environment.GetEnvironmentVariable("CFG_ENROLL_TOKEN"));
        if (server == null || string.IsNullOrWhiteSpace(token)) { Console.Error.WriteLine("usage: CfgAgent.exe enroll --server https://host --token <one-time admin token> [--token-file f] [--pin-sha256 hex] [--allow-loopback-http]"); return 64; }
        var pins = Opt(args, "--pin-sha256") is { } p ? new[] { p } : [];
        try
        {
            var r = await Enroller.EnrollAsync(paths, new StateStore(paths.StateFile), server, token, Flag(args, "--allow-loopback-http"), pins, new ProcessRunner(), null, null, CancellationToken.None);
            Console.WriteLine($"enrolled: deviceId={r.DeviceId} status={r.Status} (an administrator must approve this device before it is trusted)");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine("enrollment failed: " + ex.Message); return 1; }
    }

    case "status":
    {
        try
        {
            using var c = new NamedPipeClientStream(".", AgentPaths.PipeName, PipeDirection.InOut);
            await c.ConnectAsync(3000);
            await c.WriteAsync(Encoding.UTF8.GetBytes("{\"cmd\":\"status\"}\n"));
            using var rd = new StreamReader(c);
            Console.WriteLine(await rd.ReadLineAsync());
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine("agent not reachable: " + ex.Message); return 1; }
    }

    case "recovery": // local admin recovery mode: disables enforcement for N minutes (max 24h)
    {
        if (!AclHelper.IsAdministrator()) { Console.Error.WriteLine("administrator required"); return 2; }
        if (Opt(args, "--off") != null || Flag(args, "--off")) { if (File.Exists(paths.RecoveryFlag)) File.Delete(paths.RecoveryFlag); Console.WriteLine("recovery mode off"); return 0; }
        var minutes = int.TryParse(Opt(args, "--minutes"), out var m) ? Math.Clamp(m, 1, 24 * 60) : 60;
        var exp = DateTimeOffset.UtcNow.AddMinutes(minutes);
        paths.EnsureCreated();
        File.WriteAllText(paths.RecoveryFlag, exp.ToString("O"));
        Console.WriteLine($"recovery mode: enforcement disabled until {exp:O}");
        return 0;
    }

    case "registry-audit": // READ-ONLY: evaluate a registry policy file against this machine; never writes
    {
        var file = Opt(args, "--policy");
        if (file == null || !File.Exists(file)) { Console.Error.WriteLine("usage: CfgAgent.exe registry-audit --policy <file.json>  (a registrySettings policy document, or {\"values\":[...]})"); return 64; }
        try
        {
            var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file));
            var values = (root?["settings"]?["values"] ?? root?["values"]) as System.Text.Json.Nodes.JsonArray;
            if (values == null) { Console.Error.WriteLine("no values array found"); return 64; }
            var rules = values.Select(RegistryRule.From).ToList();
            if (rules.Any(r => r == null)) { Console.Error.WriteLine("a value entry is malformed (needs hive, path, name, type, data)"); return 64; }
            var findings = RegistryEnforcer.Evaluate(rules!, new WindowsRegistryAccess());
            Console.WriteLine(JsonSerializer.Serialize(new { mode = "audit-only (read-only, nothing written)", compliant = findings.All(f => f.State == "compliant"), findings }, new JsonSerializerOptions { WriteIndented = true }));
            return findings.All(f => f.State == "compliant") ? 0 : 3;
        }
        catch (Exception ex) { Console.Error.WriteLine("registry audit failed: " + ex.Message); return 1; }
    }

    case "registry-restore": // undo every registry value the agent changed, from the journal in the protected state
    {
        if (!AclHelper.IsAdministrator()) { Console.Error.WriteLine("administrator required"); return 2; }
        List<string> done = new();
        new StateStore(paths.StateFile).Update(s => done = RegistryEnforcer.RestoreAll(s.RegistryJournal, new WindowsRegistryAccess()));
        Console.WriteLine(done.Count == 0 ? "nothing to restore" : "restored: " + string.Join(", ", done));
        Console.WriteLine("note: while a registry policy in enforce mode is assigned the service re-applies it; use 'recovery' or an emergency override to keep the restored values");
        return 0;
    }

    case "swap": // internal helper launched by the service for self-update; requires admin/SYSTEM
    {
        if (!AclHelper.IsAdministrator()) return 2;
        var jf = Opt(args, "--journal"); if (jf == null || !File.Exists(jf)) return 64;
        var j = JsonSerializer.Deserialize<UpdateJournal>(File.ReadAllText(jf))!;
        if (!string.Equals(Path.GetFullPath(jf), Path.GetFullPath(paths.UpdateJournal), StringComparison.OrdinalIgnoreCase)) return 64;
        var res = UpdateSwapper.Execute(j, new WindowsUpdateHost(j.ServiceName, j.HealthFile));
        if (res == "committed") try { IntegrityChecker.SetEntry(paths.IntegrityManifest, "CfgAgent.exe", PackageVerifier.Sha256File(j.TargetExe)); } catch (Exception) { }
        File.WriteAllText(jf, JsonSerializer.Serialize(j));
        return res == "committed" ? 0 : 1;
    }

    default:
        Console.Error.WriteLine("commands: run | enroll | status | recovery [--minutes N | --off] | registry-audit --policy <file> | registry-restore | version");
        return 64;
}

static async Task<int> RunService(string[] args)
{
    var paths = AgentPaths.Default();
    var builder = Host.CreateApplicationBuilder(args);
    builder.Services.AddWindowsService(o => o.ServiceName = AgentPaths.ServiceName);
    builder.Logging.ClearProviders();
    builder.Logging.AddEventLog(s => { s.SourceName = AgentPaths.DisplayName; s.LogName = "Application"; });
    try { paths.EnsureCreated(); builder.Logging.AddProvider(new FileLoggerProvider(paths.Logs)); } catch (Exception) { builder.Logging.AddConsole(); }
    builder.Services.AddSingleton(paths);
    builder.Services.AddSingleton(new StateStore(paths.StateFile));
    builder.Services.AddSingleton<IProcessRunner, ProcessRunner>();
    builder.Services.AddSingleton<IFactsProvider, WindowsFactsProvider>();
    builder.Services.AddSingleton<IInventorySource, WindowsInventory>();
    builder.Services.AddSingleton<IAuthenticode, WindowsAuthenticode>();
    builder.Services.AddSingleton(sp => new AgentEngine(sp.GetRequiredService<AgentPaths>(), sp.GetRequiredService<StateStore>(),
        sp.GetRequiredService<ILoggerFactory>().CreateLogger("Agent"), sp.GetRequiredService<IProcessRunner>(), sp.GetRequiredService<IFactsProvider>(),
        sp.GetRequiredService<IInventorySource>(), sp.GetRequiredService<IAuthenticode>()));
    builder.Services.AddHostedService<AgentWorker>();
    await builder.Build().RunAsync();
    return 0;
}
