using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Core;
using Cfg.Agent.Ipc;
using Cfg.Agent.Session;
using Cfg.Agent.Tamper;
using Cfg.Agent.Update;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent;

public sealed class AgentWorker(AgentEngine engine, AgentPaths paths, IProcessRunner run, ILogger<AgentWorker> log, bool consoleMode = false) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        log.LogInformation("agent {V} starting", SelfUpdater.CurrentVersion);
        paths.EnsureCreated();
        using var watcher = new RegistryChangeWatcher();
        watcher.Changed += () => engine.WakeRequested = true;
        watcher.Start();
        // Console mode (dedicated-machine E2E) never touches the installed service: no named pipe (the service owns it), no tamper loop
        // (it would compare against and re-configure the installed service).
        var tasks = new List<Task>
        {
            Loop("cycle", CycleLoop, ct), Loop("guard", GuardLoop, ct),
            Loop("session", SessionLoop, ct), Loop("health", HealthLoop, ct),
        };
        if (!consoleMode) { tasks.Add(Loop("tamper", TamperLoop, ct)); tasks.Add(new PipeServer(engine, log).RunAsync(ct)); }
        await Task.WhenAll(tasks);
        log.LogInformation("agent stopping");
    }

    async Task Loop(string name, Func<CancellationToken, Task> body, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await body(ct); return; }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { log.LogError(ex, "{Loop} loop crashed; restarting", name); await Task.Delay(5000, ct); }
        }
    }

    async Task CycleLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var wait = TimeSpan.FromSeconds(60);
            try { wait = await engine.RunCycleAsync(ct); } catch (OperationCanceledException) { throw; } catch (Exception ex) { log.LogError(ex, "cycle failed"); }
            var until = DateTime.UtcNow + wait;
            // wake early on a registry change (debounced), an IPC install request, or shutdown
            while (DateTime.UtcNow < until && !engine.WakeRequested) await Task.Delay(1000, ct);
            if (engine.WakeRequested) { await Task.Delay(TimeSpan.FromSeconds(10), ct); engine.WakeRequested = false; }
        }
    }

    async Task GuardLoop(CancellationToken ct)
    {
        var guard = new ProcessGuard(log); var seen = new Dictionary<string, DateTime>();
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(2000, ct);
            engine.RefreshEnforcement(); // override expiry / recovery mode are re-evaluated continuously
            foreach (var (name, path, killed) in guard.Sweep(engine.Effective, engine.Decision.Enforcing))
            {
                if (seen.TryGetValue(name, out var t) && DateTime.UtcNow - t < TimeSpan.FromMinutes(10)) continue;
                seen[name] = DateTime.UtcNow;
                engine.Outbox.AddEvent(killed ? "app.blocked" : "app.blocklisted_running", killed ? "critical" : "warning", new { name, path, mode = engine.Decision.Mode });
            }
        }
    }

    async Task TamperLoop(CancellationToken ct)
    {
        var mon = new TamperMonitor(paths, engine.Outbox, run, log);
        while (!ct.IsCancellationRequested) { await mon.CheckAsync(); await Task.Delay(TimeSpan.FromMinutes(1), ct); }
    }

    async Task SessionLoop(CancellationToken ct)
    {
        var sm = new SessionMonitor { OnLogon = (sid, user) => engine.OnLogonAsync(sid, user, ct) };
        while (!ct.IsCancellationRequested) { await sm.PollAsync(); await Task.Delay(5000, ct); }
    }

    async Task HealthLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var tmp = paths.HealthFile + ".tmp";
                File.WriteAllText(tmp, new JsonObject { ["version"] = SelfUpdater.CurrentVersion.ToString(), ["at"] = DateTimeOffset.UtcNow.ToString("O") }.ToJsonString());
                File.Move(tmp, paths.HealthFile, true);
            }
            catch (Exception) { }
            await Task.Delay(5000, ct);
        }
    }
}
