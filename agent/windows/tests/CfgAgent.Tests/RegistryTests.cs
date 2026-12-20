using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Policy;
using Cfg.Agent.Settings;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cfg.Agent.Tests;

/// <summary>In-memory registry: records writes, never touches the machine.</summary>
public sealed class FakeRegistry : IRegistryAccess
{
    public readonly Dictionary<string, RegistryObservation> Values = new(StringComparer.OrdinalIgnoreCase);
    public readonly List<string> Writes = new(); public readonly List<string> Reads = new();
    static string K(string p, string n) => p + "\\" + n;
    public void Set(string p, string n, string kind, object data) => Values[K(p, n)] = new(true, kind, data);
    public RegistryObservation Read(string path, string name) { Reads.Add(K(path, name)); return Values.TryGetValue(K(path, name), out var o) ? o : new(false, null, null); }
    public void Write(RegistryRule r) { if (RegistrySafety.Problems(r).Count > 0) throw new InvalidOperationException("unsafe"); Writes.Add(r.Key); Values[K(r.Path, r.Name)] = new(true, r.Kind, r.Data); }
    public void Restore(string path, string name, RegistryObservation prior) { if (prior.Exists) Values[K(path, name)] = prior; else Values.Remove(K(path, name)); }
}

public static class RegistryTests
{
    const string Root = @"SOFTWARE\Policies\Microsoft\Windows\System";
    static RegistryRule Dw(string name, long v, string path = Root) => new("HKLM", path, name, "dword", v);

    public static void Register()
    {
        T.Add("registry: lock-out protection refuses sign-in surfaces and paths outside the Group Policy roots", () =>
        {
            T.Eq(0, RegistrySafety.Problems(Dw("EnableSmartScreen", 1)).Count);
            T.Eq(0, RegistrySafety.Problems(new("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "HomepageLocation", "string", "https://x.test.invalid")).Count);
            foreach (var bad in new[]
            {
                Dw("Start", 4, @"SYSTEM\CurrentControlSet\Services\CfgAgent"),
                Dw("Enabled", 0, @"SOFTWARE\Policies\Microsoft\PassportForWork"),
                Dw("Enabled", 0, @"SOFTWARE\Policies\Microsoft\Biometrics"),
                Dw("EnableLUA", 0, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"),
                new RegistryRule("HKLM", Root, "ExcludedCredentialProviders", "string", "{x}"),
                Dw("X", 1, @"SOFTWARE\Policies"), Dw("X", 1, @"SOFTWARE\Policies\..\Classes"), Dw("X", 1, @"\SOFTWARE\Policies\X"),
                new RegistryRule("HKCU", Root, "X", "dword", 1L), Dw("X", -1), Dw("X", (long)uint.MaxValue + 1),
                new RegistryRule("HKLM", Root, "X", "binary", "00"),
            })
                T.True(RegistrySafety.Problems(bad).Count > 0, bad.Key + " must be refused");
        });

        T.Add("registry: audit mode detects drift and missing values but writes nothing", () =>
        {
            var reg = new FakeRegistry(); reg.Set(Root, "A", "dword", 1L); reg.Set(Root, "B", "dword", 0L); reg.Set(Root, "C", "string", "1");
            var rules = new List<RegistryRule> { Dw("A", 1), Dw("B", 1), Dw("C", 1), Dw("D", 1), Dw("Start", 4, @"SYSTEM\CurrentControlSet\Services\X") };
            var journal = new Dictionary<string, RegistryJournalEntry>();
            var o = RegistryEnforcer.Apply(rules, reg, enforcing: false, journal, DateTimeOffset.UtcNow);
            T.Eq("compliant,drift,drift,missing,rejected", string.Join(",", o.Before.Select(f => f.State)));
            T.Eq(0, reg.Writes.Count, "audit never writes"); T.Eq(0, journal.Count);
            T.False(reg.Reads.Any(r => r.StartsWith("SYSTEM", StringComparison.OrdinalIgnoreCase)), "a rejected rule is never even read");
            var check = RegistryEnforcer.ToCheck(o, "audit");
            T.Eq("registry-baseline", check.Id); T.Eq("fail", check.Status);
            T.True(check.Detail.Contains("not remediated") && check.Detail.Contains("4 not compliant"), check.Detail);
        });

        T.Add("registry: enforce remediates drift, journals the prior value once, and restore puts it back", () =>
        {
            var reg = new FakeRegistry(); reg.Set(Root, "B", "dword", 0L);
            var rules = new List<RegistryRule> { Dw("B", 1), Dw("D", 7) };
            var journal = new Dictionary<string, RegistryJournalEntry>();
            var o = RegistryEnforcer.Apply(rules, reg, enforcing: true, journal, DateTimeOffset.UtcNow);
            T.Eq(2, o.Remediated.Count); T.True(o.Compliant); T.Eq("pass", RegistryEnforcer.ToCheck(o, "enforce").Status);
            T.Eq(2, journal.Count); T.True(journal[Dw("B", 1).Key].Existed); T.False(journal[Dw("D", 7).Key].Existed);
            // a user changes it back: remediated again, the original prior value is kept
            reg.Set(Root, "B", "dword", 5L);
            RegistryEnforcer.Apply(rules, reg, true, journal, DateTimeOffset.UtcNow);
            T.Eq("0", journal[Dw("B", 1).Key].Data, "journal keeps the value from before the agent first changed it");
            var restored = RegistryEnforcer.RestoreAll(journal, reg);
            T.Eq(2, restored.Count); T.Eq(0, journal.Count);
            T.Eq(0L, (long)reg.Read(Root, "B").Data!); T.False(reg.Read(Root, "D").Exists, "a value that did not exist is removed again");
        });

        T.Add("registry: the signed policy block is parsed (mode, values) and malformed entries are dropped", () =>
        {
            var p = EffectivePolicy.Parse("3", JsonNode.Parse("{\"registry\":{\"mode\":\"enforce\",\"values\":[{\"hive\":\"HKLM\",\"path\":\"SOFTWARE\\\\Policies\\\\A\",\"name\":\"N\",\"type\":\"dword\",\"data\":1},{\"hive\":\"HKLM\"}]}}"));
            T.True(p.RegistryEnforce); T.Eq(1, p.RegistryRules!.Count); T.Eq(1L, (long)p.RegistryRules[0].Data);
            T.True(EffectivePolicy.Parse("1", JsonNode.Parse("{}")).RegistryRules == null, "no registry policy -> nothing managed");
            T.False(EffectivePolicy.Parse("1", JsonNode.Parse("{\"registry\":{\"values\":[]}}")).RegistryEnforce, "default is audit");
        });

        T.Add("integration: signed registry policy is remediated in enforce mode and only audited under an emergency override", async () =>
        {
            using var srv = new FakeServer(); srv.Approved = true;
            var root = Tmp.Dir(); var paths = new AgentPaths(root, Path.Combine(root, "install")) { ApplyAcl = false };
            var store = new StateStore(paths.StateFile, new IdentityProtector());
            using var signer = new EcSigner();
            var runner = new FakeRunner((f, a) => new ProcResult(1, "", false));
            await Enroller.EnrollAsync(paths, store, srv.Url, FakeServer.GoodToken, true, [], runner, signer, null, CancellationToken.None);
            var reg = new FakeRegistry(); reg.Set(Root, "EnableSmartScreen", "dword", 0L);
            srv.PolicyJson = srv.Keys.PolicyEnvelope(11, DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"),
                "{\"registry\":{\"mode\":\"enforce\",\"values\":[{\"hive\":\"HKLM\",\"path\":\"SOFTWARE\\\\Policies\\\\Microsoft\\\\Windows\\\\System\",\"name\":\"EnableSmartScreen\",\"type\":\"dword\",\"data\":1}]}}");
            var engine = new AgentEngine(paths, store, NullLogger.Instance, runner, new FakeFacts(), new FakeInventory(), new FakeAuth(true, null),
                new EngineOptions { Signer = signer, RetryDelay = TimeSpan.FromMilliseconds(5), Protector = new IdentityProtector(), Registry = reg });

            // emergency override first: drift is detected and reported, nothing is written
            File.WriteAllText(paths.OverrideFile, srv.Keys.OverrideEnvelope(DateTimeOffset.UtcNow.AddHours(1).ToString("O")));
            await engine.RunCycleAsync(CancellationToken.None);
            T.Eq("override", engine.RegistryDecision.Mode); T.Eq(0, reg.Writes.Count, "no write under override");
            var check = srv.Bodies("/api/v1/agent/report").Last()["compliance"]!["checks"]!.AsArray().First(c => (string)c!["id"]! == "registry-baseline")!;
            T.Eq("fail", (string)check["status"]!);

            // override removed: the next cycle enforces and remediates, and reports pass
            File.Delete(paths.OverrideFile);
            await engine.RunCycleAsync(CancellationToken.None);
            T.Eq("enforce", engine.RegistryDecision.Mode);
            T.Eq(1, reg.Writes.Count); T.Eq(1L, (long)reg.Read(Root, "EnableSmartScreen").Data!);
            check = srv.Bodies("/api/v1/agent/report").Last()["compliance"]!["checks"]!.AsArray().First(c => (string)c!["id"]! == "registry-baseline")!;
            T.Eq("pass", (string)check["status"]!);
            var ev = srv.Bodies("/api/v1/agent/events").SelectMany(b => b["events"]!.AsArray()).Select(e => (string)e!["type"]!).ToList();
            T.True(ev.Contains("registry.drift") && ev.Contains("registry.remediated"), string.Join(",", ev));
            T.True(store.Load().RegistryJournal.Count == 1, "prior value journaled for restore");
        });
    }
}
