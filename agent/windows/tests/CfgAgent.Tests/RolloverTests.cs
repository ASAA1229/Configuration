using System.Diagnostics;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Policy;

namespace Cfg.Agent.Tests;

/// <summary>Server key roll-over (CFG-O05) and the gate of the console run mode (CFG-I04).</summary>
public static class RolloverTests
{
    static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-01T12:00:00Z");

    static string KeySet(ServerKeys signer, ServerKeys current, ServerKeys? next, DateTimeOffset? activatesAt, DateTimeOffset issuedAt)
    {
        var payload = new JsonObject
        {
            ["current"] = new JsonObject { ["keyId"] = "c", ["publicKeyPem"] = current.Pem },
            ["next"] = next == null ? null : new JsonObject { ["keyId"] = "n", ["publicKeyPem"] = next.Pem, ["activatesAt"] = activatesAt!.Value.ToString("O") },
            ["issuedAt"] = issuedAt.ToString("O"),
        };
        var sig = signer.SignB64(Canonical.Serialize(payload));
        payload["signature"] = sig; payload["signatureAlg"] = "Ed25519";
        return payload.ToJsonString();
    }

    static AgentState Pinned(ServerKeys k) => new() { ServerSigningPublicKeyPem = k.Pem, DeviceId = "dev" };

    static bool VerifiesAnyPolicy(AgentState st, ServerKeys signer, DateTimeOffset now)
    {
        var env = signer.PolicyEnvelope(1, DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"), "{\"apps\":{\"mode\":\"audit\"}}");
        foreach (var key in KeyRollover.TrustedKeys(st, now))
        {
            try { PolicyVerifier.Verify(env, key); return true; } catch (InvalidDataException) { }
        }
        return false;
    }

    public static void Register()
    {
        // ---------- key roll-over ----------
        T.Add("rollover: a key set signed by the pinned key schedules the next key; it is trusted only from its activation time; then it is promoted", () =>
        {
            ServerKeys k0 = new(), k1 = new();
            var st = Pinned(k0);
            var activates = Now.AddDays(7);
            var o = KeyRollover.Apply(KeySet(k0, k0, k1, activates, Now), st, Now);
            T.Eq("scheduled", o.Kind);
            T.Eq(k0.Pem, st.ServerSigningPublicKeyPem); T.Eq(k1.Pem, st.PendingServerKeyPem);
            // before activation only the old key signs policies
            T.True(VerifiesAnyPolicy(st, k0, Now.AddDays(1)), "old key before activation");
            T.False(VerifiesAnyPolicy(st, k1, Now.AddDays(1)), "next key must not be trusted before activation");
            // after activation a policy signed with the NEW key verifies (and the old one still does until promotion)
            var later = activates.AddMinutes(1);
            T.True(VerifiesAnyPolicy(st, k1, later), "policy signed with the new key after activation");
            T.True(VerifiesAnyPolicy(st, k0, later));
            // the server now signs the key set with the new key; the agent promotes it
            var p = KeyRollover.Apply(KeySet(k1, k1, null, null, later), st, later);
            T.Eq("promoted", p.Kind);
            T.Eq(k1.Pem, st.ServerSigningPublicKeyPem); T.True(st.PendingServerKeyPem == null);
            T.True(VerifiesAnyPolicy(st, k1, later));
            T.False(VerifiesAnyPolicy(st, k0, later), "the retired key no longer verifies anything");
        });

        T.Add("rollover: forged key sets are rejected and change nothing", () =>
        {
            ServerKeys k0 = new(), k1 = new(), evil = new();
            var st = Pinned(k0);
            string before() => st.ServerSigningPublicKeyPem + "|" + st.PendingServerKeyPem + "|" + st.PendingServerKeyActivatesAt;
            var b = before();
            // 1. signed by an attacker key that announces itself
            T.True(KeyRollover.Apply(KeySet(evil, k0, evil, Now.AddDays(1), Now), st, Now).Rejected, "unknown signer");
            // 2. signed by the pinned key, content altered afterwards
            var good = JsonNode.Parse(KeySet(k0, k0, k1, Now.AddDays(7), Now))!.AsObject();
            good["next"]!["activatesAt"] = Now.AddMinutes(-5).ToString("O");
            T.True(KeyRollover.Apply(good.ToJsonString(), st, Now).Rejected, "altered after signing");
            // 3. signed by the pinned key but naming another key as current (a silent swap)
            T.True(KeyRollover.Apply(KeySet(k0, evil, null, null, Now), st, Now).Rejected, "current key swapped");
            // 4. the announced next key signing before it was ever announced / before activation
            T.True(KeyRollover.Apply(KeySet(k1, k1, null, null, Now), st, Now).Rejected, "never-announced key signs itself");
            T.Eq("scheduled", KeyRollover.Apply(KeySet(k0, k0, k1, Now.AddDays(7), Now), st, Now).Kind);
            T.True(KeyRollover.Apply(KeySet(k1, k1, null, null, Now), st, Now).Rejected, "announced but not yet active key cannot vouch for itself");
            // 5. active next key signing a key set that names a different current key
            T.True(KeyRollover.Apply(KeySet(k1, evil, null, null, Now.AddDays(8)), st, Now.AddDays(8)).Rejected, "next key must name itself");
            // 6. garbage and truncated input
            T.True(KeyRollover.Apply("{not json", st, Now).Rejected);
            T.True(KeyRollover.Apply("{\"current\":{\"publicKeyPem\":\"x\"},\"issuedAt\":\"2026-12-01T00:00:00Z\",\"signature\":\"AAAA\"}", st, Now).Rejected);
            // 7. issuedAt far in the future
            T.True(KeyRollover.Apply(KeySet(k0, k0, null, null, Now.AddDays(30)), st, Now).Rejected, "future issuedAt");
            T.Eq(k0.Pem, st.ServerSigningPublicKeyPem);
            T.Eq(k1.Pem, st.PendingServerKeyPem); // only the one legitimate announcement from step 4 is kept
            T.True(b != before());
        });

        T.Add("rollover: a rejected key set leaves the state untouched (nothing half applied)", () =>
        {
            ServerKeys k0 = new(), evil = new();
            var st = Pinned(k0);
            var b = st.ServerSigningPublicKeyPem + "|" + st.PendingServerKeyPem;
            var bad = JsonNode.Parse(KeySet(k0, k0, evil, Now.AddDays(3), Now))!.AsObject();
            bad["next"]!["publicKeyPem"] = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----";
            T.True(KeyRollover.Apply(bad.ToJsonString(), st, Now).Rejected);
            T.Eq(b, st.ServerSigningPublicKeyPem + "|" + st.PendingServerKeyPem);
        });

        T.Add("rollover: the pinned key can cancel an announced roll-over before activation", () =>
        {
            ServerKeys k0 = new(), k1 = new();
            var st = Pinned(k0);
            KeyRollover.Apply(KeySet(k0, k0, k1, Now.AddDays(7), Now), st, Now);
            T.Eq("cancelled", KeyRollover.Apply(KeySet(k0, k0, null, null, Now.AddDays(1)), st, Now.AddDays(1)).Kind);
            T.True(st.PendingServerKeyPem == null);
        });

        // ---------- console run mode gate ----------
        string[] A(params string[] a) => a;
        var tmp = Tmp.Dir();
        T.Add("console gate: console-only options are refused without --console (the service never accepts them)", () =>
        {
            foreach (var o in new[] { "--data-dir", "--allow-loopback-http", "--server", "--token", "--once" })
            {
                var r = ConsoleGate.Evaluate(A("run", o, tmp), false);
                T.True(!r.IsConsole && r.Error != null && r.Error.Contains("--console"), o);
            }
            T.True(ConsoleGate.Evaluate(A("run"), false).Error == null);
            T.True(!ConsoleGate.Evaluate(A("run"), false).IsConsole);
        });
        T.Add("console gate: refused when running as a Windows service", () =>
        {
            var r = ConsoleGate.Evaluate(A("run", "--console", "--data-dir", tmp), true);
            T.True(r.Error != null && r.Error.Contains("service"), r.Error);
            T.True(r.Options == null);
        });
        T.Add("console gate: --data-dir is mandatory, absolute, and never ProgramData, Program Files, Windows or a drive root", () =>
        {
            T.True(ConsoleGate.Evaluate(A("run", "--console"), false).Error != null, "missing data-dir");
            T.True(ConsoleGate.Evaluate(A("run", "--console", "--data-dir", "relative\\dir"), false).Error!.Contains("absolute"));
            var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            foreach (var bad in new[] { pd, Path.Combine(pd, "ASAA", "Configuration", "Agent"), Path.Combine(pd, "ASAA", "Configuration", "Agent", "..", "Agent"),
                                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                                        Path.GetPathRoot(tmp)! })
            {
                var r = ConsoleGate.Evaluate(A("run", "--console", "--data-dir", bad), false);
                T.True(r.Error != null && r.Options == null, "must refuse " + bad);
            }
            // the case-insensitive spelling of ProgramData is refused as well
            T.True(ConsoleGate.Evaluate(A("run", "--console", "--data-dir", pd.ToUpperInvariant() + "\\X"), false).Error != null);
        });
        T.Add("console gate: a junction pointing anywhere is refused (it could lead into ProgramData)", () =>
        {
            var target = Tmp.Dir(); var link = Path.Combine(Tmp.Dir(), "link");
            using var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
            p.WaitForExit();
            T.True(Directory.Exists(link), "junction created for the test");
            try
            {
                var r = ConsoleGate.Evaluate(A("run", "--console", "--data-dir", Path.Combine(link, "agent")), false);
                T.True(r.Error != null && r.Error.Contains("junction"), r.Error);
            }
            finally { Directory.Delete(link); }
        });
        T.Add("console gate: a plain directory outside the protected locations is accepted and carries the options", () =>
        {
            var r = ConsoleGate.Evaluate(A("run", "--console", "--data-dir", Path.Combine(tmp, "agent"), "--allow-loopback-http", "--server", "http://127.0.0.1:55480", "--token", "t", "--once"), false);
            T.True(r.Error == null && r.Options != null, r.Error);
            T.True(r.Options!.AllowLoopbackHttp && r.Options.Once && r.Options.Server == "http://127.0.0.1:55480" && r.Options.Token == "t");
            T.Eq(Path.Combine(tmp, "agent"), r.Options.DataDir);
        });
        T.Add("process runner: PowerShell JSON output is not polluted by CLIXML on stderr (enrollment sent an empty serial before)", async () =>
        {
            var r = await ProcessRunner.RunPowerShell(new ProcessRunner(), "$ProgressPreference='Continue'; Write-Progress -Activity x -Status y; [ordered]@{ serial='S1' } | ConvertTo-Json -Compress", TimeSpan.FromSeconds(60));
            T.Eq(0, r.ExitCode);
            T.Eq("S1", (string?)(JsonNode.Parse(r.Output) as JsonObject)?["serial"]);
        });
        T.Add("console mode: its paths live entirely under the data directory", () =>
        {
            var o = new ConsoleOptions(Path.Combine(tmp, "agent"), true, null, null, true);
            var paths = ConsoleRunner.PathsFor(o);
            foreach (var p in new[] { paths.Root, paths.InstallDir, paths.StateFile, paths.Queue, paths.Packages, paths.Staging, paths.UpdateJournal })
                T.True(p.StartsWith(o.DataDir, StringComparison.OrdinalIgnoreCase), p);
            T.False(paths.ApplyAcl, "no ACL changes outside the test directory");
        });
    }
}
