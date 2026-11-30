using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Checks;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Ipc;
using Cfg.Agent.Net;
using Cfg.Agent.Packages;
using Cfg.Agent.Policy;
using Cfg.Agent.Session;
using Cfg.Agent.Tamper;
using Cfg.Agent.Update;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cfg.Agent.Tests;

public static class UnitTests
{
    static byte[] H(string hex) => Convert.FromHexString(hex);
    static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-29T12:00:00Z");

    public static void Register()
    {
        // ---------- Ed25519 / canonical JSON ----------
        T.Add("ed25519: RFC 8032 test vector 1 (empty message)", () =>
        {
            var seed = H("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
            var pub = H("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            var sig = H("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            T.True(Ed25519.PublicKeyFromSeed(seed).SequenceEqual(pub), "pubkey derivation");
            T.True(Ed25519.Sign(seed, []).SequenceEqual(sig), "signature");
            T.True(Ed25519.Verify(pub, [], sig));
        });
        T.Add("ed25519: RFC 8032 test vector 2 (one byte)", () =>
        {
            var pub = H("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
            var sig = H("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
            T.True(Ed25519.Verify(pub, [0x72], sig));
            T.False(Ed25519.Verify(pub, [0x73], sig), "wrong message");
            var bad = (byte[])sig.Clone(); bad[10] ^= 1;
            T.False(Ed25519.Verify(pub, [0x72], bad), "flipped signature bit");
        });
        T.Add("ed25519: SPKI PEM parse and round trip", () =>
        {
            var k = new ServerKeys();
            T.True(Ed25519.ParseSpkiPem(k.Pem).SequenceEqual(k.Pub));
            T.Throws<FormatException>(() => Ed25519.ParseSpkiPem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"));
        });
        T.Add("canonical json: sorted keys at every level, no whitespace", () =>
        {
            var n = JsonNode.Parse("{\"b\":1,\"a\":{\"z\":[3,{\"y\":true,\"x\":null}],\"c\":\"s p\"}}");
            T.Eq("{\"a\":{\"c\":\"s p\",\"z\":[3,{\"x\":null,\"y\":true}]},\"b\":1}", Canonical.Serialize(n));
        });

        // ---------- request signing ----------
        T.Add("request signing: string-to-sign matches the contract", () =>
        {
            var body = Encoding.UTF8.GetBytes("{}");
            var s = RequestSigner.StringToSign("post", "/api/v1/agent/report", "2026-11-29T12:00:00.000Z", "00112233445566778899aabbccddeeff", body);
            T.Eq("POST\n/api/v1/agent/report\n2026-11-29T12:00:00.000Z\n00112233445566778899aabbccddeeff\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", s);
            T.Eq("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", RequestSigner.BodyHashHex([]));
        });
        T.Add("request signing: headers, DER signature verifies with device public key, fresh nonces", () =>
        {
            using var key = new EcSigner();
            var body = Encoding.UTF8.GetBytes("{\"a\":1}");
            var h1 = RequestSigner.Sign(key, "dev-1", "POST", "/api/v1/agent/events", body, Now);
            var h2 = RequestSigner.Sign(key, "dev-1", "POST", "/api/v1/agent/events", body, Now);
            T.Eq("2026-11-29T12:00:00.000Z", h1.Timestamp);
            T.Eq(32, h1.Nonce.Length);
            T.True(h1.Nonce != h2.Nonce);
            T.True(RequestSigner.VerifyDer(key.PublicKeyPem, RequestSigner.StringToSign("POST", "/api/v1/agent/events", h1.Timestamp, h1.Nonce, body), h1.Signature));
            T.False(RequestSigner.VerifyDer(key.PublicKeyPem, RequestSigner.StringToSign("POST", "/api/v1/agent/events", h1.Timestamp, h1.Nonce, Encoding.UTF8.GetBytes("{\"a\":2}")), h1.Signature), "body tamper");
        });
        T.Add("transport: https required, http only for loopback behind the flag", () =>
        {
            ApiClient.ValidateServer("https://cfg.example.com", false);
            T.Throws<ArgumentException>(() => ApiClient.ValidateServer("http://cfg.example.com", true));
            T.Throws<ArgumentException>(() => ApiClient.ValidateServer("http://127.0.0.1:5000", false));
            ApiClient.ValidateServer("http://127.0.0.1:5000", true);
            ApiClient.ValidateServer("http://localhost:5000", true);
        });

        // ---------- policy ----------
        T.Add("policy: valid signature accepted; effective policy parsed", () =>
        {
            var k = new ServerKeys();
            var env = k.PolicyEnvelope(7, "2026-11-28T00:00:00Z", "{\"apps\":{\"mode\":\"enforce\",\"allowlist\":[\"Good App\"],\"blocklist\":[{\"exe\":\"evil.exe\"}]},\"compliance\":{\"minOsBuild\":22631}}");
            var v = PolicyVerifier.Verify(env, k.Pub);
            T.Eq("7", v.Version);
            T.True(v.Effective.EnforceMode);
            T.Eq(1, v.Effective.Allowlist!.Count);
            T.Eq(22631, v.Effective.MinOsBuild);
        });
        T.Add("policy: tampered policy is rejected", () =>
        {
            var k = new ServerKeys();
            var env = k.PolicyEnvelope(7, "2026-11-28T00:00:00Z", "{\"apps\":{\"mode\":\"audit\"}}");
            var tampered = env.Replace("\"audit\"", "\"enforce\"");
            T.Throws<InvalidDataException>(() => PolicyVerifier.Verify(tampered, k.Pub), "signature");
            var v2 = env.Replace("\"version\":7", "\"version\":8");
            T.Throws<InvalidDataException>(() => PolicyVerifier.Verify(v2, k.Pub), "signature");
            T.Throws<InvalidDataException>(() => PolicyVerifier.Verify(env, new ServerKeys().Pub), "signature");
            var nosig = JsonNode.Parse(env)!.AsObject(); nosig.Remove("signature");
            T.Throws<InvalidDataException>(() => PolicyVerifier.Verify(nosig.ToJsonString(), k.Pub), "no signature");
        });
        T.Add("policy: rollback to an older version is detected", () =>
        {
            var k = new ServerKeys();
            var old = PolicyVerifier.Verify(k.PolicyEnvelope(5, "2026-11-01T00:00:00Z", "{}"), k.Pub);
            T.True(PolicyVerifier.IsRollback("6", DateTimeOffset.Parse("2026-11-10T00:00:00Z"), old));
            T.False(PolicyVerifier.IsRollback("5", DateTimeOffset.Parse("2026-11-01T00:00:00Z"), old));
            T.False(PolicyVerifier.IsRollback(null, null, old));
        });
        T.Add("policy: allowlist semantics (absent = unrestricted, empty = nothing allowed)", () =>
        {
            var apps = new[] { new InstalledApp("Some App", "1.0", "ACME", "hklm-64"), new InstalledApp("Managed App", "1.0", "ACME", "managed") };
            var absent = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{}}"));
            T.True(AppEvaluator.Evaluate(apps, absent).All(f => f.Verdict == AppEvaluator.Allowed));
            var empty = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"allowlist\":[]}}"));
            var res = AppEvaluator.Evaluate(apps, empty);
            T.Eq(AppEvaluator.Unauthorized, res[0].Verdict);
            T.Eq(AppEvaluator.Allowed, res[1].Verdict, "agent-managed install stays allowed");
        });
        T.Add("policy: blocklist + unmanaged installs flagged", () =>
        {
            var p = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"blocklist\":[\"Bad*\"],\"flagUnmanagedInstalls\":true}}"));
            var r = AppEvaluator.Evaluate([new("BadTool", "1", "x", "hklm-64"), new("Other", "1", "x", "hklm-64"), new("Mine", "1", "x", "managed")], p);
            T.Eq(AppEvaluator.Blocklisted, r[0].Verdict);
            T.Eq(AppEvaluator.UnmanagedInstall, r[1].Verdict);
            T.Eq(AppEvaluator.Allowed, r[2].Verdict);
        });
        T.Add("applocker: generated policy is audit-only and denies blocklisted exe", () =>
        {
            var xml = AppLockerPolicyGenerator.Generate([new AppRule(null, null, "evil.exe"), new AppRule(null, "Shady Corp", null)]);
            T.True(xml.Contains("EnforcementMode=\"AuditOnly\""));
            T.False(xml.Contains("EnforcementMode=\"Enabled\""));
            T.True(xml.Contains("*\\evil.exe") && xml.Contains("Action=\"Deny\""));
            T.True(xml.Contains("Shady Corp"));
        });

        // ---------- override + enforcement ----------
        T.Add("override: valid, expired, over 72h, other device, bad signature", () =>
        {
            var k = new ServerKeys();
            JsonObject Env(string json) => (JsonObject)JsonNode.Parse(json)!;
            T.True(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-30T12:00:00Z", "2026-11-29T11:00:00Z")), k.Pub, "dev", Now).Active, "valid 25h");
            T.True(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-12-02T10:00:00Z", "2026-11-29T11:00:00Z")), k.Pub, "dev", Now).Active, "71h ok");
            T.False(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-29T11:59:59Z", "2026-11-29T00:00:00Z")), k.Pub, "dev", Now).Active, "expired");
            T.False(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-12-05T00:00:00Z", "2026-11-29T00:00:00Z")), k.Pub, "dev", Now).Active, "over 72h");
            T.False(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-12-05T00:00:00Z")), k.Pub, "dev", Now).Active, "no issuedAt, >72h from now");
            T.False(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-30T00:00:00Z", null, "other-dev")), k.Pub, "dev", Now).Active, "wrong device");
            T.True(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-30T00:00:00Z", null, "dev")), k.Pub, "dev", Now).Active, "scoped to this device");
            var forged = Env(k.OverrideEnvelope("2026-11-30T00:00:00Z")); forged["token"]!["expiresAt"] = "2027-01-01T00:00:00Z";
            T.False(OverrideValidator.Validate(forged, k.Pub, "dev", Now).Active, "tampered expiry");
            T.False(OverrideValidator.Validate(Env(new ServerKeys().OverrideEnvelope("2026-11-30T00:00:00Z")), k.Pub, "dev", Now).Active, "wrong key");
            T.True(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-29T12:30:00Z", "2026-11-29T00:00:00Z")), k.Pub, "dev", Now).Active);
            T.False(OverrideValidator.Validate(Env(k.OverrideEnvelope("2026-11-29T12:30:00Z", "2026-11-29T00:00:00Z")), k.Pub, "dev", Now.AddMinutes(31)).Active, "expires as time passes");
        });
        T.Add("enforcement: audit by default; enforce only per signed policy; override and recovery disable it", () =>
        {
            var k = new ServerKeys();
            var audit = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"mode\":\"audit\"}}"));
            T.False(EnforcementGate.Decide(audit, k.Pub, "dev", Now, null, null).Enforcing);
            T.False(EnforcementGate.Decide(EffectivePolicy.Default, null, null, Now, null, null).Enforcing);
            var enforce = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"mode\":\"enforce\"}}"));
            T.True(EnforcementGate.Decide(enforce, k.Pub, "dev", Now, null, null).Enforcing);
            var viaFile = EnforcementGate.Decide(enforce, k.Pub, "dev", Now, k.OverrideEnvelope("2026-11-30T00:00:00Z"), null);
            T.False(viaFile.Enforcing); T.Eq("override", viaFile.Mode);
            T.True(EnforcementGate.Decide(enforce, k.Pub, "dev", Now, k.OverrideEnvelope("2026-11-29T11:00:00Z"), null).Enforcing, "expired override re-enables");
            var inPolicy = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"mode\":\"enforce\"},\"override\":" + k.OverrideEnvelope("2026-11-30T00:00:00Z") + "}"));
            T.False(EnforcementGate.Decide(inPolicy, k.Pub, "dev", Now, null, null).Enforcing);
            var rec = EnforcementGate.Decide(enforce, k.Pub, "dev", Now, null, Now.AddHours(1).ToString("O"));
            T.False(rec.Enforcing); T.Eq("recovery", rec.Mode);
            T.True(EnforcementGate.Decide(enforce, k.Pub, "dev", Now, null, Now.AddMinutes(-1).ToString("O")).Enforcing, "expired recovery");
            T.True(EnforcementGate.Decide(enforce, k.Pub, "dev", Now, null, Now.AddDays(30).ToString("O")).Enforcing, "recovery capped at 24h");
        });
        T.Add("process guard: system and admin recovery tools are never terminated", () =>
        {
            foreach (var n in new[] { "explorer", "cmd", "powershell", "taskmgr", "regedit", "lsass", "CfgAgent", "msiexec" }) T.True(ProcessGuard.IsProtected(n, null), n);
            T.True(ProcessGuard.IsProtected("whatever", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "x.exe")));
            T.False(ProcessGuard.IsProtected("evil", @"C:\Users\u\evil.exe"));
            var p = EffectivePolicy.Parse("1", JsonNode.Parse("{\"apps\":{\"blocklist\":[{\"exe\":\"evil.exe\"}]}}"));
            T.True(ProcessGuard.Match(p, "evil", null) != null); T.True(ProcessGuard.Match(p, "good", null) == null);
        });

        // ---------- package verification chain ----------
        T.Add("package chain: valid package passes; every link breaks verification when altered", () =>
        {
            var k = new ServerKeys(); var content = Encoding.UTF8.GetBytes("INSTALLER-BYTES");
            var pkg = k.Package("app-1", "1.2.3", content, "msi", "ACME Corp");
            var sha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
            PackageVerifier.Verify(pkg, "x", sha, content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp, O=ACME"));
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", "00" + sha[2..], content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp")), "sha256 mismatch");
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", sha, content.Length + 1, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp")), "size");
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", sha, content.Length, "ff" + sha[2..], pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp")), "header");
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", sha, content.Length, sha, pkg.Signature, new ServerKeys().Pub, new FakeAuth(true, "CN=ACME Corp")), "signature invalid");
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", sha, content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(false, "CN=ACME Corp")), "Authenticode");
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(pkg, "x", sha, content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=Mallory")), "publisher");
            var swapped = new AssignedPackage { PackageId = pkg.PackageId, Version = "9.9.9", Sha256 = pkg.Sha256, Size = pkg.Size, InstallerType = "msi", CreatedAt = pkg.CreatedAt, ExpectedPublisher = "ACME Corp", Signature = pkg.Signature };
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(swapped, "x", sha, content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp")), "signature invalid");
            var noPub = new AssignedPackage { PackageId = pkg.PackageId, Version = pkg.Version, Sha256 = pkg.Sha256, Size = pkg.Size, InstallerType = "msi", CreatedAt = pkg.CreatedAt, Signature = pkg.Signature };
            T.Throws<PackageVerificationException>(() => PackageVerifier.Verify(noPub, "x", sha, content.Length, sha, pkg.Signature, k.Pub, new FakeAuth(true, "CN=ACME Corp")), "signature invalid"); // expectedPublisher is part of the signed manifest
        });
        T.Add("package chain: Authenticode is skipped when the manifest has no expectedPublisher", () =>
        {
            var k = new ServerKeys(); var c = Encoding.UTF8.GetBytes("zz");
            var pkg = k.Package("p", "1.0.0", c);
            var sha = Convert.ToHexString(SHA256.HashData(c)).ToLowerInvariant();
            PackageVerifier.Verify(pkg, "x", sha, c.Length, null, null, k.Pub, new FakeAuth(false, null));
        });
        T.Add("package: manifest list parsing and safe silent args", () =>
        {
            var l = AssignedPackage.ParseList("{\"packages\":[{\"packageId\":\"a\",\"version\":\"1\",\"sha256\":\"AB\",\"size\":3,\"installerType\":\"msi\",\"createdAt\":\"t\",\"signature\":\"s\"},{\"id\":\"b\"}]}");
            T.Eq(1, l.Count); T.Eq("ab", l[0].Sha256);
            T.Eq("{\"createdAt\":\"t\",\"installerType\":\"msi\",\"packageId\":\"a\",\"sha256\":\"ab\",\"size\":3,\"version\":\"1\"}", l[0].CanonicalManifest());
            T.True(PackageManager.SafeArgs("/S /norestart", "exe").SequenceEqual(["/S", "/norestart"]));
            T.True(PackageManager.SafeArgs("/S & calc.exe", "exe").SequenceEqual(["/S"]), "injection falls back to default");
            T.True(PackageManager.SafeArgs(null, "msi").SequenceEqual(["/qn", "/norestart"]));
            T.True(PackageManager.Succeeded(3010) && !PackageManager.Succeeded(1603));
        });
        T.Add("package: failed update rolls back to the previous version", async () =>
        {
            var root = Tmp.Dir(); var paths = new AgentPaths(root, Path.Combine(root, "install")) { ApplyAcl = false }; paths.EnsureCreated();
            var store = new StateStore(paths.StateFile, new IdentityProtector());
            var k = new ServerKeys();
            var v1 = Encoding.UTF8.GetBytes("v1-installer"); var v2 = Encoding.UTF8.GetBytes("v2-installer");
            var prevDir = Path.Combine(paths.Packages, "app", "1.0.0"); Directory.CreateDirectory(prevDir);
            var prevFile = Path.Combine(prevDir, "installer.msi"); File.WriteAllBytes(prevFile, v1);
            store.Update(s => { s.DeviceId = "d"; s.Packages["app"] = new InstalledPackage { PackageId = "app", Name = "App", Version = "1.0.0", InstallerType = "msi", File = prevFile, Sha256 = PackageVerifier.Sha256File(prevFile) }; });
            var inv = new FakeInventory(); inv.Apps.Add(new("App", "1.0.0", "ACME", "hklm-64"));
            int installs = 0;
            var runner = new FakeRunner((f, a) => { installs++; return installs == 1 ? new ProcResult(1603, "", false) : new ProcResult(0, "", false); });
            var pm = new PackageManager(paths, store, NullLogger.Instance, runner, new FakeAuth(true, null), inv);
            var pkg2 = k.Package("app", "2.0.0", v2, "msi", null, "App");
            using var api = new ApiClient(new ApiOptions { Server = "http://127.0.0.1:1", AllowLoopbackHttp = true, MaxRetries = 0 }, new EcSigner(), "d", new StubHandler(v2, pkg2));
            var o = await pm.InstallAsync(pkg2, api, k.Pub, CancellationToken.None);
            T.Eq("rolled_back", o.Status, o.Detail);
            T.Eq(2, installs);
            T.Eq("1.0.0", store.Load().Packages["app"].Version);
            T.True(runner.Calls[1].Args.Contains(prevFile), "second install call re-installs v1 installer");
        });
        T.Add("package: tampered download is rejected before any installer runs", async () =>
        {
            var root = Tmp.Dir(); var paths = new AgentPaths(root, root) { ApplyAcl = false }; paths.EnsureCreated();
            var store = new StateStore(paths.StateFile, new IdentityProtector()); var k = new ServerKeys();
            var good = Encoding.UTF8.GetBytes("good"); var evil = Encoding.UTF8.GetBytes("evil");
            var runner = new FakeRunner((f, a) => new ProcResult(0, "", false));
            var pm = new PackageManager(paths, store, NullLogger.Instance, runner, new FakeAuth(true, null), new FakeInventory());
            var pkg = k.Package("app", "1.0.0", good);
            using var api = new ApiClient(new ApiOptions { Server = "http://127.0.0.1:1", AllowLoopbackHttp = true, MaxRetries = 0 }, new EcSigner(), "d", new StubHandler(evil, pkg));
            var o = await pm.InstallAsync(pkg, api, k.Pub, CancellationToken.None);
            T.Eq("failed", o.Status); T.True(o.Detail.Contains("sha256") || o.Detail.Contains("verification") || o.Detail.Contains("size"), o.Detail);
            T.Eq(0, runner.Calls.Count);
        });

        // ---------- inventory ----------
        T.Add("inventory: parses Uninstall keys from a registry export fixture", () =>
        {
            var reg = Fixtures.UninstallReg;
            var rd = new RegExportReader(reg, "HKEY_LOCAL_MACHINE");
            var apps = InventoryParser.ReadUninstall(rd, InventoryParser.UninstallPath, "hklm-64");
            T.Eq(3, apps.Count);
            T.True(apps.Any(a => a.Name == "7-Zip 23.01 (x64)" && a.Version == "23.01" && a.Publisher == "Igor Pavlov" && a.Source == "hklm-64"));
            T.True(apps.Any(a => a.Name == "Contoso \"Quoted\" Tool" && a.Version == "4.0.1"));
            T.True(apps.Any(a => a.Name == "NoVersionApp" && a.Version == ""));
            T.False(apps.Any(a => a.Name.Contains("KB5000")), "hotfix hidden");
            T.False(apps.Any(a => a.Name == "Hidden Component"), "SystemComponent=1 hidden");
            T.False(apps.Any(a => a.Name == "Child Of Parent"), "ParentKeyName hidden");
            var wow = InventoryParser.ReadUninstall(rd, InventoryParser.UninstallPath32, "hklm-32");
            T.Eq(1, wow.Count); T.Eq("hklm-32", wow[0].Source);
            T.True(apps.First(a => a.Name.StartsWith("7-Zip")).UninstallString!.Contains("MsiExec"));
        });
        T.Add("inventory: MSIX json (single object and array) and dedupe/diff", () =>
        {
            var one = InventoryParser.ParseMsixJson("{\"Name\":\"Contoso.App\",\"Version\":\"1.2.3.0\",\"Publisher\":\"CN=Contoso Ltd, O=Contoso, C=US\"}");
            T.Eq(1, one.Count); T.Eq("Contoso Ltd", one[0].Publisher); T.Eq("msix", one[0].Source);
            T.Eq(2, InventoryParser.ParseMsixJson("[{\"Name\":\"A\",\"Version\":\"1\",\"Publisher\":\"CN=X\"},{\"Name\":\"B\",\"Version\":\"2\",\"Publisher\":\"CN=Y\"}]").Count);
            T.Eq(0, InventoryParser.ParseMsixJson("").Count);
            var a = new InstalledApp("A", "1", "p", "msix"); var b = new InstalledApp("B", "1", "p", "msix");
            T.Eq(1, InventoryParser.Dedupe([a, a, b]).Count(x => x.Name == "A"));
            var d = InventoryDiff.Compute([a], [b]);
            T.Eq("B", d.Added[0].Name); T.Eq("A", d.Removed[0].Name);
        });
        T.Add("inventory: uninstall command only built from safe, registered uninstallers", () =>
        {
            var msi = new InstalledApp("X", "1", "p", "hklm-64") { UninstallString = "MsiExec.exe /X{AAAAAAAA-1111-2222-3333-444444444444}" };
            var cmd = PackageManager.BuildUninstall(msi)!.Value;
            T.True(cmd.File.EndsWith("msiexec.exe", StringComparison.OrdinalIgnoreCase));
            T.True(cmd.Args.SequenceEqual(["/x", "{AAAAAAAA-1111-2222-3333-444444444444}", "/qn", "/norestart"]));
            T.True(PackageManager.BuildUninstall(new InstalledApp("X", "1", "p", "s") { UninstallString = "cmd /c calc" }) == null);
            T.True(PackageManager.BuildUninstall(new InstalledApp("X", "1", "p", "s") { QuietUninstallString = "relative.exe /S" }) == null);
        });

        // ---------- compliance ----------
        T.Add("compliance: all-good facts pass with the contract check ids", () =>
        {
            var r = ComplianceEvaluator.Evaluate(new FakeFacts().Facts, EffectivePolicy.Parse("1", JsonNode.Parse("{\"compliance\":{\"minOsBuild\":22631,\"maxScreenLockSeconds\":900,\"allowedLocalAdmins\":[\"Administrator\"],\"maxSignatureAgeDays\":7}}")));
            T.True(r.Select(c => c.Id).SequenceEqual(["disk-encryption", "defender-realtime", "firewall", "os-min-version", "screen-lock", "local-admin"]));
            T.True(r.All(c => c.Status == "pass"), string.Join(",", r.Where(c => c.Status != "pass").Select(c => c.Id + ":" + c.Detail)));
        });
        T.Add("compliance: failures map to the right checks", () =>
        {
            var f = new FakeFacts().Facts;
            f.BitLockerProtectionStatus = 0; f.DefenderRealtime = false; f.FirewallPublic = false; f.OsBuild = 19045; f.ScreenLockSeconds = 3600; f.LocalAdmins = ["PC\\Administrator", "PC\\bob"]; f.PendingReboot = true;
            var p = EffectivePolicy.Parse("1", JsonNode.Parse("{\"compliance\":{\"minOsBuild\":22631,\"maxScreenLockSeconds\":900,\"allowedLocalAdmins\":[\"Administrator\"]}}"));
            var r = ComplianceEvaluator.Evaluate(f, p).ToDictionary(c => c.Id);
            foreach (var id in r.Keys) T.Eq("fail", r[id].Status, id);
            T.True(r["firewall"].Detail.Contains("public")); T.True(r["local-admin"].Detail.Contains("bob")); T.True(r["os-min-version"].Detail.Contains("reboot pending"));
        });
        T.Add("compliance: unknown vs signature age vs optional requirements", () =>
        {
            var f = new ComplianceFacts();
            var r = ComplianceEvaluator.Evaluate(f, EffectivePolicy.Default).ToDictionary(c => c.Id);
            T.Eq("unknown", r["disk-encryption"].Status); T.Eq("unknown", r["firewall"].Status); T.Eq("unknown", r["local-admin"].Status);
            var good = new FakeFacts().Facts; good.DefenderSignatureAgeDays = 30;
            var p = EffectivePolicy.Parse("1", JsonNode.Parse("{\"compliance\":{\"maxSignatureAgeDays\":7}}"));
            T.Eq("fail", ComplianceEvaluator.Evaluate(good, p).First(c => c.Id == "defender-realtime").Status);
            var p2 = EffectivePolicy.Parse("1", JsonNode.Parse("{\"compliance\":{\"requireDefender\":false,\"requireFirewall\":false}}"));
            good.DefenderRealtime = false; good.FirewallDomain = false;
            var r2 = ComplianceEvaluator.Evaluate(good, p2).ToDictionary(c => c.Id);
            T.Eq("pass", r2["defender-realtime"].Status); T.Eq("pass", r2["firewall"].Status);
        });
        T.Add("compliance: PowerShell fact json parsing (array and single admin)", () =>
        {
            var f = new ComplianceFacts();
            WindowsFactsProvider.ApplyPowerShellJson(f, "{\"bitlocker\":1,\"defRt\":true,\"defSigAge\":2,\"admins\":\"PC\\\\Administrator\"}");
            T.Eq(1, f.BitLockerProtectionStatus); T.Eq(true, f.DefenderRealtime); T.Eq(2, f.DefenderSignatureAgeDays); T.Eq(1, f.LocalAdmins!.Count);
            WindowsFactsProvider.ApplyPowerShellJson(f, "{\"bitlocker\":null,\"admins\":[\"a\",\"b\"]}");
            T.True(f.BitLockerProtectionStatus == null); T.Eq(2, f.LocalAdmins!.Count);
        });

        // ---------- offline queue ----------
        T.Add("offline queue: ordered, durable, capped, newest report wins", () =>
        {
            var q = new OfflineQueue(Path.Combine(Tmp.Dir(), "q"), new IdentityProtector(), maxItems: 3);
            var t0 = DateTimeOffset.UtcNow;
            q.Enqueue("events", "/api/v1/agent/events", "{\"n\":1}", t0);
            q.Enqueue("report", "/api/v1/agent/report", "{\"r\":1}", t0.AddSeconds(1));
            q.Enqueue("report", "/api/v1/agent/report", "{\"r\":2}", t0.AddSeconds(2));
            var items = q.Items();
            T.Eq(2, items.Count); T.Eq("events", items[0].Kind); T.Eq("{\"r\":2}", items[1].Body);
            q.Enqueue("events", "/e", "{\"n\":2}", t0.AddSeconds(3)); q.Enqueue("events", "/e", "{\"n\":3}", t0.AddSeconds(4));
            T.Eq(3, q.Count); T.Eq("{\"r\":2}", q.Items()[0].Body, "oldest dropped past the cap");
            q.Remove(q.Items()[0]); T.Eq(2, q.Count);
            var q2 = new OfflineQueue(Path.GetDirectoryName(q.Items()[0].File)!, new IdentityProtector());
            T.Eq(2, q2.Count, "survives restart");
        });
        T.Add("offline queue: DPAPI-protected files are not readable as plaintext", () =>
        {
            var dir = Path.Combine(Tmp.Dir(), "q");
            var q = new OfflineQueue(dir, new DpapiProtector());
            q.Enqueue("report", "/r", "{\"secret-marker-123\":true}");
            T.False(Encoding.UTF8.GetString(File.ReadAllBytes(Directory.GetFiles(dir)[0])).Contains("secret-marker-123"));
            T.True(q.Items()[0].Body.Contains("secret-marker-123"));
        });
        T.Add("state store: DPAPI round trip, ciphertext on disk, tamper detected", () =>
        {
            var f = Path.Combine(Tmp.Dir(), "state.bin"); var s = new StateStore(f);
            s.Save(new AgentState { DeviceId = "device-marker-xyz", ServerSigningPublicKeyPem = "pem" });
            T.False(Encoding.UTF8.GetString(File.ReadAllBytes(f)).Contains("device-marker-xyz"));
            T.Eq("device-marker-xyz", s.Load().DeviceId);
            var bytes = File.ReadAllBytes(f); bytes[bytes.Length / 2] ^= 0xff; File.WriteAllBytes(f, bytes);
            T.Throws<InvalidDataException>(() => s.Load(), "tampered");
        });

        // ---------- self update ----------
        T.Add("update: manifest signature, rollout and version decisions", () =>
        {
            var k = new ServerKeys();
            string Make(string ver, string url, string sha, int ro) =>
                new JsonObject { ["version"] = ver, ["url"] = url, ["sha256"] = sha, ["rollout"] = ro,
                    ["signature"] = k.SignB64(Canonical.Serialize(new JsonObject { ["version"] = ver, ["url"] = url, ["sha256"] = sha })) }.ToJsonString();
            var m = UpdateManifest.Parse(Make("1.1.0", "https://x/y.exe", "ab", 100))!;
            T.True(m.VerifySignature(k.Pub)); T.False(m.VerifySignature(new ServerKeys().Pub));
            T.False((m with { Url = "https://evil/y.exe" }).VerifySignature(k.Pub));
            var cur = new Version(1, 0, 0);
            T.True(UpdateDecider.ShouldUpdate(cur, m, "dev", new HashSet<string>()));
            T.False(UpdateDecider.ShouldUpdate(new Version(1, 1, 0), m, "dev", new HashSet<string>()), "same version");
            T.False(UpdateDecider.ShouldUpdate(new Version(2, 0, 0), m, "dev", new HashSet<string>()), "no downgrade");
            T.False(UpdateDecider.ShouldUpdate(cur, m, "dev", new HashSet<string> { "1.1.0" }), "previously failed version");
            var zero = m with { Rollout = 0 }; T.False(UpdateDecider.ShouldUpdate(cur, zero, "dev", new HashSet<string>()));
            int inRollout = Enumerable.Range(0, 1000).Count(i => (m with { Rollout = 30 }).InRollout("device-" + i));
            T.True(inRollout is > 220 and < 380, "30% rollout bucket ~" + inRollout);
            T.True((m with { Rollout = 30 }).InRollout("device-5") == (m with { Rollout = 30 }).InRollout("device-5"), "deterministic");
            T.True(UpdateManifest.Parse("{\"version\":\"1\"}") == null);
        });
        T.Add("update: healthy swap commits", () =>
        {
            var host = new FakeHost { Healthy = true }; var j = Journal(host);
            T.Eq("committed", UpdateSwapper.Execute(j, host));
            T.Eq("NEW", host.Files[j.TargetExe]); T.Eq("OLD", host.Files[j.BackupFile]);
        });
        T.Add("update: unhealthy new version is rolled back and remembered as bad", () =>
        {
            var host = new FakeHost { Healthy = false }; var j = Journal(host);
            T.Eq("rolled_back", UpdateSwapper.Execute(j, host));
            T.Eq("OLD", host.Files[j.TargetExe]);
            T.True(host.Running, "old version restarted");
            T.True(File.ReadAllText(j.BadVersionsFile).Contains("1.1.0"));
        });
        T.Add("update: start failure and copy failure roll back; stop failure changes nothing", () =>
        {
            var h1 = new FakeHost { Healthy = true, StartFailsFor = "NEW" }; var j1 = Journal(h1);
            T.Eq("rolled_back", UpdateSwapper.Execute(j1, h1)); T.Eq("OLD", h1.Files[j1.TargetExe]);
            var h2 = new FakeHost { Healthy = true, CopyFailsTo = "target" }; var j2 = Journal(h2);
            T.Eq("rolled_back", UpdateSwapper.Execute(j2, h2)); T.Eq("OLD", h2.Files[j2.TargetExe]);
            var h3 = new FakeHost { Healthy = true, StopFails = true }; var j3 = Journal(h3);
            T.Eq("failed", UpdateSwapper.Execute(j3, h3)); T.Eq("OLD", h3.Files[j3.TargetExe]); T.False(h3.Files.ContainsKey(j3.BackupFile));
        });

        // ---------- tamper protection ----------
        T.Add("integrity: modified, missing and traversal entries are reported", () =>
        {
            var d = Tmp.Dir(); File.WriteAllText(Path.Combine(d, "CfgAgent.exe"), "binary"); File.WriteAllText(Path.Combine(d, "install.ps1"), "script");
            var m = Path.Combine(d, "integrity.json");
            IntegrityChecker.SetEntry(m, "CfgAgent.exe", PackageVerifier.Sha256File(Path.Combine(d, "CfgAgent.exe")));
            IntegrityChecker.SetEntry(m, "install.ps1", PackageVerifier.Sha256File(Path.Combine(d, "install.ps1")));
            T.Eq(0, IntegrityChecker.Check(d, m).Count);
            File.WriteAllText(Path.Combine(d, "CfgAgent.exe"), "binary-patched");
            var f = IntegrityChecker.Check(d, m); T.Eq(1, f.Count); T.Eq("hash mismatch", f[0].Problem);
            File.Delete(Path.Combine(d, "install.ps1")); T.True(IntegrityChecker.Check(d, m).Any(x => x.Problem == "missing"));
            IntegrityChecker.SetEntry(m, "..\\evil.dll", "00"); T.True(IntegrityChecker.Check(d, m).Any(x => x.Problem.Contains("invalid path")));
            T.True(IntegrityChecker.Check(d, Path.Combine(d, "nope.json")).Any(x => x.Problem == "manifest missing"));
        });
        T.Add("service guard: detects config drift against the hardened baseline", () =>
        {
            var exe = @"C:\Program Files\ASAA\ConfigurationAgent\CfgAgent.exe";
            var ok = new ServiceSnapshot(2, 1, "\"" + exe + "\" run", "LocalSystem", ServiceGuard.DesiredSddl + "S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)");
            T.Eq(0, ServiceGuard.Violations(ok, exe).Count);
            T.True(ServiceGuard.Violations(ok with { Start = 3 }, exe).Any(v => v.Contains("start type")));
            T.True(ServiceGuard.Violations(ok with { DelayedAutostart = 0 }, exe).Any(v => v.Contains("delayed")));
            T.True(ServiceGuard.Violations(ok with { ObjectName = "NT AUTHORITY\\LocalService" }, exe).Any(v => v.Contains("LocalSystem")));
            T.True(ServiceGuard.Violations(ok with { ImagePath = @"C:\Temp\evil.exe" }, exe).Any(v => v.Contains("ImagePath")));
            T.True(ServiceGuard.Violations(ok with { Sddl = "D:(A;;GA;;;WD)" }, exe).Any(v => v.Contains("security descriptor")));
            T.False(ServiceGuard.DesiredSddl.Contains(";;;WD") || ServiceGuard.DesiredSddl.Contains(";;;AU") || ServiceGuard.DesiredSddl.Contains(";;;BU"), "no grant to Everyone/Users");
        });

        // ---------- IPC ----------
        T.Add("ipc: only status and approved-catalog install are reachable; no command execution surface", () =>
        {
            var p = new FakeStatus();
            T.True(PipeProtocol.Handle("{\"cmd\":\"status\"}", p, "u")["ok"]!.GetValue<bool>());
            T.Eq("queued", (string)PipeProtocol.Handle("{\"cmd\":\"request-install\",\"catalogId\":\"app-1\"}", p, "DOM\\u")["message"]!);
            T.Eq("DOM\\u", p.Caller);
            foreach (var bad in new[] { "{\"cmd\":\"exec\",\"command\":\"calc\"}", "{\"cmd\":\"request-install\",\"catalogId\":\"a;calc\"}", "{\"cmd\":\"request-install\"}", "not json", "{\"cmd\":\"set-policy\"}" })
                T.False(PipeProtocol.Handle(bad, p, "u")["ok"]!.GetValue<bool>(), bad);
            T.Eq(1, p.Installs);
            var sec = PipeServer.BuildSecurity().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
            T.True(sec.Contains("D;;") || sec.Contains("(D;"), "network deny ACE present: " + sec);
        });

        // ---------- session ----------
        T.Add("session: logon is managed only for approved + compliant devices", () =>
        {
            var good = new AgentState { DeviceId = "d", EnrollmentStatus = "approved", LastPolicySyncAt = Now };
            var pass = new List<CheckResult> { new("firewall", "pass", ""), new("screen-lock", "unknown", "") };
            T.True(SessionEvaluator.Evaluate("u", 1, Now, good, pass).Managed);
            var noncomp = SessionEvaluator.Evaluate("u", 1, Now, good, [new("disk-encryption", "fail", "")]);
            T.False(noncomp.Managed); T.True(noncomp.Reasons[0].Contains("disk-encryption"));
            T.False(SessionEvaluator.Evaluate("u", 1, Now, new AgentState { DeviceId = "d", EnrollmentStatus = "pending_approval", LastPolicySyncAt = Now }, pass).Managed, "untrusted device");
            T.False(SessionEvaluator.Evaluate("u", 1, Now, new AgentState { DeviceId = "d", EnrollmentStatus = "approved" }, pass).Managed, "no verified policy");
            T.False(SessionEvaluator.Evaluate("u", 1, Now, new AgentState(), pass).Managed, "not enrolled");
            var p = EffectivePolicy.Parse("1", JsonNode.Parse("{\"session\":{\"portalUrl\":\"https://portal.example.com/login\"}}"));
            T.True(SessionEvaluator.PortalToLaunch(new SessionRecord { Managed = true }, p) != null);
            T.True(SessionEvaluator.PortalToLaunch(new SessionRecord { Managed = false }, p) == null, "unmanaged gets no managed portal");
            T.True(EffectivePolicy.Parse("1", JsonNode.Parse("{\"session\":{\"portalUrl\":\"http://portal.example.com\"}}")).PortalUrl == null, "http portal URL ignored");
            T.False(SessionEvaluator.ManagedAccessAllowed(new SessionRecord { Managed = false }, p));
            T.True(SessionEvaluator.ManagedAccessAllowed(new SessionRecord { Managed = false }, EffectivePolicy.Parse("1", JsonNode.Parse("{\"session\":{\"restrictUnmanaged\":false}}"))));
        });
    }

    static UpdateJournal Journal(FakeHost h)
    {
        var d = Tmp.Dir();
        var j = new UpdateJournal { FromVersion = "1.0.0", ToVersion = "1.1.0", NewFile = "new", BackupFile = "backup", TargetExe = "target", BadVersionsFile = Path.Combine(d, "bad.txt") };
        h.Files["target"] = "OLD"; h.Files["new"] = "NEW"; j.HealthTimeoutSeconds = 1;
        return j;
    }
}

sealed class FakeHost : Cfg.Agent.Update.IUpdateHost
{
    public Dictionary<string, string> Files = new();
    public bool Healthy, StopFails, Running = true; public string? StartFailsFor; public string? CopyFailsTo;
    public bool StopService(TimeSpan t) { if (StopFails) return false; Running = false; return true; }
    public bool StartService(TimeSpan t) { if (StartFailsFor != null && Files["target"] == StartFailsFor) return false; Running = true; return true; }
    public void Copy(string src, string dst)
    {
        if (CopyFailsTo == dst && src == "new") throw new IOException("disk full");
        Files[dst] = Files[src];
    }
    public bool WaitHealthy(string version, DateTimeOffset since, TimeSpan timeout) => Healthy && Files["target"] == "NEW";
}

sealed class FakeStatus : IStatusProvider
{
    public int Installs; public string? Caller;
    public JsonObject Status() => new() { ["x"] = 1 };
    public (bool, string) RequestInstall(string id, string caller) { Installs++; Caller = caller; return (id == "app-1", id == "app-1" ? "queued" : "not in catalog"); }
}

/// <summary>Serves a package download without a network (used by package tests).</summary>
sealed class StubHandler(byte[] content, AssignedPackage pkg) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var r = new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(content) };
        r.Headers.Add("X-Package-Sha256", pkg.Sha256); r.Headers.Add("X-Package-Signature", pkg.Signature);
        return Task.FromResult(r);
    }
}

static class Fixtures
{
    public const string UninstallReg = """
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall]

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{23170F69-40C1-2702-2301-000001000000}]
"DisplayName"="7-Zip 23.01 (x64)"
"DisplayVersion"="23.01"
"Publisher"="Igor Pavlov"
"UninstallString"="MsiExec.exe /I{23170F69-40C1-2702-2301-000001000000}"
"EstimatedSize"=dword:00001f40

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ContosoTool]
"DisplayName"="Contoso \"Quoted\" Tool"
"DisplayVersion"="4.0.1"
"Publisher"="Contoso Ltd"
"QuietUninstallString"="\"C:\\Program Files\\Contoso\\unins.exe\" /S"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoVersion]
"DisplayName"="NoVersionApp"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KB5000001]
"DisplayName"="Security Update for Windows (KB5000001)"
"ReleaseType"="Security Update"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Hidden]
"DisplayName"="Hidden Component"
"SystemComponent"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Child]
"DisplayName"="Child Of Parent"
"ParentKeyName"="Something"

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoName]
"DisplayVersion"="1.0"

[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\LegacyApp]
"DisplayName"="Legacy 32-bit App"
"DisplayVersion"="2.1"
"Publisher"="Old Co"

[HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Other]
"DisplayName"="Wrong hive"
""";
}
