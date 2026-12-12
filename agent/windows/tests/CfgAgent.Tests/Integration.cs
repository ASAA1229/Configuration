using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Apps;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Packages;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cfg.Agent.Tests;

/// <summary>In-process HTTP server implementing the backend contract v1 (device signature checking, nonce replay protection, signed policy/package/update).</summary>
public sealed class FakeServer : IDisposable
{
    readonly HttpListener _l = new(); readonly CancellationTokenSource _cts = new();
    public readonly ServerKeys Keys = new();
    public string Url { get; }
    public volatile bool Down, Approved;
    public string? PolicyJson; public string? TamperedPolicyJson; public bool ServeTampered;
    public string? PendingBody = "{\"error\":\"pending approval\"}";
    public JsonNode? Assigned; public byte[]? PackageBytes; public AssignedPackage? Package;
    public string? UpdateJson;
    public string? DevicePem; public string DeviceId = "dev-0001"; public string? EnrollToken;
    public readonly List<(string Path, string Body)> Received = new();
    public readonly List<string> Problems = new();
    readonly HashSet<string> _nonces = new();
    public const string GoodToken = "one-time-admin-token";

    public FakeServer()
    {
        int port; using (var s = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0)) { s.Start(); port = ((IPEndPoint)s.LocalEndpoint).Port; s.Stop(); }
        Url = $"http://127.0.0.1:{port}";
        _l.Prefixes.Add(Url + "/"); _l.Start();
        _ = Task.Run(Loop);
    }

    async Task Loop()
    {
        while (!_cts.IsCancellationRequested)
        {
            HttpListenerContext c;
            try { c = await _l.GetContextAsync(); } catch (Exception) { return; }
            try { Handle(c); } catch (Exception ex) { Problems.Add("server error: " + ex.Message); try { c.Response.StatusCode = 500; c.Response.Close(); } catch { } }
        }
    }

    static void Write(HttpListenerResponse r, int code, string body, string type = "application/json", Dictionary<string, string>? h = null)
    {
        r.StatusCode = code; r.ContentType = type;
        if (h != null) foreach (var kv in h) r.Headers[kv.Key] = kv.Value;
        var b = Encoding.UTF8.GetBytes(body); r.OutputStream.Write(b); r.Close();
    }

    void Handle(HttpListenerContext c)
    {
        var req = c.Request; var res = c.Response;
        byte[] body; using (var ms = new MemoryStream()) { req.InputStream.CopyTo(ms); body = ms.ToArray(); }
        var path = req.Url!.PathAndQuery;
        if (Down) { Write(res, 503, "{}"); return; }
        if (path == "/api/v1/agent/enroll")
        {
            var o = JsonNode.Parse(Encoding.UTF8.GetString(body))!;
            lock (Received) Received.Add((path, Encoding.UTF8.GetString(body)));
            if ((string?)o["enrollmentToken"] != GoodToken) { Write(res, 403, "{\"error\":\"bad token\"}"); return; }
            DevicePem = (string)o["publicKeyPem"]!; EnrollToken = (string)o["enrollmentToken"]!;
            Write(res, 200, new JsonObject { ["deviceId"] = DeviceId, ["status"] = "pending_approval", ["serverSigningPublicKeyPem"] = Keys.Pem }.ToJsonString());
            return;
        }
        // ---- signed requests ----
        var id = req.Headers["X-Device-Id"]; var ts = req.Headers["X-Timestamp"]; var nonce = req.Headers["X-Nonce"]; var sig = req.Headers["X-Signature"];
        if (id != DeviceId || ts == null || nonce == null || sig == null || DevicePem == null) { Problems.Add("missing signed headers on " + path); Write(res, 401, "{}"); return; }
        var sts = RequestSigner.StringToSign(req.HttpMethod, path, ts, nonce, body);
        if (!RequestSigner.VerifyDer(DevicePem, sts, sig)) { Problems.Add("bad signature on " + path); Write(res, 401, "{}"); return; }
        if (Math.Abs((DateTimeOffset.UtcNow - DateTimeOffset.Parse(ts)).TotalMinutes) > 5) { Problems.Add("timestamp skew"); Write(res, 401, "{}"); return; }
        lock (_nonces) if (!_nonces.Add(nonce)) { Problems.Add("nonce replay on " + path); Write(res, 401, "{}"); return; }
        lock (Received) Received.Add((path, Encoding.UTF8.GetString(body)));
        if (!Approved) { Write(res, 403, PendingBody ?? "{}"); return; }

        switch (path)
        {
            case "/api/v1/agent/policy": Write(res, 200, ServeTampered ? TamperedPolicyJson! : PolicyJson!); break;
            case "/api/v1/agent/report": case "/api/v1/agent/events": case "/api/v1/agent/install-status": Write(res, 200, "{\"ok\":true}"); break;
            case "/api/v1/agent/packages/assigned": Write(res, 200, (Assigned ?? new JsonArray()).ToJsonString()); break;
            case "/api/v1/agent/update": Write(res, UpdateJson == null ? 404 : 200, UpdateJson ?? "{}"); break;
            default:
                if (path.StartsWith("/api/v1/agent/packages/") && path.EndsWith("/download") && PackageBytes != null)
                {
                    res.StatusCode = 200; res.Headers["X-Package-Sha256"] = Package!.Sha256; res.Headers["X-Package-Signature"] = Package.Signature;
                    res.OutputStream.Write(PackageBytes); res.Close();
                }
                else Write(res, 404, "{}");
                break;
        }
    }

    public List<JsonNode> Bodies(string path) { lock (Received) return Received.Where(r => r.Path == path).Select(r => JsonNode.Parse(r.Body)!).ToList(); }
    public void Dispose() { _cts.Cancel(); _l.Close(); }
}

public static class IntegrationTests
{
    public static void Register()
    {
        T.Add("integration: enroll -> pending -> approve -> signed policy -> report/events -> package install -> offline queue -> tamper", async () =>
        {
            using var srv = new FakeServer();
            var root = Tmp.Dir(); var paths = new AgentPaths(root, Path.Combine(root, "install")) { ApplyAcl = false };
            var store = new StateStore(paths.StateFile, new DpapiProtector());
            using var signer = new EcSigner();
            var runner = new FakeRunner((f, a) =>
            {
                if (f.EndsWith("msiexec.exe")) return new ProcResult(0, "", false);
                return new ProcResult(1, "", false); // powershell unavailable in the test: facts/hardware stay unknown
            });
            var inv = new FakeInventory();
            inv.Apps.Add(new("Good App", "1.0", "ACME", "hklm-64")); inv.Apps.Add(new("Rogue App", "3.0", "Shady", "hklm-64"));
            var facts = new FakeFacts();
            var log = NullLogger.Instance;

            // --- enrollment: needs the admin-issued one-time token ---
            try { await Enroller.EnrollAsync(paths, store, srv.Url, "employee-password", true, [], runner, signer, null, CancellationToken.None); T.True(false, "wrong token must fail"); }
            catch (InvalidOperationException) { }
            T.True(store.Load().DeviceId == null, "failed enrollment leaves no trust");
            var r = await Enroller.EnrollAsync(paths, store, srv.Url, FakeServer.GoodToken, true, [], runner, signer, null, CancellationToken.None);
            T.Eq("dev-0001", r.DeviceId); T.Eq("pending_approval", r.Status);
            var st = store.Load();
            T.Eq(srv.Keys.Pem, st.ServerSigningPublicKeyPem, "server signing key pinned");
            T.True(srv.DevicePem!.Contains("BEGIN PUBLIC KEY"));
            var enrollBody = srv.Bodies("/api/v1/agent/enroll").Last();
            T.True(enrollBody["hardware"]!["hostname"] != null && enrollBody["agentVersion"] != null);
            await Task.Run(() => T.Throws<InvalidOperationException>(() => Enroller.EnrollAsync(paths, store, srv.Url, FakeServer.GoodToken, true, [], runner, signer, null, CancellationToken.None).GetAwaiter().GetResult(), "already enrolled"));

            var engine = new AgentEngine(paths, store, log, runner, facts, inv, new FakeAuth(true, null),
                new EngineOptions { Signer = signer, RetryDelay = TimeSpan.FromMilliseconds(5), Protector = new IdentityProtector(), UpdateCheckInterval = TimeSpan.FromHours(1) });

            // --- pending approval: nothing is applied or reported ---
            await engine.RunCycleAsync(CancellationToken.None);
            T.Eq("pending_approval", store.Load().EnrollmentStatus);
            T.Eq(0, srv.Bodies("/api/v1/agent/report").Count, "no report while untrusted");

            // --- approved: signed policy (enforce, with blocklist and allowlist) ---
            srv.Approved = true;
            srv.PolicyJson = srv.Keys.PolicyEnvelope(7, DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O"),
                "{\"apps\":{\"mode\":\"enforce\",\"allowlist\":[\"Good App\"],\"blocklist\":[{\"exe\":\"evil.exe\"}]},\"compliance\":{\"minOsBuild\":22631}}");
            var pkgBytes = Encoding.UTF8.GetBytes("MSI-CONTENT");
            srv.Package = srv.Keys.Package("tool-1", "2.0.0", pkgBytes, "msi", null, "Test Tool");
            srv.PackageBytes = pkgBytes;
            srv.Assigned = JsonNode.Parse(new JsonObject { ["packages"] = new JsonArray(new JsonObject
            {
                ["packageId"] = "tool-1", ["version"] = "2.0.0", ["sha256"] = srv.Package.Sha256, ["size"] = pkgBytes.Length, ["installerType"] = "msi",
                ["createdAt"] = srv.Package.CreatedAt, ["signature"] = srv.Package.Signature, ["name"] = "Test Tool",
            }) }.ToJsonString());
            var installRunner = new FakeRunner((f, a) =>
            {
                if (f.EndsWith("msiexec.exe")) { inv.Apps.Add(new("Test Tool", "2.0.0", "ACME", "hklm-64")); return new ProcResult(0, "", false); }
                return new ProcResult(1, "", false);
            });
            engine = new AgentEngine(paths, store, log, installRunner, facts, inv, new FakeAuth(true, null),
                new EngineOptions { Signer = signer, RetryDelay = TimeSpan.FromMilliseconds(5), Protector = new IdentityProtector() });
            var wait = await engine.RunCycleAsync(CancellationToken.None);
            T.Eq(TimeSpan.FromMinutes(15), wait);
            st = store.Load();
            T.Eq("approved", st.EnrollmentStatus); T.Eq("7", st.LastPolicyVersion);
            T.True(engine.Effective.EnforceMode && engine.Decision.Enforcing, "signed policy says enforce");

            var report = srv.Bodies("/api/v1/agent/report").Last();
            var checks = report["compliance"]!["checks"]!.AsArray().ToDictionary(c => (string)c!["id"]!, c => (string)c!["status"]!);
            T.Eq("pass", checks["disk-encryption"]); T.Eq("pass", checks["firewall"]);
            T.Eq("pass", checks["os-min-version"]);
            var reported = report["inventory"]!["installedApps"]!.AsArray().Select(a => (string)a!["name"]!).ToList();
            T.True(reported.Contains("Good App") && reported.Contains("Rogue App"));
            T.Eq(srv.Keys.Pem == null ? "" : "ok", "ok");

            // events: unauthorized app reported (enforcement of installs = report), package lifecycle
            var evTypes = srv.Bodies("/api/v1/agent/events").SelectMany(b => b["events"]!.AsArray()).Select(e => (string)e!["type"]!).ToList();
            T.True(evTypes.Contains("app.unauthorized"), "unauthorized install reported: " + string.Join(",", evTypes));
            T.True(evTypes.Contains("package.installed"));
            T.True(evTypes.Contains("enforcement.mode"));
            var statuses = srv.Bodies("/api/v1/agent/install-status").Select(b => (string)b["status"]!).ToList();
            T.True(statuses.SequenceEqual(["installing", "installed"]), string.Join(",", statuses));
            T.Eq("2.0.0", store.Load().Packages["tool-1"].Version);
            T.True(installRunner.Calls.Any(c => c.File.EndsWith("msiexec.exe") && c.Args.Contains("/qn")));

            // --- tampered policy in transit is rejected; the last good policy stays in force ---
            srv.TamperedPolicyJson = srv.PolicyJson.Replace("\"enforce\"", "\"audit\"");
            srv.ServeTampered = true;
            await engine.RunCycleAsync(CancellationToken.None);
            T.Eq("7", store.Load().LastPolicyVersion);
            T.True(engine.Decision.Enforcing, "still enforcing the last verified policy");
            T.True(srv.Bodies("/api/v1/agent/events").SelectMany(b => b["events"]!.AsArray()).Any(e => (string)e!["type"]! == "policy.rejected"));
            srv.ServeTampered = false;

            // --- emergency override (signed, expiring) disables enforcement; local recovery too ---
            File.WriteAllText(paths.OverrideFile, srv.Keys.OverrideEnvelope(DateTimeOffset.UtcNow.AddHours(2).ToString("O")));
            engine.RefreshEnforcement(); T.False(engine.Decision.Enforcing); T.Eq("override", engine.Decision.Mode);
            File.WriteAllText(paths.OverrideFile, srv.Keys.OverrideEnvelope(DateTimeOffset.UtcNow.AddHours(-1).ToString("O")));
            engine.RefreshEnforcement(); T.True(engine.Decision.Enforcing, "expired override");
            File.Delete(paths.OverrideFile);
            File.WriteAllText(paths.RecoveryFlag, DateTimeOffset.UtcNow.AddMinutes(30).ToString("O"));
            engine.RefreshEnforcement(); T.Eq("recovery", engine.Decision.Mode);
            File.Delete(paths.RecoveryFlag); engine.RefreshEnforcement();

            // --- offline: cached policy keeps working, reports/events are queued, then flushed on reconnect ---
            srv.Down = true;
            inv.Apps.Add(new("Offline Install", "1.0", "Who", "hklm-64"));
            var w = await engine.RunCycleAsync(CancellationToken.None);
            T.Eq(TimeSpan.FromSeconds(60), w);
            T.True(engine.Decision.Enforcing, "offline cached signed policy still enforced");
            T.True(engine.Outbox.Queue.Count >= 1, "queued: " + engine.Outbox.Queue.Count);
            srv.Down = false;
            await engine.RunCycleAsync(CancellationToken.None);
            T.Eq(0, engine.Outbox.Queue.Count);
            T.True(srv.Bodies("/api/v1/agent/report").Last()["inventory"]!["installedApps"]!.AsArray().Any(a => (string)a!["name"]! == "Offline Install"));
            T.True(srv.Bodies("/api/v1/agent/events").SelectMany(b => b["events"]!.AsArray()).Any(e => (string)e!["type"]! == "app.installed" && (string)e["data"]!["Name"]! == "Offline Install"));

            // --- every request over the whole run was correctly signed and unique ---
            T.Eq(0, srv.Problems.Count, string.Join("; ", srv.Problems));
        });

        T.Add("integration: a client without the device key cannot talk to the server (unsigned and wrongly-signed requests rejected)", async () =>
        {
            using var srv = new FakeServer(); srv.Approved = true;
            using var good = new EcSigner(); using var evil = new EcSigner();
            var root = Tmp.Dir(); var paths = new AgentPaths(root, root) { ApplyAcl = false };
            var store = new StateStore(paths.StateFile, new IdentityProtector());
            await Enroller.EnrollAsync(paths, store, srv.Url, FakeServer.GoodToken, true, [], new FakeRunner((f, a) => new ProcResult(1, "", false)), good, null, CancellationToken.None);
            using var imp = new Net.ApiClient(new Net.ApiOptions { Server = srv.Url, AllowLoopbackHttp = true, MaxRetries = 0 }, evil, "dev-0001");
            T.Eq(HttpStatusCode.Unauthorized, (await imp.GetAsync("/api/v1/agent/policy", CancellationToken.None)).Status);
            using var anon = new Net.ApiClient(new Net.ApiOptions { Server = srv.Url, AllowLoopbackHttp = true, MaxRetries = 0 }, null, null);
            T.Eq(HttpStatusCode.Unauthorized, (await anon.SendAsync(HttpMethod.Get, "/api/v1/agent/policy", null, false, CancellationToken.None)).Status);
        });
    }
}
