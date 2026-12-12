using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Ipc;

public interface IStatusProvider
{
    JsonObject Status();
    /// <summary>Request installation of an item already present in the approved (assigned) catalog.</summary>
    (bool Accepted, string Message) RequestInstall(string catalogId, string caller);
}

/// <summary>
/// Local IPC for the tray/portal. Exactly two verbs: "status" (read-only) and "request-install" (an id that must
/// already be in the server-approved catalog). There is no command execution surface; input is size-limited and rate-limited.
/// </summary>
public static class PipeProtocol
{
    public const int MaxMessageBytes = 4096;

    public static JsonObject Handle(string line, IStatusProvider p, string caller)
    {
        JsonObject? req;
        try { req = JsonNode.Parse(line) as JsonObject; } catch (Exception) { req = null; }
        if (req == null) return Err("bad request");
        switch ((string?)req["cmd"])
        {
            case "status": return new JsonObject { ["ok"] = true, ["status"] = p.Status() };
            case "request-install":
                var id = (string?)req["catalogId"];
                if (id == null || !System.Text.RegularExpressions.Regex.IsMatch(id, "^[A-Za-z0-9._-]{1,64}$")) return Err("invalid catalogId");
                var (ok, msg) = p.RequestInstall(id, caller);
                return new JsonObject { ["ok"] = ok, ["message"] = msg };
            default: return Err("unknown command");
        }
    }

    static JsonObject Err(string m) => new() { ["ok"] = false, ["message"] = m };
}

public sealed class PipeServer
{
    readonly IStatusProvider _p; readonly ILogger _log; readonly string _name;
    int _window; DateTime _windowStart = DateTime.UtcNow;
    public PipeServer(IStatusProvider p, ILogger log, string name = AgentPaths.PipeName) { _p = p; _log = log; _name = name; }

    public static PipeSecurity BuildSecurity()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return ps;
    }

    bool RateLimited()
    {
        if (DateTime.UtcNow - _windowStart > TimeSpan.FromMinutes(1)) { _windowStart = DateTime.UtcNow; _window = 0; }
        return ++_window > 60;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await using var s = NamedPipeServerStreamAcl.Create(_name, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous, 4096, 4096, BuildSecurity());
                await s.WaitForConnectionAsync(ct);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct); cts.CancelAfter(TimeSpan.FromSeconds(5));
                var buf = new byte[PipeProtocol.MaxMessageBytes + 1]; int total = 0;
                while (total <= PipeProtocol.MaxMessageBytes)
                {
                    var n = await s.ReadAsync(buf.AsMemory(total, buf.Length - total), cts.Token);
                    if (n == 0) break; total += n;
                    if (Array.IndexOf(buf, (byte)'\n', 0, total) >= 0) break;
                }
                JsonObject resp;
                if (total > PipeProtocol.MaxMessageBytes) resp = new() { ["ok"] = false, ["message"] = "too large" };
                else if (RateLimited()) resp = new() { ["ok"] = false, ["message"] = "rate limited" };
                else
                {
                    string caller = "unknown";
                    try { s.RunAsClient(() => caller = WindowsIdentity.GetCurrent().Name); } catch (Exception) { }
                    resp = PipeProtocol.Handle(Encoding.UTF8.GetString(buf, 0, total).Trim(), _p, caller);
                }
                await s.WriteAsync(Encoding.UTF8.GetBytes(resp.ToJsonString() + "\n"), cts.Token);
                await s.FlushAsync(cts.Token);
                try { s.Disconnect(); } catch (Exception) { }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { _log.LogWarning("pipe: {M}", ex.Message); await Task.Delay(1000, ct); }
        }
    }
}
