using System.Text.Json;
using System.Text.Json.Serialization;
using Cfg.Agent.Crypto;

namespace Cfg.Agent.Core;

public sealed class InstalledPackage
{
    public string PackageId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Version { get; set; } = "";
    public string InstallerType { get; set; } = "";
    public string File { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string? PreviousVersion { get; set; }
    public string? PreviousFile { get; set; }
    public string? PreviousSha256 { get; set; }
    public string? PreviousInstallerType { get; set; }
    public DateTimeOffset InstalledAt { get; set; }
}

public sealed class SessionRecord
{
    public string User { get; set; } = "";
    public int SessionId { get; set; }
    public DateTimeOffset At { get; set; }
    public bool Managed { get; set; }
    public List<string> Reasons { get; set; } = new();
}

/// <summary>Everything the agent persists. Stored DPAPI(machine)-protected in an admin-only directory.</summary>
public sealed class AgentState
{
    public string? Server { get; set; }
    public string? DeviceId { get; set; }
    public string? ServerSigningPublicKeyPem { get; set; }
    /// <summary>Announced next server key (accepted only from a key set verified with a trusted key) and when it takes over.</summary>
    public string? PendingServerKeyPem { get; set; }
    public DateTimeOffset? PendingServerKeyActivatesAt { get; set; }
    /// <summary>none | pending_approval | approved | revoked</summary>
    public string EnrollmentStatus { get; set; } = "none";
    public bool AllowLoopbackHttp { get; set; }
    public List<string> PinnedCertSpkiSha256 { get; set; } = new();
    public string? KeyProvider { get; set; }
    public string? LastPolicyJson { get; set; }
    public string? LastPolicyVersion { get; set; }
    public DateTimeOffset? LastPolicySyncAt { get; set; }
    public string? LastAssignedJson { get; set; }
    public Dictionary<string, InstalledPackage> Packages { get; set; } = new();
    public SessionRecord? LastSession { get; set; }
    public string? ServiceConfigBaseline { get; set; }
    public DateTimeOffset? LastUpdateCheck { get; set; }
    public string? LastComplianceJson { get; set; }
    /// <summary>Registry values the agent changed, with their prior state, so `CfgAgent registry-restore` can undo them.</summary>
    public Dictionary<string, Cfg.Agent.Settings.RegistryJournalEntry> RegistryJournal { get; set; } = new();
}

public interface IProtector { byte[] Protect(byte[] d); byte[] Unprotect(byte[] d); }
public sealed class DpapiProtector : IProtector
{
    public byte[] Protect(byte[] d) => Dpapi.Protect(d);
    public byte[] Unprotect(byte[] d) => Dpapi.Unprotect(d);
}

public sealed class StateStore
{
    static readonly JsonSerializerOptions Opts = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    readonly string _path; readonly IProtector _prot; readonly object _gate = new();
    public StateStore(string path, IProtector? prot = null) { _path = path; _prot = prot ?? new DpapiProtector(); }

    public AgentState Load()
    {
        lock (_gate)
        {
            if (!File.Exists(_path)) return new AgentState();
            try { return JsonSerializer.Deserialize<AgentState>(_prot.Unprotect(File.ReadAllBytes(_path)), Opts) ?? new AgentState(); }
            catch (Exception) { throw new InvalidDataException("agent state is unreadable or tampered; re-enrollment required"); }
        }
    }

    public void Save(AgentState s)
    {
        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, _prot.Protect(JsonSerializer.SerializeToUtf8Bytes(s, Opts)));
            File.Move(tmp, _path, overwrite: true);
        }
    }

    public void Update(Action<AgentState> mutate) { lock (_gate) { var s = Load(); mutate(s); Save(s); } }
}
