using System.Security.AccessControl;
using System.Security.Principal;

namespace Cfg.Agent.Core;

public sealed class AgentPaths
{
    public const string ServiceName = "CfgAgent";
    public const string DisplayName = "ASAA Configuration Agent";
    public const string PipeName = "asaa-configuration-agent";

    public string Root { get; }
    public string InstallDir { get; }
    public AgentPaths(string root, string installDir) { Root = root; InstallDir = installDir; }

    public static AgentPaths Default() => new(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ASAA", "Configuration", "Agent"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ASAA", "ConfigurationAgent"));

    public string StateFile => Path.Combine(Root, "state.bin");
    public string Logs => Path.Combine(Root, "logs");
    public string Queue => Path.Combine(Root, "queue");
    public string Packages => Path.Combine(Root, "packages");
    public string Staging => Path.Combine(Root, "staging");
    public string RecoveryFlag => Path.Combine(Root, "recovery.flag");
    public string OverrideFile => Path.Combine(Root, "override.json");
    public string HealthFile => Path.Combine(Root, "health.json");
    public string UpdateJournal => Path.Combine(Root, "update-journal.json");
    public string AppLockerAudit => Path.Combine(Root, "applocker-audit.xml");
    public string IntegrityManifest => Path.Combine(InstallDir, "integrity.json");
    public string ExePath => Path.Combine(InstallDir, "CfgAgent.exe");

    /// <summary>Create the data tree restricted to SYSTEM + Administrators (no inheritance).</summary>
    /// <summary>Tests set this false so temp dirs keep the caller's access.</summary>
    public bool ApplyAcl { get; init; } = true;

    public void EnsureCreated()
    {
        foreach (var d in new[] { Root, Logs, Queue, Packages, Staging })
        {
            Directory.CreateDirectory(d);
        }
        if (ApplyAcl) AclHelper.LockDown(Root, usersRead: false);
    }
}

public static class AclHelper
{
    static SecurityIdentifier Sid(WellKnownSidType t) => new(t, null);

    /// <summary>Protected DACL: SYSTEM and Administrators full control; optionally Users read/execute.</summary>
    public static void LockDown(string dir, bool usersRead)
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);
        var inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.LocalSystemSid), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.BuiltinAdministratorsSid), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
        if (usersRead)
            sec.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.BuiltinUsersSid), FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(sec);
    }

    /// <summary>True when a non-admin principal (Users, Authenticated Users, Everyone) can write/modify the path.</summary>
    public static bool HasUnsafeWriteAccess(string dir)
    {
        var sec = new DirectoryInfo(dir).GetAccessControl();
        var risky = new[] { WellKnownSidType.BuiltinUsersSid, WellKnownSidType.AuthenticatedUserSid, WellKnownSidType.WorldSid };
        const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.CreateFiles;
        foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (r.AccessControlType != AccessControlType.Allow) continue;
            if (risky.Any(t => r.IdentityReference.Equals(Sid(t))) && (r.FileSystemRights & write) != 0) return true;
        }
        return false;
    }

    public static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
