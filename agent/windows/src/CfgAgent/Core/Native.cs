using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Cfg.Agent.Core;

internal static class Native
{
    // ---- WinVerifyTrust (Authenticode) ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile;
        public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
        public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    /// <summary>Returns 0 when the file has a valid, trusted Authenticode signature.</summary>
    public static int VerifyAuthenticode(string path)
    {
        var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fi, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(), dwUIChoice = 2, fdwRevocationChecks = 0,
                dwUnionChoice = 1, pFile = pFile, dwStateAction = 0, dwProvFlags = 0x00000010 /* CACHE_ONLY_URL_RETRIEVAL */,
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        }
        finally { Marshal.FreeHGlobal(pFile); }
    }

    // ---- Terminal services (logon session detection, launching the portal in the user's session) ----
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int infoClass, out IntPtr buf, out uint bytes);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint session, out IntPtr token);

    public static string? SessionUserName(uint session)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, 5 /* WTSUserName */, out var buf, out _)) return null;
        try { var s = Marshal.PtrToStringUni(buf); return string.IsNullOrEmpty(s) ? null : s; }
        finally { WTSFreeMemory(buf); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string? lpReserved; public string? lpDesktop; public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessAsUserW(IntPtr token, string? app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string? cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    /// <summary>Open an https URL in the default browser of the interactive user (service runs as SYSTEM). Command line is built only from a validated https URL.</summary>
    public static bool OpenUrlInUserSession(uint session, Uri httpsUrl)
    {
        if (httpsUrl.Scheme != Uri.UriSchemeHttps) return false;
        if (!WTSQueryUserToken(session, out var token)) return false;
        try
        {
            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
            var cmd = $"rundll32.exe url.dll,FileProtocolHandler {httpsUrl.AbsoluteUri}";
            if (!CreateProcessAsUserW(token, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null, ref si, out var pi)) return false;
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            return true;
        }
        finally { CloseHandle(token); }
    }

    // ---- Registry change notifications ----
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key, bool subtree, uint filter, IntPtr hEvent, bool async);
}
