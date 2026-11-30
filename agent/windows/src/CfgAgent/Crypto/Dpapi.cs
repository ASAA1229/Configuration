using System.Runtime.InteropServices;
using System.Text;

namespace Cfg.Agent.Crypto;

/// <summary>Machine-scope DPAPI via crypt32 (ProtectedData is a NuGet package, so P/Invoke keeps this BCL-only).</summary>
public static class Dpapi
{
    const uint UiForbidden = 0x1, LocalMachine = 0x4;
    static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ASAA.Configuration.Agent.v1");

    [StructLayout(LayoutKind.Sequential)] struct Blob { public int cb; public IntPtr pb; }
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CryptProtectData(ref Blob i, string? d, ref Blob e, IntPtr r, IntPtr p, uint f, out Blob o);
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CryptUnprotectData(ref Blob i, IntPtr d, ref Blob e, IntPtr r, IntPtr p, uint f, out Blob o);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);

    static byte[] Run(byte[] data, bool protect)
    {
        if (data.Length == 0) data = [0];
        var inH = GCHandle.Alloc(data, GCHandleType.Pinned);
        var enH = GCHandle.Alloc(Entropy, GCHandleType.Pinned);
        try
        {
            var i = new Blob { cb = data.Length, pb = inH.AddrOfPinnedObject() };
            var e = new Blob { cb = Entropy.Length, pb = enH.AddrOfPinnedObject() };
            Blob o;
            bool ok = protect
                ? CryptProtectData(ref i, null, ref e, IntPtr.Zero, IntPtr.Zero, UiForbidden | LocalMachine, out o)
                : CryptUnprotectData(ref i, IntPtr.Zero, ref e, IntPtr.Zero, IntPtr.Zero, UiForbidden, out o);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            var res = new byte[o.cb];
            Marshal.Copy(o.pb, res, 0, o.cb);
            LocalFree(o.pb);
            return res;
        }
        finally { inH.Free(); enH.Free(); }
    }

    public static byte[] Protect(byte[] data) => Run(data, true);
    public static byte[] Unprotect(byte[] data) => Run(data, false);
}
