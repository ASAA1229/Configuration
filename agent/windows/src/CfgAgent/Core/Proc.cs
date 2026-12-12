using System.Diagnostics;
using System.Text;

namespace Cfg.Agent.Core;

public sealed record ProcResult(int ExitCode, string Output, bool TimedOut);

public interface IProcessRunner
{
    Task<ProcResult> RunAsync(string file, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default);
}

/// <summary>Runs fixed executables with an argument list (never through a shell, never with remote-supplied command lines).</summary>
public sealed class ProcessRunner : IProcessRunner
{
    public async Task<ProcResult> RunAsync(string file, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start " + file);
        var sb = new StringBuilder();
        var o = p.StandardOutput.ReadToEndAsync(ct); var e = p.StandardError.ReadToEndAsync(ct);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct); cts.CancelAfter(timeout);
        try { await p.WaitForExitAsync(cts.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            try { p.Kill(true); } catch { }
            return new ProcResult(-1, "", true);
        }
        // stderr is only added on failure: powershell.exe -EncodedCommand writes CLIXML progress records to stderr on success, which
        // corrupted the JSON the callers parse (found by the real-exe console run: enrollment sent an empty serial).
        sb.Append(await o);
        var err = await e;
        if (p.ExitCode != 0) sb.Append(err);
        return new ProcResult(p.ExitCode, sb.ToString(), false);
    }

    public static string PowerShellExe => Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    /// <summary>Run a CONSTANT script (never composed from external input) via -EncodedCommand.</summary>
    public static Task<ProcResult> RunPowerShell(IProcessRunner r, string constantScript, TimeSpan timeout, CancellationToken ct = default) =>
        r.RunAsync(PowerShellExe, ["-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(constantScript))], timeout, ct);
}
