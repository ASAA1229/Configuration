using System.Text;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Core;

/// <summary>Minimal rolling file logger: one file per day, rolls at 5 MB, keeps 14 files. Lives in the ACL-protected data dir.</summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    readonly string _dir; readonly object _gate = new();
    const long MaxBytes = 5 * 1024 * 1024; const int Keep = 14;
    public FileLoggerProvider(string dir) { _dir = dir; Directory.CreateDirectory(dir); }
    public ILogger CreateLogger(string categoryName) => new FileLogger(this, categoryName);
    public void Dispose() { }

    internal void Write(string line)
    {
        lock (_gate)
        {
            try
            {
                var file = Path.Combine(_dir, $"agent-{DateTime.UtcNow:yyyyMMdd}.log");
                var fi = new FileInfo(file);
                if (fi.Exists && fi.Length > MaxBytes)
                    File.Move(file, Path.Combine(_dir, $"agent-{DateTime.UtcNow:yyyyMMdd-HHmmss}.log"), true);
                File.AppendAllText(file, line + Environment.NewLine, Encoding.UTF8);
                foreach (var old in new DirectoryInfo(_dir).GetFiles("agent-*.log").OrderByDescending(f => f.LastWriteTimeUtc).Skip(Keep))
                    old.Delete();
            }
            catch { /* logging must never crash the agent */ }
        }
    }

    sealed class FileLogger(FileLoggerProvider p, string cat) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel l) => l >= LogLevel.Information;
        public void Log<TState>(LogLevel l, EventId id, TState s, Exception? ex, Func<TState, Exception?, string> f)
        {
            if (!IsEnabled(l)) return;
            var msg = f(s, ex).Replace("\r", " ").Replace("\n", " ");
            p.Write($"{DateTime.UtcNow:O} [{l}] {cat}: {msg}{(ex != null ? " | " + ex.GetType().Name + ": " + ex.Message.Replace("\n", " ") : "")}");
        }
    }
}
