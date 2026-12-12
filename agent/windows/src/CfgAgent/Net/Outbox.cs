using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Microsoft.Extensions.Logging;

namespace Cfg.Agent.Net;

public sealed record QueueItem(string File, string Kind, string Path, string Body, DateTimeOffset CreatedAt);

/// <summary>Durable offline queue (CFG-19). Items are DPAPI-protected files; bodies are re-signed at send time.</summary>
public sealed class OfflineQueue
{
    readonly string _dir; readonly IProtector _prot; readonly int _max; readonly object _gate = new();
    public OfflineQueue(string dir, IProtector prot, int maxItems = 500) { _dir = dir; _prot = prot; _max = maxItems; Directory.CreateDirectory(dir); }

    public void Enqueue(string kind, string path, string body, DateTimeOffset? now = null)
    {
        lock (_gate)
        {
            // Only the newest full report matters; superseded reports are dropped.
            if (kind == "report") foreach (var it in Items().Where(i => i.Kind == "report")) File.Delete(it.File);
            var rec = new JsonObject { ["kind"] = kind, ["path"] = path, ["body"] = body, ["at"] = (now ?? DateTimeOffset.UtcNow).ToString("O") };
            var name = Path.Combine(_dir, $"{(now ?? DateTimeOffset.UtcNow).UtcTicks:D20}-{Guid.NewGuid():N}.q");
            File.WriteAllBytes(name, _prot.Protect(Encoding.UTF8.GetBytes(rec.ToJsonString())));
            var all = Directory.GetFiles(_dir, "*.q").OrderBy(f => f, StringComparer.Ordinal).ToList();
            for (int i = 0; i < all.Count - _max; i++) File.Delete(all[i]);
        }
    }

    public List<QueueItem> Items()
    {
        lock (_gate)
        {
            var list = new List<QueueItem>();
            foreach (var f in Directory.GetFiles(_dir, "*.q").OrderBy(f => f, StringComparer.Ordinal))
            {
                try
                {
                    var n = JsonNode.Parse(Encoding.UTF8.GetString(_prot.Unprotect(File.ReadAllBytes(f))))!;
                    list.Add(new QueueItem(f, (string)n["kind"]!, (string)n["path"]!, (string)n["body"]!, DateTimeOffset.Parse((string)n["at"]!)));
                }
                catch { File.Delete(f); /* unreadable/tampered item */ }
            }
            return list;
        }
    }

    public void Remove(QueueItem i) { lock (_gate) File.Delete(i.File); }
    public int Count => Directory.GetFiles(_dir, "*.q").Length;
}

public sealed class Outbox
{
    readonly OfflineQueue _q; readonly Func<ApiClient?> _client; readonly ILogger _log;
    readonly List<JsonObject> _events = new(); readonly object _gate = new();
    public Outbox(OfflineQueue q, Func<ApiClient?> client, ILogger log) { _q = q; _client = client; _log = log; }
    public OfflineQueue Queue => _q;

    public void AddEvent(string type, string severity, object? data = null)
    {
        var ev = new JsonObject
        {
            ["type"] = type, ["severity"] = severity,
            ["occurredAt"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            ["data"] = data == null ? new JsonObject() : JsonSerializer.SerializeToNode(data),
        };
        lock (_gate) { _events.Add(ev); if (_events.Count > 1000) _events.RemoveAt(0); }
        _log.LogInformation("event {Type} {Severity}", type, severity);
    }

    /// <summary>Send now; on connectivity failure persist for later. Returns true when delivered.</summary>
    public async Task<bool> SendOrQueueAsync(string kind, string path, string body, CancellationToken ct)
    {
        var c = _client();
        if (c != null)
        {
            try
            {
                var r = await c.PostAsync(path, Encoding.UTF8.GetBytes(body), ct);
                if (r.Ok) return true;
                if (r.Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) { _q.Enqueue(kind, path, body); return false; }
                _log.LogWarning("{Kind} rejected with {Status}; dropped", kind, (int)r.Status);
                return false;
            }
            catch (ApiUnavailableException) { }
        }
        _q.Enqueue(kind, path, body);
        return false;
    }

    public async Task FlushAsync(CancellationToken ct)
    {
        List<JsonObject> batch;
        lock (_gate) { batch = [.. _events]; _events.Clear(); }
        if (batch.Count > 0)
        {
            var body = new JsonObject { ["events"] = new JsonArray(batch.Select(e => (JsonNode)e).ToArray()) }.ToJsonString();
            await SendOrQueueAsync("events", "/api/v1/agent/events", body, ct);
        }
        var c = _client();
        if (c == null) return;
        foreach (var item in _q.Items())
        {
            try
            {
                var r = await c.PostAsync(item.Path, Encoding.UTF8.GetBytes(item.Body), ct);
                if (r.Ok) { _q.Remove(item); continue; }
                if (r.Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) return;
                _log.LogWarning("queued {Kind} rejected {Status}; dropped", item.Kind, (int)r.Status);
                _q.Remove(item);
            }
            catch (ApiUnavailableException) { return; }
        }
    }
}
