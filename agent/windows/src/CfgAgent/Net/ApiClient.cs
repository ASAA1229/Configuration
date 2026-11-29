using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Cfg.Agent.Crypto;

namespace Cfg.Agent.Net;

public sealed class ApiOptions
{
    public required string Server { get; init; }
    public bool AllowLoopbackHttp { get; init; }
    public IReadOnlyList<string> PinnedSpkiSha256 { get; init; } = [];
    public int MaxRetries { get; init; } = 4;
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(60);
}

public sealed record ApiResult(HttpStatusCode Status, byte[] Body, IReadOnlyDictionary<string, string> Headers)
{
    public bool Ok => (int)Status is >= 200 and < 300;
    public string Text => Encoding.UTF8.GetString(Body);
}

public sealed class ApiUnavailableException(string msg, Exception? inner = null) : Exception(msg, inner);

public sealed class ApiClient : IDisposable
{
    readonly HttpClient _http;
    readonly Uri _base;
    readonly IDeviceSigner? _signer;
    readonly string? _deviceId;
    readonly ApiOptions _o;
    public Func<DateTimeOffset> Clock { get; set; } = () => DateTimeOffset.UtcNow;

    public ApiClient(ApiOptions o, IDeviceSigner? signer, string? deviceId, HttpMessageHandler? handler = null)
    {
        _o = o; _signer = signer; _deviceId = deviceId;
        _base = ValidateServer(o.Server, o.AllowLoopbackHttp);
        _http = new HttpClient(handler ?? BuildHandler(o)) { Timeout = o.Timeout };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("ASAA-Configuration-Agent", "1.0"));
    }

    /// <summary>HTTPS is required. Plain http is allowed only to a loopback host and only behind the explicit flag.</summary>
    public static Uri ValidateServer(string server, bool allowLoopbackHttp)
    {
        if (!Uri.TryCreate(server, UriKind.Absolute, out var u)) throw new ArgumentException("invalid server URL");
        if (u.Scheme == Uri.UriSchemeHttps) return u;
        if (u.Scheme == Uri.UriSchemeHttp && allowLoopbackHttp && (u.IsLoopback || u.Host == "localhost")) return u;
        throw new ArgumentException("server URL must be https (http is allowed only for loopback with the explicit dev flag)");
    }

    static HttpMessageHandler BuildHandler(ApiOptions o)
    {
        var h = new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(10) };
        if (o.PinnedSpkiSha256.Count > 0)
        {
            var pins = o.PinnedSpkiSha256.Select(p => p.Replace(":", "").ToLowerInvariant()).ToHashSet();
            h.SslOptions.RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                errors == SslPolicyErrors.None && cert is X509Certificate2 c && PinMatches(c, chain, pins);
        }
        return h;
    }

    public static bool PinMatches(X509Certificate2 leaf, X509Chain? chain, ISet<string> pins)
    {
        var certs = new List<X509Certificate2> { leaf };
        if (chain != null) certs.AddRange(chain.ChainElements.Select(e => e.Certificate));
        return certs.Any(c => pins.Contains(Convert.ToHexString(SHA256.HashData(c.PublicKey.ExportSubjectPublicKeyInfo())).ToLowerInvariant()));
    }

    HttpRequestMessage Build(HttpMethod m, string path, byte[] body, bool signed)
    {
        var uri = new Uri(_base, path);
        var req = new HttpRequestMessage(m, uri);
        if (m != HttpMethod.Get || body.Length > 0)
        {
            req.Content = new ByteArrayContent(body);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        if (signed)
        {
            if (_signer == null || _deviceId == null) throw new InvalidOperationException("device identity required");
            var h = RequestSigner.Sign(_signer, _deviceId, m.Method, uri.PathAndQuery, body, Clock());
            req.Headers.Add("X-Device-Id", h.DeviceId);
            req.Headers.Add("X-Timestamp", h.Timestamp);
            req.Headers.Add("X-Nonce", h.Nonce);
            req.Headers.Add("X-Signature", h.Signature);
        }
        return req;
    }

    static bool Transient(HttpStatusCode s) => (int)s >= 500 || s == HttpStatusCode.TooManyRequests || s == HttpStatusCode.RequestTimeout;

    async Task Backoff(int attempt, CancellationToken ct) => await Task.Delay(TimeSpan.FromMilliseconds(
        _o.BaseDelay.TotalMilliseconds * Math.Pow(2, attempt) * (0.75 + Random.Shared.NextDouble() * 0.5)), ct);

    public async Task<ApiResult> SendAsync(HttpMethod method, string path, byte[]? body, bool signed, CancellationToken ct)
    {
        body ??= [];
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using var req = Build(method, path, body, signed);
                using var resp = await _http.SendAsync(req, ct);
                var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
                var res = new ApiResult(resp.StatusCode, bytes, Flatten(resp));
                if (Transient(resp.StatusCode) && attempt < _o.MaxRetries) { await Backoff(attempt, ct); continue; }
                if (Transient(resp.StatusCode)) throw new ApiUnavailableException($"server returned {(int)resp.StatusCode}");
                return res;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException && !ct.IsCancellationRequested)
            {
                if (attempt >= _o.MaxRetries) throw new ApiUnavailableException("server unreachable", ex);
                await Backoff(attempt, ct);
            }
        }
    }

    static Dictionary<string, string> Flatten(HttpResponseMessage r)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in r.Headers.Concat(r.Content.Headers)) d[h.Key] = string.Join(",", h.Value);
        return d;
    }

    public Task<ApiResult> GetAsync(string path, CancellationToken ct) => SendAsync(HttpMethod.Get, path, null, true, ct);
    public Task<ApiResult> PostAsync(string path, byte[] json, CancellationToken ct, bool signed = true) => SendAsync(HttpMethod.Post, path, json, signed, ct);

    /// <summary>Signed GET streamed to a file; returns status, lowercase hex sha256 of bytes written, and headers.</summary>
    public async Task<(HttpStatusCode Status, string Sha256, long Size, IReadOnlyDictionary<string, string> Headers)> DownloadAsync(
        string pathOrUrl, string destFile, long maxBytes, CancellationToken ct, bool signed = true)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                Uri uri = pathOrUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? new Uri(pathOrUrl) : new Uri(_base, pathOrUrl);
                ValidateServer(uri.AbsoluteUri, _o.AllowLoopbackHttp);
                using var req = Build(HttpMethod.Get, pathOrUrl, [], signed);
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                var headers = Flatten(resp);
                if (Transient(resp.StatusCode) && attempt < _o.MaxRetries) { await Backoff(attempt, ct); continue; }
                if (!resp.IsSuccessStatusCode) return (resp.StatusCode, "", 0, headers);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long total = 0;
                await using (var src = await resp.Content.ReadAsStreamAsync(ct))
                await using (var dst = new FileStream(destFile, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    var buf = new byte[81920]; int n;
                    while ((n = await src.ReadAsync(buf, ct)) > 0)
                    {
                        total += n;
                        if (total > maxBytes) throw new InvalidDataException("download exceeds expected size");
                        sha.AppendData(buf, 0, n); await dst.WriteAsync(buf.AsMemory(0, n), ct);
                    }
                }
                return (resp.StatusCode, Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(), total, headers);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException && !ct.IsCancellationRequested)
            {
                if (attempt >= _o.MaxRetries) throw new ApiUnavailableException("download failed", ex);
                await Backoff(attempt, ct);
            }
        }
    }

    public void Dispose() => _http.Dispose();
}
