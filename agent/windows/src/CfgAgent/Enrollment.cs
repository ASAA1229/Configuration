using System.Text;
using System.Text.Json.Nodes;
using Cfg.Agent.Core;
using Cfg.Agent.Crypto;
using Cfg.Agent.Net;
using Cfg.Agent.Update;

namespace Cfg.Agent;

public sealed record HardwareInfo(string Serial, string Hostname, string OsName, string OsVersion, bool TpmPresent, string Manufacturer, string Model);

public static class Enroller
{
    const string HwScript = @"
$ErrorActionPreference='SilentlyContinue'
$b=Get-CimInstance Win32_BIOS; $c=Get-CimInstance Win32_ComputerSystem; $os=Get-CimInstance Win32_OperatingSystem
$t=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm
[ordered]@{ serial=$b.SerialNumber; manufacturer=$c.Manufacturer; model=$c.Model; osName=$os.Caption; tpm=[bool]($t -and $t.IsEnabled_InitialValue) } | ConvertTo-Json -Compress";

    public static async Task<HardwareInfo> CollectHardwareAsync(IProcessRunner run, CancellationToken ct)
    {
        string serial = "", man = "", model = "", os = "Windows"; bool tpm = false;
        try
        {
            var r = await ProcessRunner.RunPowerShell(run, HwScript, TimeSpan.FromSeconds(60), ct);
            if (r.ExitCode == 0 && JsonNode.Parse(r.Output) is JsonObject o)
            { serial = (string?)o["serial"] ?? ""; man = (string?)o["manufacturer"] ?? ""; model = (string?)o["model"] ?? ""; os = (string?)o["osName"] ?? os; tpm = (bool?)o["tpm"] ?? false; }
        }
        catch (Exception) { }
        return new HardwareInfo(serial, Environment.MachineName, os, Environment.OSVersion.Version.ToString(), tpm, man, model);
    }

    public sealed record Result(string DeviceId, string Status);

    /// <summary>
    /// Enrollment is only ever possible with an admin-issued one-time token (no employee username/password path exists),
    /// and the device stays "pending_approval" - untrusted - until an administrator approves it server-side.
    /// </summary>
    public static async Task<Result> EnrollAsync(AgentPaths paths, StateStore store, string server, string token, bool allowLoopbackHttp,
        IReadOnlyList<string> pins, IProcessRunner run, IDeviceSigner? signer, HttpMessageHandler? handler, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token)) throw new ArgumentException("enrollment token required");
        var existing = store.Load();
        if (existing.DeviceId != null) throw new InvalidOperationException("this device is already enrolled; unenroll first");
        ApiClient.ValidateServer(server, allowLoopbackHttp);
        paths.EnsureCreated();
        var hw = await CollectHardwareAsync(run, ct);
        string provider = "injected";
        IDeviceSigner key = signer ?? CngDeviceKey.Create(hw.TpmPresent);
        if (key is CngDeviceKey ck) provider = ck.Provider;

        using var api = new ApiClient(new ApiOptions { Server = server, AllowLoopbackHttp = allowLoopbackHttp, PinnedSpkiSha256 = pins }, key, null, handler);
        var body = new JsonObject
        {
            ["enrollmentToken"] = token, ["publicKeyPem"] = key.PublicKeyPem,
            ["hardware"] = new JsonObject
            {
                ["serial"] = hw.Serial, ["hostname"] = hw.Hostname, ["osName"] = hw.OsName, ["osVersion"] = hw.OsVersion,
                ["tpmPresent"] = hw.TpmPresent, ["manufacturer"] = hw.Manufacturer, ["model"] = hw.Model,
            },
            ["agentVersion"] = SelfUpdater.CurrentVersion.ToString(3),
        };
        var r = await api.PostAsync("/api/v1/agent/enroll", Encoding.UTF8.GetBytes(body.ToJsonString()), ct, signed: false);
        if (!r.Ok) throw new InvalidOperationException($"enrollment refused by server ({(int)r.Status})");
        var o = JsonNode.Parse(r.Text) as JsonObject ?? throw new InvalidDataException("bad enroll response");
        var id = (string?)o["deviceId"] ?? throw new InvalidDataException("no deviceId");
        var pem = (string?)o["serverSigningPublicKeyPem"] ?? throw new InvalidDataException("no server signing key");
        Ed25519.ParseSpkiPem(pem); // must be a valid Ed25519 key, pinned from now on
        store.Save(new AgentState
        {
            Server = server, DeviceId = id, ServerSigningPublicKeyPem = pem, EnrollmentStatus = (string?)o["status"] ?? "pending_approval",
            AllowLoopbackHttp = allowLoopbackHttp, PinnedCertSpkiSha256 = [.. pins], KeyProvider = provider,
        });
        return new Result(id, (string?)o["status"] ?? "pending_approval");
    }
}
