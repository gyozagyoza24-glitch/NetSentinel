using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Network;

public sealed class SpeedTestProbe : IProbe
{
    private readonly ISpeedTestService _service;
    public SpeedTestProbe(ISpeedTestService service, TimeSpan executionInterval)
    {
        Id = Guid.NewGuid();
        _service = service;
        ExecutionInterval = executionInterval;
        Priority = 10;
    }

    public Guid Id { get; }
    public string Name => "Speed Test";
    public string Category => ProbeKind.SpeedTest.ToString();
    public string Description => "Internet speed test";
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.SpeedTest;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow;
        try
        {
            var r = await _service.MeasureAsync(cancellationToken);
            Health = r.Success ? ProbeHealth.Healthy : ProbeHealth.Degraded;
            var status = r.Success ? ProbeStatus.Success : ProbeStatus.Failed;
            return new ProbeResult(new ProbeTarget(ProbeKind.SpeedTest, Name, r.ServerName ?? "speedtest"), at, status, r.LatencyMs, r.Summary, $"{r.DownloadMbps:F2}/{r.UploadMbps:F2}", r.RawOutput, r.Error, null, Category, Description, JsonSerializer.Serialize(r), null, r.DurationMs);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Health = ProbeHealth.Unknown;
            return new ProbeResult(new ProbeTarget(ProbeKind.SpeedTest, Name, string.Empty), at, ProbeStatus.Cancelled, null, "Cancelled", null, null, "Cancelled", Category, Description, null, null, null, null);
        }
        catch (Exception ex)
        {
            Health = ProbeHealth.Degraded;
            return new ProbeResult(new ProbeTarget(ProbeKind.SpeedTest, Name, string.Empty), at, ProbeStatus.Failed, null, ex.Message, null, null, ex.Message, Category, Description, JsonSerializer.Serialize(new { error = ex.Message }), null, null, null);
        }
    }
}
