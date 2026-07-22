using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Infrastructure;

public sealed class MonitoringService : IAsyncDisposable
{
    private readonly IReadOnlyList<IProbe> _probes;
    private readonly INetworkSnapshotProvider _interfaces;
    private readonly ISampleRepository _repository;
    private readonly IEvidenceRepository _evidenceRepository;
    private readonly MonitoringOptions _options;
    private readonly IAppLogger? _logger;
    private readonly IIncidentCaptureService? _incidentCaptureService;
    private readonly ISpeedTestService? _speedTestService;
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private readonly Guid _sessionId;
    private DateTimeOffset _nextMaintenance = DateTimeOffset.MinValue;
    private readonly List<ProbeSchedule> _schedule;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, SemaphoreSlim> _bundleLocks = new();
    private readonly CollectorMetadata _metadata;

    public MonitoringService(IReadOnlyList<IProbe> probes, INetworkSnapshotProvider interfaces, ISampleRepository repository, IEvidenceRepository evidenceRepository, MonitoringOptions options, IAppLogger? logger = null, CollectorMetadata? metadata = null, Guid? sessionId = null, IIncidentCaptureService? incidentCaptureService = null, ISpeedTestService? speedTestService = null)
    {
        _probes = probes;
        _interfaces = interfaces;
        _repository = repository;
        _evidenceRepository = evidenceRepository;
        _options = options;
        _logger = logger;
        _incidentCaptureService = incidentCaptureService;
        _speedTestService = speedTestService;
        _schedule = probes.Select(p => new ProbeSchedule(p, DateTimeOffset.UtcNow)).ToList();
        _metadata = metadata ?? new(
            CollectorVersion: typeof(MonitoringService).Assembly.GetName().Version?.ToString() ?? "unknown",
            OperatingSystem: Environment.OSVersion.VersionString,
            HostName: Environment.MachineName,
            ProcessPath: Environment.ProcessPath ?? string.Empty,
            ConfigurationSnapshot: string.Empty);
        _sessionId = sessionId ?? Guid.NewGuid();
        if (_incidentCaptureService is not null && _speedTestService is not null && _options.EnableIncidentSpeedTest)
        {
            _incidentCaptureService.IncidentBundleCaptured += OnIncidentBundleCaptured;
        }
    }

    public event EventHandler<NetworkSample>? SampleCollected;

    public bool IsRunning => _loop is { IsCompleted: false };

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (IsRunning) return;
        await _repository.InitializeAsync(cancellationToken);
        await RunMaintenanceAsync(cancellationToken);
        await LogAsync("Information", "Surveillance démarrée.", null, cancellationToken);
        _loop = Task.Run(() => RunAsync(_stop.Token), CancellationToken.None);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _stop.Cancel();
        if (_loop is not null) await _loop.WaitAsync(cancellationToken);
        if (_incidentCaptureService is not null)
            await _incidentCaptureService.FlushAsync(cancellationToken);
        if (_incidentCaptureService is not null && _speedTestService is not null && _options.EnableIncidentSpeedTest)
            _incidentCaptureService.IncidentBundleCaptured -= OnIncidentBundleCaptured;
        await LogAsync("Information", "Surveillance arrêtée proprement.", null, cancellationToken);
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await CycleAsync(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                await LogAsync("Erreur", "Le cycle de surveillance a échoué ; une nouvelle tentative sera effectuée.", ex, ct);
            }
        }
    }

    private async Task CycleAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var due = _schedule.Where(x => x.NextRun <= now && (x.RunningTask is null || x.RunningTask.IsCompleted)).OrderBy(x => x.Probe.Priority).ToArray();
        if (due.Length == 0)
        {
            var next = _schedule.Min(x => x.NextRun);
            var delay = next - now;
            if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
            return;
        }

        var snapshotTask = _interfaces.CaptureAsync(ct);
        var probeTasks = due.Select(state => ExecuteProbeAsync(state, ct)).ToArray();
        var results = await Task.WhenAll(probeTasks);
        var snapshots = await snapshotTask;
        var publicIp = results.FirstOrDefault(x => x.Target.Kind == ProbeKind.PublicIp)?.Value;
        var sample = new NetworkSample(now, results, snapshots, publicIp, _metadata);
        var context = new EvidenceCollectionContext(_sessionId, Guid.NewGuid(), _metadata, sample.At, sample.At.ToLocalTime());
        var incidentId = _incidentCaptureService is not null ? await _incidentCaptureService.ProcessSampleAsync(sample, ct) : null;
        var evidence = sample.Results.Select(x => Evidence.FromProbeResult(x, context, incidentId))
            .Concat(sample.Interfaces.Select(x => Evidence.FromInterfaceSnapshot(x, context, incidentId)));
        if (!string.IsNullOrWhiteSpace(sample.PublicIp)) evidence = evidence.Append(Evidence.FromPublicIp(sample.PublicIp, context, incidentId));
        await _repository.SaveSampleAsync(sample, ct);
        await _evidenceRepository.SaveEvidenceAsync(evidence, ct);
        SampleCollected?.Invoke(this, sample);
        if (DateTimeOffset.UtcNow >= _nextMaintenance) await RunMaintenanceAsync(ct);
    }

    private async Task<ProbeResult> ExecuteProbeAsync(ProbeSchedule schedule, CancellationToken ct)
    {
        var probe = schedule.Probe;
        var now = DateTimeOffset.UtcNow;
        schedule.NextRun = now + probe.ExecutionInterval;
        var task = probe.ExecuteAsync(ct);
        schedule.RunningTask = task;
        try
        {
            return await task;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new ProbeResult(
                new ProbeTarget(ProbeKind.Other, probe.Name, probe.Category),
                now,
                ProbeStatus.Cancelled,
                null,
                "Cancelled",
                null,
                null,
                "Cancelled",
                probe.Category,
                probe.Description,
                null,
                null,
                new Dictionary<string, string?> { ["ProbeId"] = probe.Id.ToString() }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!),
                null);
        }
        catch (Exception ex)
        {
            return new ProbeResult(
                new ProbeTarget(ProbeKind.Other, probe.Name, probe.Category),
                now,
                ProbeStatus.Failed,
                null,
                ex.Message,
                null,
                ex.ToString(),
                ex.Message,
                probe.Category,
                probe.Description,
                JsonSerializer.Serialize(new { probe = probe.Name, exception = ex.Message }),
                null,
                new Dictionary<string, string?> { ["ProbeId"] = probe.Id.ToString() }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!),
                null);
        }
        finally
        {
            schedule.RunningTask = null;
        }
    }

    private async Task RunMaintenanceAsync(CancellationToken ct)
    {
        await _repository.RunMaintenanceAsync(_options.RetentionDays, _options.BackupDirectory, ct);
        _nextMaintenance = DateTimeOffset.UtcNow.AddHours(24);
    }

    private Task LogAsync(string level, string message, Exception? exception, CancellationToken ct) => _logger?.WriteAsync(level, message, exception, ct) ?? Task.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_loop is not null)
            try { await _loop; } catch (OperationCanceledException) { }
        if (_incidentCaptureService is not null)
            await _incidentCaptureService.FlushAsync(CancellationToken.None);
        if (_incidentCaptureService is not null && _speedTestService is not null && _options.EnableIncidentSpeedTest)
            _incidentCaptureService.IncidentBundleCaptured -= OnIncidentBundleCaptured;
        _stop.Dispose();
    }

    public async Task<ProbeResult?> RequestManualSpeedTestAsync(CancellationToken cancellationToken)
    {
        if (_speedTestService is null || !_options.EnableManualSpeedTest) return null;
        try
        {
            return await ExecuteSpeedTestAsync(null, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private async void OnIncidentBundleCaptured(object? sender, IncidentBundle bundle)
    {
        if (_speedTestService is null || !_options.EnableIncidentSpeedTest) return;
        try
        {
            // Record waiting period on incident timeline
            try { await AppendTimelineEntryToBundleAsync(bundle, $"Waiting {_options.IncidentDelaySeconds} seconds before speed test", "SpeedTestService", 0, CancellationToken.None); } catch { }
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(0, _options.IncidentDelaySeconds)), _stop.Token);
            _ = Task.Run(async () =>
            {
                try
                {
                    await ExecuteSpeedTestAsync(bundle, _stop.Token);
                }
                catch (Exception ex) { await LogAsync("Erreur", "Erreur SpeedTest post-incident.", ex, CancellationToken.None); }
            });
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { await LogAsync("Erreur", "Erreur SpeedTest post-incident.", ex, CancellationToken.None); }
    }

    private async Task<ProbeResult> ExecuteSpeedTestAsync(IncidentBundle? bundle, CancellationToken cancellationToken)
    {
        var incidentId = bundle?.Id;
        await AppendTimelineEntryIfIncidentAsync(bundle, "SpeedTest starting", "SpeedTestService", 0, cancellationToken);
        var speed = await _speedTestService!.MeasureAsync(cancellationToken);
        var probeResult = new ProbeResult(
            new ProbeTarget(ProbeKind.SpeedTest, "Speed Test", speed.ServerName ?? "speedtest"),
            speed.Timestamp,
            speed.Success ? ProbeStatus.Success : ProbeStatus.Failed,
            speed.LatencyMs,
            speed.Summary,
            $"{speed.DownloadMbps:F2}/{speed.UploadMbps:F2}",
            speed.RawOutput,
            speed.Error,
            null,
            "SpeedTest",
            "Speed test",
            JsonSerializer.Serialize(speed),
            new Dictionary<string, string?>
            {
                ["DownloadMbps"] = speed.DownloadMbps.ToString("F2"),
                ["UploadMbps"] = speed.UploadMbps.ToString("F2"),
                ["LatencyMs"] = speed.LatencyMs?.ToString("F2"),
                ["JitterMs"] = speed.JitterMs?.ToString("F2"),
                ["PacketLossPercent"] = speed.PacketLossPercent?.ToString("F2"),
                ["ServerName"] = speed.ServerName,
                ["ServerLocation"] = speed.ServerLocation
            }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!),
            speed.DurationMs);

        var context = new EvidenceCollectionContext(_sessionId, Guid.NewGuid(), _metadata, speed.Timestamp, speed.Timestamp.ToLocalTime());
        var evidence = Evidence.FromSpeedTestResult(speed, context, incidentId);
        await _evidenceRepository.SaveEvidenceAsync(new[] { evidence }, cancellationToken);
        // If executed as part of an incident, append timeline and update incident bundle/evidence
        if (incidentId is not null && bundle is not null)
        {
            try
            {
                await AppendTimelineEntryIfIncidentAsync(bundle, $"SpeedTest selected server: {speed.ServerName ?? "unknown"}", "SpeedTestService", 0, cancellationToken);
                await AppendTimelineEntryIfIncidentAsync(bundle, $"SpeedTest measurement finished ({speed.DownloadMbps:F2}/{speed.UploadMbps:F2} Mbps)", "SpeedTestService", speed.DurationMs, cancellationToken);
                // Refresh evidence set for the bundle and save updated bundle
                var evidenceList = (await _evidenceRepository.GetEvidenceAsync(bundle.CreatedAt.AddSeconds(-1), bundle.CreatedAt.AddSeconds(bundle.Duration.TotalSeconds + 3600), cancellationToken)).Where(x => x.IncidentId == incidentId).ToList();
                var newTimeline = bundle.Timeline.ToList();
                // Note: AppendTimelineEntryIfIncidentAsync already persisted individual timeline entries; ensure SaveIncidentBundle contains full timeline and evidence
                var updatedBundle = new IncidentBundle(bundle.Id, bundle.SessionId, bundle.CreatedAt, bundle.Triggers, newTimeline, bundle.Duration, evidenceList, bundle.Description);
                await _repository.SaveIncidentBundleAsync(updatedBundle, cancellationToken);
                // Preserve existing IncidentKind when updating an incident
                var existing = (await _repository.GetIncidentsAsync(bundle.CreatedAt.AddSeconds(-1), bundle.CreatedAt.AddSeconds(bundle.Duration.TotalSeconds + 3600), cancellationToken)).FirstOrDefault(i => i.Id == bundle.Id);
                var kind = existing?.Kind ?? IncidentKind.Other;
                await _repository.SaveIncidentAsync(new Incident(bundle.Id, kind, bundle.CreatedAt, bundle.CreatedAt + bundle.Duration, evidenceList), cancellationToken);
            }
            catch (Exception ex)
            {
                await LogAsync("Erreur", "Failed to attach speedtest timeline to incident.", ex, CancellationToken.None);
            }
        }
        return probeResult;
    }

    private async Task AppendTimelineEntryIfIncidentAsync(IncidentBundle? bundle, string description, string collector, double durationMs, CancellationToken ct)
    {
        if (bundle is null) return;
        try
        {
            await AppendTimelineEntryToBundleAsync(bundle, description, collector, durationMs, ct);
        }
        catch (Exception ex)
        {
            await LogAsync("Erreur", "Failed to append timeline entry.", ex, CancellationToken.None);
        }
    }

    private async Task AppendTimelineEntryToBundleAsync(IncidentBundle bundle, string description, string collector, double durationMs, CancellationToken ct)
    {
        var sem = _bundleLocks.GetOrAdd(bundle.Id, _ => new SemaphoreSlim(1, 1));
        await sem.WaitAsync(ct);
        try
        {
            // Load current bundle from repo to ensure latest timeline
            var current = (await _repository.GetIncidentBundlesAsync(bundle.CreatedAt.AddSeconds(-1), bundle.CreatedAt.AddSeconds(bundle.Duration.TotalSeconds + 3600), ct)).FirstOrDefault(b => b.Id == bundle.Id) ?? bundle;
            var timeline = current.Timeline.ToList();
            var seq = timeline.Count == 0 ? 0 : timeline.Max(x => x.Sequence);
            var entry = new IncidentTimelineEntry(Guid.NewGuid(), DateTimeOffset.UtcNow, description, collector, durationMs, seq + 1);
            timeline.Add(entry);
            var updated = new IncidentBundle(current.Id, current.SessionId, current.CreatedAt, current.Triggers, timeline, current.Duration, current.Evidence, current.Description);
            await _repository.SaveIncidentBundleAsync(updated, ct);
        }
        finally
        {
            sem.Release();
        }
    }

    private sealed class ProbeSchedule
    {
        public ProbeSchedule(IProbe probe, DateTimeOffset nextRun)
        {
            Probe = probe;
            NextRun = nextRun;
        }

        public IProbe Probe { get; }
        public DateTimeOffset NextRun { get; set; }
        public Task<ProbeResult>? RunningTask { get; set; }
    }
}
