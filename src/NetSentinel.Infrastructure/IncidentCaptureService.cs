using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using NetSentinel.Core;

namespace NetSentinel.Infrastructure;

public sealed class IncidentCaptureService : IIncidentCaptureService
{
    private readonly ISampleRepository _repository;
    private readonly IEvidenceRepository _evidenceRepository;
    private readonly MonitoringOptions _options;
    private readonly Guid _sessionId;
    private readonly List<IncidentTrigger> _triggers = new();
    private readonly List<IncidentTimelineEntry> _timeline = new();
    private Guid? _incidentId;
    private IncidentKind _incidentKind = IncidentKind.Other;
    private DateTimeOffset _startedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastIncidentSampleAt = DateTimeOffset.MinValue;
    private string? _lastPublicIp;
    private bool _pendingClose;
    private bool _isManual;
    private int _sequence;

    public IncidentCaptureService(ISampleRepository repository, IEvidenceRepository evidenceRepository, MonitoringOptions options, Guid? sessionId = null)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _evidenceRepository = evidenceRepository ?? throw new ArgumentNullException(nameof(evidenceRepository));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _sessionId = sessionId ?? Guid.NewGuid();
    }

    public event EventHandler<IncidentBundle>? IncidentBundleCaptured;

    public Task<Guid?> RequestManualCaptureAsync(CancellationToken cancellationToken)
    {
        if (_incidentId is not null)
            return Task.FromResult<Guid?>(_incidentId);

        StartIncident(IncidentKind.Other, new[] { IncidentTrigger.ManualCapture }, "Capture manuelle demandée");
        return Task.FromResult<Guid?>(_incidentId);
    }

    public async Task<Guid?> ProcessSampleAsync(NetworkSample sample, CancellationToken cancellationToken)
    {
        if (sample is null) throw new ArgumentNullException(nameof(sample));

        var triggers = DetectTriggers(sample, out var kind);
        var hasIncidentCondition = triggers.Count > 0;

        if (_incidentId is null)
        {
            if (!hasIncidentCondition)
            {
                _lastPublicIp = sample.PublicIp;
                return null;
            }

            StartIncident(kind, triggers, $"Incident détecté : {kind}");
            _lastIncidentSampleAt = sample.At;
            _lastPublicIp = sample.PublicIp;
            return _incidentId;
        }

        if (hasIncidentCondition)
        {
            _pendingClose = false;
            if (_incidentKind == IncidentKind.Other && kind != IncidentKind.Other)
                _incidentKind = kind;
            AddTriggers(triggers);
            AddTimelineEntry(sample.At, $"Incident en cours : {string.Join(", ", triggers.Distinct())}", "IncidentCaptureService", 0);
            _lastIncidentSampleAt = sample.At;
            _lastPublicIp = sample.PublicIp;
            return _incidentId;
        }

        if (_pendingClose)
        {
            var bundle = await CloseIncidentAsync(_lastIncidentSampleAt == DateTimeOffset.MinValue ? sample.At : _lastIncidentSampleAt, cancellationToken);
            _pendingClose = false;
            _lastPublicIp = sample.PublicIp;
            return null;
        }

        _pendingClose = true;
        AddTimelineEntry(sample.At, "Aucune anomalie détectée ; attente de confirmation de fin d’incident.", "IncidentCaptureService", 0);
        _lastIncidentSampleAt = sample.At;
        _lastPublicIp = sample.PublicIp;
        return _incidentId;
    }

    public async Task<IncidentBundle?> FlushAsync(CancellationToken cancellationToken)
    {
        if (_incidentId is null)
            return null;

        var bundle = await CloseIncidentAsync(_lastIncidentSampleAt == DateTimeOffset.MinValue ? DateTimeOffset.UtcNow : _lastIncidentSampleAt, cancellationToken);
        _pendingClose = false;
        return bundle;
    }

    private void StartIncident(IncidentKind kind, IEnumerable<IncidentTrigger> triggers, string description)
    {
        _incidentId = Guid.NewGuid();
        _incidentKind = kind;
        _startedAt = DateTimeOffset.UtcNow;
        _lastIncidentSampleAt = DateTimeOffset.MinValue;
        _pendingClose = false;
        _isManual = triggers.Contains(IncidentTrigger.ManualCapture);
        _sequence = 0;
        _triggers.Clear();
        _timeline.Clear();
        AddTriggers(triggers);
        AddTimelineEntry(_startedAt, description, "IncidentCaptureService", 0);
    }

    private void AddTriggers(IEnumerable<IncidentTrigger> triggers)
    {
        foreach (var trigger in triggers)
            if (!_triggers.Contains(trigger))
                _triggers.Add(trigger);
    }

    private List<IncidentTrigger> DetectTriggers(NetworkSample sample, out IncidentKind kind)
    {
        kind = IncidentKind.Other;
        var triggers = new List<IncidentTrigger>();
        var failures = sample.Results.Where(x => !x.IsSuccess).ToArray();
        var gatewayFailures = failures.Where(x => x.Target.IsGateway).ToArray();
        var externalFailures = failures.Where(x => !x.Target.IsGateway).ToArray();
        var icmpProbes = sample.Results.Where(x => x.Target.Kind == ProbeKind.Icmp && !x.Target.IsGateway).ToArray();

        if (!string.IsNullOrWhiteSpace(_lastPublicIp) && !string.Equals(_lastPublicIp, sample.PublicIp, StringComparison.OrdinalIgnoreCase))
        {
            triggers.Add(IncidentTrigger.PublicIpChanged);
            kind = kind == IncidentKind.Other ? IncidentKind.PublicIpChange : kind;
        }

        if (gatewayFailures.Length > 0)
        {
            triggers.Add(IncidentTrigger.GatewayChanged);
            kind = IncidentKind.GatewayUnreachable;
        }

        if (externalFailures.Length > 0)
        {
            triggers.Add(IncidentTrigger.InternetLost);
            kind = kind == IncidentKind.Other ? IncidentKind.InternetUnreachable : kind;
        }

        if (icmpProbes.Length > 0)
        {
            var lossPercent = 100d * icmpProbes.Count(x => !x.IsSuccess) / icmpProbes.Length;
            if (lossPercent >= _options.PacketLossThresholdPercent)
            {
                triggers.Add(IncidentTrigger.PacketLossThreshold);
                kind = IncidentKind.PacketLossBurst;
            }
        }

        var latencies = sample.Results.Where(x => x.LatencyMs is not null).Select(x => x.LatencyMs!.Value).OrderBy(x => x).ToArray();
        if (latencies.Length > 0)
        {
            var highLatency = latencies.Any(x => x >= _options.LatencyThresholdMs);
            if (highLatency)
            {
                triggers.Add(IncidentTrigger.LatencyThreshold);
                kind = kind == IncidentKind.Other ? IncidentKind.NetworkChange : kind;
            }

            if (latencies.Length >= 2)
            {
                var jitter = latencies.Zip(latencies.Skip(1), (a, b) => Math.Abs(a - b)).Average();
                if (jitter >= _options.JitterThresholdMs)
                {
                    triggers.Add(IncidentTrigger.JitterThreshold);
                    kind = kind == IncidentKind.Other ? IncidentKind.NetworkChange : kind;
                }
            }
        }

        return triggers.Distinct().ToList();
    }

    private void AddTimelineEntry(DateTimeOffset timestamp, string description, string collector, double durationMs)
    {
        _timeline.Add(new IncidentTimelineEntry(Guid.NewGuid(), timestamp, description, collector, durationMs, ++_sequence));
    }

    private async Task<IncidentBundle> CloseIncidentAsync(DateTimeOffset endedAt, CancellationToken cancellationToken)
    {
        var incidentId = _incidentId ?? throw new InvalidOperationException("Aucun incident ouvert à fermer.");
        var evidence = (await _evidenceRepository.GetEvidenceAsync(_startedAt.AddSeconds(-1), endedAt.AddSeconds(1), cancellationToken))
            .Where(x => x.IncidentId == incidentId)
            .ToList();

        var bundle = new IncidentBundle(incidentId, _sessionId, _startedAt, _triggers.ToArray(), _timeline.ToArray(), endedAt - _startedAt, evidence, _isManual ? "Capture manuelle" : null);
        await _repository.SaveIncidentAsync(new Incident(incidentId, _incidentKind, _startedAt, endedAt, evidence), cancellationToken);
        await _repository.SaveIncidentBundleAsync(bundle, cancellationToken);
        IncidentBundleCaptured?.Invoke(this, bundle);
        ResetState();
        return bundle;
    }

    private void ResetState()
    {
        _incidentId = null;
        _incidentKind = IncidentKind.Other;
        _startedAt = DateTimeOffset.MinValue;
        _lastIncidentSampleAt = DateTimeOffset.MinValue;
        _pendingClose = false;
        _isManual = false;
        _triggers.Clear();
        _timeline.Clear();
        _sequence = 0;
    }
}
