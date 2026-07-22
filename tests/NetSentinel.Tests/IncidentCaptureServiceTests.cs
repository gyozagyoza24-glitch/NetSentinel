using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using NetSentinel.Core;
using NetSentinel.Infrastructure;
using Xunit;

namespace NetSentinel.Tests
{
    public class IncidentCaptureServiceTests
    {
        [Fact]
        public async Task ProcessSampleAsync_StartsAndFlushesIncident()
        {
            var repo = new InMemoryRepo();
            var options = new MonitoringOptions { PacketLossThresholdPercent = 10, LatencyThresholdMs = 100, JitterThresholdMs = 80 };
            var service = new IncidentCaptureService(repo, repo, options);

            var sample = CreateFailureSample(ProbeKind.Icmp, "test.local", isGateway: false);
            var incidentId = await service.ProcessSampleAsync(sample, CancellationToken.None);
            Assert.NotNull(incidentId);

            var evidence = CreateEvidence(sample, incidentId.Value);
            await repo.SaveEvidenceAsync(new[] { evidence }, CancellationToken.None);

            var bundle = await service.FlushAsync(CancellationToken.None);
            Assert.NotNull(bundle);
            Assert.Equal(incidentId.Value, bundle!.Id);
            Assert.Contains(IncidentTrigger.PacketLossThreshold, bundle.Triggers);
            Assert.Single(bundle.Evidence);
            Assert.Null(bundle.Description);
        }

        [Fact]
        public async Task RequestManualCaptureAsync_ProducesManualIncidentBundle()
        {
            var repo = new InMemoryRepo();
            var options = new MonitoringOptions();
            var service = new IncidentCaptureService(repo, repo, options);

            var manualId = await service.RequestManualCaptureAsync(CancellationToken.None);
            Assert.NotNull(manualId);

            var sample = CreateSuccessSample(ProbeKind.Icmp, "test.local", isGateway: false);
            var evidence = CreateEvidence(sample, manualId.Value);
            await repo.SaveEvidenceAsync(new[] { evidence }, CancellationToken.None);

            var bundle = await service.FlushAsync(CancellationToken.None);
            Assert.NotNull(bundle);
            Assert.Equal(manualId.Value, bundle!.Id);
            Assert.Contains(IncidentTrigger.ManualCapture, bundle.Triggers);
            Assert.Equal("Capture manuelle", bundle.Description);
        }

        [Fact]
        public async Task ProcessSampleAsync_ClosesIncidentAfterTwoClearCycles()
        {
            var repo = new InMemoryRepo();
            var options = new MonitoringOptions { PacketLossThresholdPercent = 10 };
            var service = new IncidentCaptureService(repo, repo, options);

            var failSample = CreateFailureSample(ProbeKind.Icmp, "test.local", isGateway: false);
            var incidentId = await service.ProcessSampleAsync(failSample, CancellationToken.None);
            Assert.NotNull(incidentId);
            var evidence1 = CreateEvidence(failSample, incidentId.Value);
            await repo.SaveEvidenceAsync(new[] { evidence1 }, CancellationToken.None);

            var clearSample1 = CreateSuccessSample(ProbeKind.Icmp, "test.local", isGateway: false);
            var pendingId = await service.ProcessSampleAsync(clearSample1, CancellationToken.None);
            Assert.Equal(incidentId, pendingId);
            var evidence2 = CreateEvidence(clearSample1, incidentId.Value);
            await repo.SaveEvidenceAsync(new[] { evidence2 }, CancellationToken.None);

            var clearSample2 = CreateSuccessSample(ProbeKind.Icmp, "test.local", isGateway: false);
            var closedId = await service.ProcessSampleAsync(clearSample2, CancellationToken.None);
            Assert.Null(closedId);

            Assert.Single(repo.IncidentBundles);
            Assert.Single(repo.Incidents);
            var bundle = repo.IncidentBundles.Single();
            Assert.Equal(incidentId.Value, bundle.Id);
            Assert.Equal(2, bundle.Evidence.Count);
        }

        private static NetworkSample CreateFailureSample(ProbeKind kind, string host, bool isGateway)
        {
            var probe = new ProbeResult(new ProbeTarget(kind, host, host, null, null, isGateway), DateTimeOffset.UtcNow, ProbeStatus.Failed, 200, "failure", null, null, "error", null, null, null, null, null, 200);
            return new NetworkSample(DateTimeOffset.UtcNow, new[] { probe }, Array.Empty<InterfaceSnapshot>(), null, new CollectorMetadata("1.0", "test", "host", "path"));
        }

        private static NetworkSample CreateSuccessSample(ProbeKind kind, string host, bool isGateway)
        {
            var probe = new ProbeResult(new ProbeTarget(kind, host, host, null, null, isGateway), DateTimeOffset.UtcNow, ProbeStatus.Success, 5, "ok", null, null, null, null, null, null, null, null, 5);
            return new NetworkSample(DateTimeOffset.UtcNow, new[] { probe }, Array.Empty<InterfaceSnapshot>(), null, new CollectorMetadata("1.0", "test", "host", "path"));
        }

        private static Evidence CreateEvidence(NetworkSample sample, Guid incidentId)
        {
            var context = new EvidenceCollectionContext(Guid.NewGuid(), Guid.NewGuid(), sample.Metadata, sample.At, sample.At.ToLocalTime());
            var result = sample.Results.First();
            return Evidence.FromProbeResult(result, context, incidentId);
        }

        private sealed class InMemoryRepo : ISampleRepository, IEvidenceRepository
        {
            public List<NetworkSample> Samples { get; } = new();
            public List<Evidence> Evidence { get; } = new();
            public List<Incident> Incidents { get; } = new();
            public List<IncidentBundle> IncidentBundles { get; } = new();

            public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;
            public Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveSampleAsync(NetworkSample sample, CancellationToken cancellationToken) { Samples.Add(sample); return Task.CompletedTask; }
            public Task SaveIncidentAsync(Incident incident, CancellationToken cancellationToken) { Incidents.Add(incident); return Task.CompletedTask; }
            public Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken cancellationToken) { IncidentBundles.Add(bundle); return Task.CompletedTask; }
            public Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<NetworkSample>)Samples.Where(x => x.At >= from && x.At <= to).ToArray());
            public Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Incident>)Incidents.Where(x => x.StartedAt >= from && x.StartedAt <= to).ToArray());
            public Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<IncidentBundle>)IncidentBundles.Where(x => x.CreatedAt >= from && x.CreatedAt <= to).ToArray());
            public Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken cancellationToken) { Evidence.AddRange(evidence); return Task.CompletedTask; }
            public Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Evidence>)Evidence.Where(x => x.UtcAt >= from && x.UtcAt <= to).ToArray());
        }
    }
}
