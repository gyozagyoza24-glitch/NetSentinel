using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using NetSentinel.Core;
using NetSentinel.Infrastructure;
using Xunit;

namespace NetSentinel.Tests
{
    public class MonitoringServiceTests
    {
        private sealed class FakeProbe : IProbe
        {
            public FakeProbe(string name) { Id = Guid.NewGuid(); Name = name; Category = "Fake"; Description = name; ExecutionInterval = TimeSpan.FromSeconds(1); Priority = 1; Capabilities = ProbeCapability.None; Health = ProbeHealth.Unknown; }
            public Guid Id { get; }
            public string Name { get; }
            public string Category { get; }
            public string Description { get; }
            public TimeSpan ExecutionInterval { get; }
            public int Priority { get; }
            public ProbeCapability Capabilities { get; }
            public ProbeHealth Health { get; private set; }
            public Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken) => Task.FromResult(new ProbeResult(new ProbeTarget(ProbeKind.Icmp, Name, "127.0.0.1"), DateTimeOffset.UtcNow, ProbeStatus.Success, 5, null, "127.0.0.1", null, null, null, Category, Description, null, new Dictionary<string, string> { ["fake"] = "1" }, 5));
        }

        private sealed class InMemoryRepo : ISampleRepository, IEvidenceRepository
        {
            public List<NetworkSample> Samples { get; } = new();
            public List<Evidence> Evidence { get; } = new();
            public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;
            public Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveSampleAsync(NetworkSample sample, CancellationToken cancellationToken) { Samples.Add(sample); return Task.CompletedTask; }
            public Task SaveIncidentAsync(Incident incident, CancellationToken cancellationToken) { return Task.CompletedTask; }
            public Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken cancellationToken) { return Task.CompletedTask; }
            public Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<NetworkSample>)Samples);
            public Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Incident>)new List<Incident>());
            public Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<IncidentBundle>)new List<IncidentBundle>());
            public Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken cancellationToken) { Evidence.AddRange(evidence); return Task.CompletedTask; }
            public Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Evidence>)Evidence);
        }

        [Fact]
        public async Task MonitoringLoop_SavesSampleAndEvidence()
        {
            var probe = new FakeProbe("fake");
            var probes = new List<IProbe> { probe };
            var snapshotProvider = new TestSnapshotProvider();
            var repo = new InMemoryRepo();
            var options = new MonitoringOptions { IntervalSeconds = 1, TimeoutMilliseconds = 1000 };
            var svc = new MonitoringService(probes, snapshotProvider, repo, repo, options, null);

            await svc.StartAsync(CancellationToken.None);
            await Task.Delay(1500);
            await svc.StopAsync(CancellationToken.None);

            Assert.NotEmpty(repo.Samples);
            Assert.NotEmpty(repo.Evidence);
        }

        private sealed class TestSnapshotProvider : INetworkSnapshotProvider
        {
            public Task<IReadOnlyList<InterfaceSnapshot>> CaptureAsync(CancellationToken cancellationToken)
            {
                var s = new InterfaceSnapshot(DateTimeOffset.UtcNow, "id", "eth0", "Up", 0, 0, 0, 0, 1000, "192.168.1.1", "aa:bb", 1500, true, null, new List<string> { "1.1.1.1" }, new List<string>(), new List<string> { "8.8.8.8" }, null, null, null, null, null, null, null);
                return Task.FromResult((IReadOnlyList<InterfaceSnapshot>)new List<InterfaceSnapshot> { s });
            }
        }
    }
}
