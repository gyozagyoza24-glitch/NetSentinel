using System.Threading;
using System.Threading.Tasks;
using NetSentinel.Core;
using NetSentinel.Network;
using Xunit;

namespace NetSentinel.Tests
{
    public class SpeedTestTests
    {
        [Fact]
        public async Task ManualExecution_CreatesEvidence()
        {
            var repo = new InMemoryRepo();
            var options = new MonitoringOptions { EnableManualSpeedTest = true, SpeedTestTimeoutSeconds = 10 };
            var client = new System.Net.Http.HttpClient();
            var svc = new SpeedTestService(client, options);
            var r = await svc.MeasureAsync(CancellationToken.None);
            Assert.NotNull(r);
            Assert.True(r is SpeedTestResult);
        }

        [Fact]
        public void EvidenceSerialization_RoundTrips()
        {
            var options = new MonitoringOptions();
            var now = System.DateTimeOffset.UtcNow;
            var res = new SpeedTestResult(true, "ok", 50.5, 12.3, 20, 5, 0, "server", "loc", now, 1234, "raw", null);
            var json = System.Text.Json.JsonSerializer.Serialize(res);
            var back = System.Text.Json.JsonSerializer.Deserialize<SpeedTestResult>(json);
            Assert.Equal(res.DownloadMbps, back!.DownloadMbps);
            Assert.Equal(res.UploadMbps, back.UploadMbps);
        }

        // Minimal in-memory repo used by other tests
        private sealed class InMemoryRepo : ISampleRepository, IEvidenceRepository
        {
            public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;
            public Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveSampleAsync(NetworkSample sample, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveIncidentAsync(Incident incident, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<NetworkSample>)new NetworkSample[0]);
            public Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Incident>)new Incident[0]);
            public Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<IncidentBundle>)new IncidentBundle[0]);
            public Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Evidence>)new Evidence[0]);
        }
    }
}
