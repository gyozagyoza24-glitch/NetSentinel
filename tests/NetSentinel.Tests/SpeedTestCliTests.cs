using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NetSentinel.Core;
using NetSentinel.Infrastructure;
using NetSentinel.Network;
using Xunit;

namespace NetSentinel.Tests
{
    public class SpeedTestCliTests
    {
        [Fact]
        public async Task CliOutput_IsParsedCorrectly()
        {
            var sample = new
            {
                ping = new { latency = 12.3, jitter = 1.2 },
                download = new { bandwidth = 5000000.0 },
                upload = new { bandwidth = 2000000.0 },
                server = new { id = "123", name = "TestServer", location = "TestLand" },
                client = new { ip = "1.2.3.4", isp = "MyISP" }
            };

            var json = JsonSerializer.Serialize(sample);
            var fake = new FakeCliRunner(json, string.Empty, 0);
            var http = new HttpClient(new FakeHttpHandler());
            var options = new MonitoringOptions { SpeedTestTimeoutSeconds = 10 };
            var svc = new SpeedTestService(http, options, fake);
            var res = await svc.MeasureAsync(CancellationToken.None);
            Assert.True(res.Success);
            Assert.Equal("TestServer", res.ServerName);
            Assert.Equal("TestLand", res.ServerLocation);
            Assert.Equal(5.0, Math.Round(res.DownloadMbps, 1));
            Assert.Equal(2.0, Math.Round(res.UploadMbps, 1));
            // External IP and ISP are not part of SpeedTestResult fields in this model
        }

        [Fact]
        public async Task CliMissing_FallbackHttpUsed()
        {
            var missing = new FakeCliRunner(throwOnRun: true);
            var http = new HttpClient(new FakeHttpHandler());
            var options = new MonitoringOptions { SpeedTestTimeoutSeconds = 10 };
            var svc = new SpeedTestService(http, options, missing);
            var res = await svc.MeasureAsync(CancellationToken.None);
            Assert.True(res.Success);
            Assert.Contains("(fallback)", res.Summary);
        }

        [Fact]
        public async Task CliTimeout_ReportedAsTimeout()
        {
            var slow = new FakeCliRunner(delayMs: 5000);
            var http = new HttpClient(new FakeHttpHandler());
            var options = new MonitoringOptions { SpeedTestTimeoutSeconds = 1 };
            var svc = new SpeedTestService(http, options, slow);
            var res = await svc.MeasureAsync(CancellationToken.None);
            Assert.False(res.Success);
            Assert.Equal("Timeout", res.Error);
        }

        [Fact]
        public async Task ManualExecution_PersistsEvidence_And_TimelineAppendWorks()
        {
            var fakeSpeed = new FakeSpeedTestService(new SpeedTestResult(true, "ok", 10, 5, 12, 1, 0, "S", "Loc", DateTimeOffset.UtcNow, 1234, "raw", null));
            var repo = new InMemoryRepoFull();
            var options = new MonitoringOptions { EnableIncidentSpeedTest = true, SpeedTestTimeoutSeconds = 10 };
            var svc = new MonitoringService(Array.Empty<IProbe>(), new TestSnapshotProvider(), repo, repo, options, null, null, null, null, fakeSpeed);

            // Manual execution should persist evidence
            var res = await svc.RequestManualSpeedTestAsync(CancellationToken.None);
            Assert.NotNull(res);
            Assert.True(repo.SavedEvidence.Any());

            // Appending a timeline entry should save an incident bundle
            var bundle = new IncidentBundle(Guid.NewGuid(), Guid.NewGuid(), DateTimeOffset.UtcNow, Array.Empty<IncidentTrigger>(), Array.Empty<IncidentTimelineEntry>(), TimeSpan.Zero, Array.Empty<Evidence>());
            var mi = typeof(MonitoringService).GetMethod("AppendTimelineEntryToBundleAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
            var task = (Task)mi!.Invoke(svc, new object?[] { bundle, "Test entry", "UnitTest", 0.0, CancellationToken.None })!;
            await task;
            Assert.True(repo.SavedBundles.Any());
            var updated = repo.SavedBundles.Last();
            Assert.True(updated.Timeline.Count >= 1);
        }

        // Helpers
        private sealed class FakeCliRunner : ISpeedTestCliRunner
        {
            private readonly string _stdout;
            private readonly string _stderr;
            private readonly int _exit;
            private readonly int _delayMs;
            private readonly bool _throw;

            public FakeCliRunner(string stdout = "", string stderr = "", int exit = 0, int delayMs = 0, bool throwOnRun = false)
            {
                _stdout = stdout;
                _stderr = stderr;
                _exit = exit;
                _delayMs = delayMs;
                _throw = throwOnRun;
            }

            public Task<CliResult> RunAsync(string executable, string arguments, TimeSpan timeout, CancellationToken cancellationToken)
            {
                if (_throw) throw new FileNotFoundException("not found");
                    if (_delayMs > 0)
                    {
                        if (_delayMs > timeout.TotalMilliseconds) throw new OperationCanceledException();
                        Task.Delay(_delayMs, cancellationToken).Wait(cancellationToken);
                    }
                return Task.FromResult(new CliResult(_exit, _stdout, _stderr, _delayMs, executable, arguments));
            }
        }

        private sealed class FakeHttpHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (request.Method == HttpMethod.Get)
                {
                    var bytes = new byte[600_000];
                    var content = new ByteArrayContent(bytes);
                    var resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
                    return Task.FromResult(resp);
                }
                else
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
                }
            }
        }

        private sealed class FakeSpeedTestService : ISpeedTestService
        {
            private readonly SpeedTestResult _res;
            public FakeSpeedTestService(SpeedTestResult res) => _res = res;
            public Task<SpeedTestResult> MeasureAsync(CancellationToken cancellationToken) => Task.FromResult(_res);
        }

        private sealed class InMemoryRepoFull : ISampleRepository, IEvidenceRepository
        {
            public List<Evidence> SavedEvidence { get; } = new();
            public List<IncidentBundle> SavedBundles { get; } = new();

            public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;
            public Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveSampleAsync(NetworkSample sample, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveIncidentAsync(Incident incident, CancellationToken cancellationToken) => Task.CompletedTask;
            public Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken cancellationToken) { SavedBundles.Add(bundle); return Task.CompletedTask; }
            public Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<NetworkSample>)Array.Empty<NetworkSample>());
            public Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Incident>)Array.Empty<Incident>());
            public Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<IncidentBundle>)SavedBundles);
            public Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken cancellationToken) { SavedEvidence.AddRange(evidence); return Task.CompletedTask; }
            public Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<Evidence>)SavedEvidence);
        }

        private sealed class TestSnapshotProvider : INetworkSnapshotProvider { public Task<IReadOnlyList<InterfaceSnapshot>> CaptureAsync(CancellationToken cancellationToken) => Task.FromResult((IReadOnlyList<InterfaceSnapshot>)Array.Empty<InterfaceSnapshot>()); }
    }
}
