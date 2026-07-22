using System;
using System.Collections.Generic;
using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Tests
{
    public class EvidenceTests
    {
        [Fact]
        public void FromProbeResult_PopulatesEvidenceAndMetadata()
        {
            var target = new ProbeTarget(ProbeKind.Icmp, "ping localhost", "127.0.0.1", null, null, false);
            var metadata = new Dictionary<string, string> { ["ProbeKey"] = "ProbeValue" };
            var result = new ProbeResult(target, DateTimeOffset.UtcNow, ProbeStatus.Success, 12.3, "ok", "127.0.0.1", null, null, null, "Icmp", "Ping test", "{\"r\":1}", metadata, 12.3);

            var collector = new CollectorMetadata("1.0", "TestOS", "test-host", "path.exe", null);
            var context = new EvidenceCollectionContext(Guid.NewGuid(), Guid.NewGuid(), collector, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.ToLocalTime());

            var evidence = Evidence.FromProbeResult(result, context);

            Assert.Equal(EvidenceCategory.Probe, evidence.Category);
            Assert.Equal(result.Target.Name, evidence.Source);
            Assert.Equal(result.ProbeDescription, evidence.Description);
            Assert.Equal(result.Target.Host, evidence.Target);
            Assert.NotNull(evidence.Metadata);
            var meta = evidence.Metadata!;
            Assert.Contains("ProbeKey", meta.Keys);
            Assert.Equal("ProbeValue", meta["ProbeKey"]);
            Assert.Equal(context.SessionId, evidence.SessionId);
            Assert.Equal(context.CorrelationId, evidence.CorrelationId);
        }

        [Fact]
        public void FromInterfaceSnapshot_IncludesWifiAndAddresses()
        {
            var at = DateTimeOffset.UtcNow;
            var ipv4 = new List<string> { "192.168.1.10" };
            var ipv6 = new List<string> { "fe80::1" };
            var dns = new List<string> { "8.8.8.8" };
            var snapshot = new InterfaceSnapshot(at, "id-1", "eth0", "Up", 100L, 200L, 0L, 0L, 1000000L, "192.168.1.1", "aa:bb:cc:dd:ee", 1500, true, null, ipv4, ipv6, dns, 42, "MySsid", "bssid", "11", "WPA2", "802.11n", false);

            var collector = new CollectorMetadata("1.0", "TestOS", "test-host", "path.exe", null);
            var context = new EvidenceCollectionContext(Guid.NewGuid(), Guid.NewGuid(), collector, at, at.ToLocalTime());

            var evidence = Evidence.FromInterfaceSnapshot(snapshot, context);

            Assert.NotNull(evidence.Metadata);
            var ifaceMeta = evidence.Metadata!;
            Assert.True(ifaceMeta.ContainsKey("Ipv4Addresses"));
            Assert.Contains("192.168.1.10", ifaceMeta["Ipv4Addresses"]);
            Assert.Equal(snapshot.Gateway, ifaceMeta["Gateway"]);
            Assert.Equal(snapshot.PhysicalAddress, ifaceMeta["PhysicalAddress"]);
            Assert.Equal(snapshot.Name, evidence.InterfaceName);
        }
    }
}
