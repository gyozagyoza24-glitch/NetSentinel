using System;
using NetSentinel.Core;
using NetSentinel.Network;
using Xunit;

namespace NetSentinel.Tests
{
    public class TraceRouteParsingTests
    {
        [Fact]
        public void ParseTraceRouteOutput_SuccessfulHops_ReturnsStructuredHopsAndRawOutput()
        {
            var output = @"Tracé de l'itinéraire vers 8.8.8.8 sur un maximum de 30 sauts :

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     9 ms     9 ms     9 ms  10.0.0.1
  3    20 ms    21 ms    20 ms  dns.google [8.8.8.8]
";
            var result = WindowsTraceRouteService.ParseTraceRouteOutput(output);

            Assert.True(result.Success);
            Assert.Equal(output, result.RawOutput);
            Assert.Contains("192.168.1.1", result.Summary);
            Assert.NotNull(result.Hops);
            Assert.Equal(3, result.Hops.Count);
            Assert.Equal(1, result.Hops[0].Hop);
            Assert.Equal("192.168.1.1", result.Hops[0].IpAddress);
            Assert.Null(result.Hops[0].HostName);
            Assert.Equal(1, result.Hops[0].Rtt1Ms);
            Assert.Equal(1, result.Hops[0].Rtt2Ms);
            Assert.Equal(1, result.Hops[0].Rtt3Ms);
            Assert.False(result.Hops[0].Timeout);
            Assert.False(result.Hops[0].Unresolved);
            Assert.Equal(3, result.Hops[2].Hop);
            Assert.Equal("8.8.8.8", result.Hops[2].IpAddress);
            Assert.Equal("dns.google", result.Hops[2].HostName);
        }

        [Fact]
        public void ParseTraceRouteOutput_TimeoutAndUnresolvedHops_ReturnsNullRttsAndTimeoutFlags()
        {
            var output = @"Tracé de l'itinéraire vers 1.1.1.1 sur un maximum de 30 sauts :

  1     *        *        *     Délai d'attente de la requête dépassé.
  2     *        *        *     Impossible de trouver l'hôte.
";
            var result = WindowsTraceRouteService.ParseTraceRouteOutput(output);

            Assert.False(result.Hops?[0].Rtt1Ms.HasValue);
            Assert.Null(result.Hops?[0].IpAddress);
            Assert.True(result.Hops?[0].Timeout);
            Assert.True(result.Hops?[0].Unresolved);
            Assert.False(result.Hops?[1].Rtt1Ms.HasValue);
            Assert.True(result.Hops?[1].Timeout);
            Assert.True(result.Hops?[1].Unresolved);
            Assert.Equal(output, result.RawOutput);
        }

        [Fact]
        public void ParseTraceRouteOutput_UnresolvedHostname_HasHostNameAndTimeoutFlag()
        {
            var output = @"Tracé de l'itinéraire vers 9.9.9.9 sur un maximum de 30 sauts :

  1     *        *        *     impossible de trouver dns.google
";
            var result = WindowsTraceRouteService.ParseTraceRouteOutput(output);

            Assert.NotNull(result.Hops);
            Assert.Single(result.Hops!);
            Assert.Equal("impossible de trouver dns.google", result.Hops![0].HostName);
            Assert.True(result.Hops![0].Timeout);
            Assert.True(result.Hops![0].Unresolved);
        }
    }
}
