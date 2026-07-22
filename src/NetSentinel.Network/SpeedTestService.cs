using System.Diagnostics;
using System.Net.Http;
using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Network;

public sealed class SpeedTestService : ISpeedTestService
{
    private readonly HttpClient _client;
    private readonly MonitoringOptions _options;
    private readonly ISpeedTestCliRunner _cliRunner;
    private const string DefaultTestUrl = "https://speed.hetzner.de/100MB.bin"; // fallback

    public SpeedTestService(HttpClient client, MonitoringOptions options, ISpeedTestCliRunner? cliRunner = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _cliRunner = cliRunner ?? new SpeedTestCliRunner();
    }

    public async Task<SpeedTestResult> MeasureAsync(CancellationToken cancellationToken)
    {
        var startTime = DateTimeOffset.UtcNow;
        var sw = Stopwatch.StartNew();
        try
        {
            // Try Ookla Speedtest CLI first
            try
            {
                var timeout = TimeSpan.FromSeconds(Math.Max(1, _options.SpeedTestTimeoutSeconds));
                // try common Ookla args that produce JSON
                var args = "--format=json";
                CliResult cliResult = await _cliRunner.RunAsync("speedtest", args, timeout, cancellationToken);
                // parse JSON from stdout
                if (!string.IsNullOrWhiteSpace(cliResult.StdOut))
                {
                    var parsed = ParseOoklaJson(cliResult.StdOut, cliResult.ExitCode, cliResult.StdErr, startTime, sw.Elapsed.TotalMilliseconds, cliResult);
                    return parsed;
                }
            }
            catch (FileNotFoundException)
            {
                // CLI not found - fall through to other options
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                // CLI failed - record fallback below
                sw.Stop();
                // continue to fallback to HTTP-based lightweight method
            }

            // Fallback: use previous lightweight HTTP approach
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(_options.SpeedTestTimeoutSeconds));

            // Measure download
            var request = new HttpRequestMessage(HttpMethod.Get, DefaultTestUrl);
            request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(0, 1_000_000 - 1);
            using var resp = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            resp.EnsureSuccessStatusCode();
            using var stream = await resp.Content.ReadAsStreamAsync(cts.Token);
            var buffer = new byte[8192];
            long total = 0;
            int read;
            var readSw = Stopwatch.StartNew();
            while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, cts.Token)) > 0)
            {
                total += read;
                if (total >= 512_000) break;
            }
            readSw.Stop();
            var elapsed = readSw.Elapsed.TotalSeconds;
            var downloadMbps = elapsed > 0 ? (total * 8d / 1_000_000d) / elapsed : 0;

            double uploadMbps = 0;
            try
            {
                var payload = new byte[256 * 1024];
                new Random(0).NextBytes(payload);
                var uSw = Stopwatch.StartNew();
                using var upResp = await _client.PostAsync("https://httpbin.org/post", new ByteArrayContent(payload), cts.Token);
                upResp.EnsureSuccessStatusCode();
                uSw.Stop();
                uploadMbps = uSw.Elapsed.TotalSeconds > 0 ? (payload.Length * 8d / 1_000_000d) / uSw.Elapsed.TotalSeconds : 0;
            }
            catch
            {
                uploadMbps = 0;
            }

            sw.Stop();
            var duration = sw.Elapsed.TotalMilliseconds;
            var summary = $"(fallback) DL {downloadMbps:F2} Mbps · UL {uploadMbps:F2} Mbps";
            return new SpeedTestResult(true, summary, downloadMbps, uploadMbps, null, null, null, "fallback", DefaultTestUrl, startTime, duration, JsonSerializer.Serialize(new { totalBytes = total }), "Fallback implementation");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new SpeedTestResult(false, "Timeout", 0, 0, null, null, null, "", "", startTime, sw.Elapsed.TotalMilliseconds, null, "Timeout");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new SpeedTestResult(false, ex.Message, 0, 0, null, null, null, "", "", startTime, sw.Elapsed.TotalMilliseconds, null, ex.Message);
        }
    }

    private SpeedTestResult ParseOoklaJson(string json, int exitCode, string stderr, DateTimeOffset timestamp, double durationMs, CliResult cliResult)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            double downloadMbps = 0;
            double uploadMbps = 0;
            double? latency = null;
            double? jitter = null;
            double? packetLoss = null;
            string? serverName = null;
            string? serverId = null;
            string? serverLocation = null;
            string? isp = null;
            string? externalIp = null;

            if (root.TryGetProperty("download", out var dl) && dl.TryGetProperty("bandwidth", out var bw))
            {
                // bandwidth is in bits/s in many CLIs
                downloadMbps = bw.GetDouble() / 1_000_000.0;
            }
            if (root.TryGetProperty("upload", out var ul) && ul.TryGetProperty("bandwidth", out var ubw))
            {
                uploadMbps = ubw.GetDouble() / 1_000_000.0;
            }
            if (root.TryGetProperty("ping", out var ping))
            {
                if (ping.TryGetProperty("latency", out var l)) latency = l.GetDouble();
                if (ping.TryGetProperty("jitter", out var j)) jitter = j.GetDouble();
            }
            if (root.TryGetProperty("packetLoss", out var pl)) packetLoss = pl.GetDouble();
            if (root.TryGetProperty("server", out var server))
            {
                if (server.TryGetProperty("id", out var sid)) serverId = sid.GetString();
                if (server.TryGetProperty("name", out var sname)) serverName = sname.GetString();
                if (server.TryGetProperty("location", out var sloc)) serverLocation = sloc.GetString();
            }
            if (root.TryGetProperty("client", out var client))
            {
                if (client.TryGetProperty("ip", out var cip)) externalIp = cip.GetString();
                if (client.TryGetProperty("isp", out var cisp)) isp = cisp.GetString();
            }

            var summary = $"DL {downloadMbps:F2} Mbps · UL {uploadMbps:F2} Mbps";
            var raw = json + "\nSTDERR:\n" + stderr;
            return new SpeedTestResult(exitCode == 0, summary, downloadMbps, uploadMbps, latency, jitter, packetLoss, serverName ?? string.Empty, serverLocation ?? string.Empty, timestamp, durationMs, raw, cliResult.Executable + " " + cliResult.Arguments);
        }
        catch (Exception ex)
        {
            return new SpeedTestResult(false, ex.Message, 0, 0, null, null, null, string.Empty, string.Empty, timestamp, durationMs, json + "\nERR:" + ex.Message, ex.Message);
        }
    }
}
