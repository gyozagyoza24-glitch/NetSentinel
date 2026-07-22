using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using NetSentinel.Core;

namespace NetSentinel.Network;

public sealed class DefaultProbeExecutor(HttpClient httpClient, MonitoringOptions options) : NetSentinel.Core.IProbeExecutor
{
    public async Task<ProbeResult> ExecuteAsync(ProbeTarget target, CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow; var start = Stopwatch.GetTimestamp();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(options.TimeoutMilliseconds); string? value;
            switch (target.Kind)
            {
                case ProbeKind.Icmp:
                    using (var ping = new Ping()) { var reply = await ping.SendPingAsync(target.Host, options.TimeoutMilliseconds); if (reply.Status != IPStatus.Success) return new(target, at, reply.Status == IPStatus.TimedOut ? ProbeStatus.Timeout : ProbeStatus.Failed, null, reply.Status.ToString()); value = reply.Address.ToString(); }
                    break;
                case ProbeKind.Tcp:
                    using (var client = new TcpClient()) { await client.ConnectAsync(target.Host, target.Port ?? 443, timeout.Token); value = client.Client.RemoteEndPoint?.ToString(); }
                    break;
                case ProbeKind.Http:
                    using (var request = new HttpRequestMessage(HttpMethod.Head, new UriBuilder("https", target.Host, target.Port ?? -1, target.Path ?? "/").Uri)) using (var response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)) { value = ((int)response.StatusCode).ToString(); if (!response.IsSuccessStatusCode) return new(target, at, ProbeStatus.Failed, Stopwatch.GetElapsedTime(start).TotalMilliseconds, $"HTTP {value}", value); }
                    break;
                default:
                    var addresses = await Dns.GetHostAddressesAsync(target.Host, timeout.Token); value = string.Join(',', addresses.Select(x => x.ToString())); if (addresses.Length == 0) return new(target, at, ProbeStatus.Failed, null, "No records");
                    break;
            }
            return new(target, at, ProbeStatus.Success, Stopwatch.GetElapsedTime(start).TotalMilliseconds, null, value);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return new(target, at, ProbeStatus.Timeout, null, "Timeout"); }
        catch (OperationCanceledException) { return new(target, at, ProbeStatus.Cancelled, null, "Cancelled"); }
        catch (Exception ex) when (ex is SocketException or HttpRequestException or PingException) { return new(target, at, ProbeStatus.Failed, null, ex.Message); }
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class WindowsNetworkSnapshotProvider : INetworkSnapshotProvider
{
    private IReadOnlyDictionary<string, WifiInfo> _wifi = new Dictionary<string, WifiInfo>(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _nextWifiRefresh = DateTimeOffset.MinValue;
    public async Task<IReadOnlyList<InterfaceSnapshot>> CaptureAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested(); var at = DateTimeOffset.UtcNow;
        if (at >= _nextWifiRefresh) { _wifi = await ReadWifiAsync(cancellationToken); _nextWifiRefresh = at.AddSeconds(10); }
        IReadOnlyList<InterfaceSnapshot> result = NetworkInterface.GetAllNetworkInterfaces().Select(n =>
        {
            var p = n.GetIPProperties();
            var s = n.GetIPStatistics();
            _wifi.TryGetValue(n.Name, out var wifi);
            var ipv4 = p.UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork).Select(x => x.Address.ToString()).ToArray();
            var ipv6 = p.UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetworkV6).Select(x => x.Address.ToString()).ToArray();
            var gateway = p.GatewayAddresses.Select(x => x.Address).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork)?.ToString();
            var dnsServers = p.DnsAddresses.Select(x => x.ToString()).ToArray();
            var mtu = p.GetIPv4Properties()?.Mtu ?? p.GetIPv6Properties()?.Mtu;
            var dhcpEnabled = p.GetIPv4Properties()?.IsDhcpEnabled ?? false;
            return new InterfaceSnapshot(
                at,
                n.Id,
                n.Name,
                n.OperationalStatus.ToString(),
                s.BytesSent,
                s.BytesReceived,
                s.OutgoingPacketsWithErrors,
                s.IncomingPacketsWithErrors,
                n.Speed,
                gateway,
                n.GetPhysicalAddress().ToString(),
                mtu,
                dhcpEnabled,
                null,
                ipv4,
                ipv6,
                dnsServers,
                wifi?.SignalPercent,
                wifi?.Ssid,
                wifi?.Bssid,
                wifi?.Channel,
                wifi?.Authentication,
                wifi?.RadioType,
                wifi?.Roaming);
        }).ToArray();
        return result;
    }
    private static async Task<IReadOnlyDictionary<string, WifiInfo>> ReadWifiAsync(CancellationToken cancellationToken)
    {
        try
        {
            var start = new ProcessStartInfo("netsh", "wlan show interfaces") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(start); if (process is null) return new Dictionary<string, WifiInfo>();
            var outputTask = process.StandardOutput.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } } catch { }
                throw;
            }
            var output = await outputTask;
            var name = MatchValue(output, "(?:Name|Nom)");
            var ssid = MatchValue(output, "SSID");
            var bssid = MatchValue(output, "BSSID");
            var signal = MatchValue(output, "(?:Signal|Signal strength)");
            var channel = MatchValue(output, "Channel");
            var authentication = MatchValue(output, "Authentication");
            var radioType = MatchValue(output, "Radio type");
            var roaming = MatchValue(output, "Roaming");
            var percent = int.TryParse(Regex.Match(signal ?? string.Empty, "\\d+").Value, out var parsed) ? parsed : (int?)null;
            return string.IsNullOrWhiteSpace(name)
                ? new Dictionary<string, WifiInfo>()
                : new Dictionary<string, WifiInfo>(StringComparer.OrdinalIgnoreCase) { [name] = new(percent, ssid, bssid, channel, authentication, radioType, roaming == "Yes" || roaming == "Oui") };
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or OperationCanceledException) { return new Dictionary<string, WifiInfo>(); }
    }
    private static string? MatchValue(string text, string key) { var match = Regex.Match(text, $"(?im)^\\s*{key}\\s*:\\s*(.+)$"); return match.Success ? match.Groups[1].Value.Trim() : null; }
    private sealed record WifiInfo(int? SignalPercent, string? Ssid, string? Bssid, string? Channel, string? Authentication, string? RadioType, bool? Roaming);
}
public sealed class WindowsNetworkEventReader : IWindowsNetworkEventReader
{
    public async Task<IReadOnlyList<WindowsNetworkEvent>> GetSinceAsync(DateTimeOffset from, IReadOnlyList<string> logNames, CancellationToken cancellationToken)
    {
        try
        {
            var start = from.LocalDateTime.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
            var logs = string.Join(",", logNames.Select(log => "'" + log + "'"));
            var command = $"$ErrorActionPreference='Stop'; Get-WinEvent -FilterHashtable @{{LogName=@({logs}); StartTime=[datetime]'" + start + "'}} | Select-Object -First 200 TimeCreated,Id,ProviderName,Message | ConvertTo-Json -Compress";
            var info = new ProcessStartInfo("powershell", "-NoProfile -NonInteractive -Command \"" + command + "\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(info);
            if (process is null)
                return Array.Empty<WindowsNetworkEvent>();

            var outputTask = process.StandardOutput.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } } catch { }
                throw;
            }
            var output = await outputTask;
            if (string.IsNullOrWhiteSpace(output) || process.ExitCode != 0)
                return Array.Empty<WindowsNetworkEvent>();

            using var json = JsonDocument.Parse(output);
            IEnumerable<JsonElement> rows = json.RootElement.ValueKind == JsonValueKind.Array
                ? json.RootElement.EnumerateArray()
                : new[] { json.RootElement };

            return rows.Select(row => new WindowsNetworkEvent(
                row.TryGetProperty("TimeCreated", out var time) && DateTimeOffset.TryParse(time.GetString(), out var parsed) ? parsed : DateTimeOffset.UtcNow,
                row.TryGetProperty("Id", out var id) ? id.GetInt32() : 0,
                row.TryGetProperty("ProviderName", out var provider) ? provider.GetString() ?? "Windows" : "Windows",
                row.TryGetProperty("Message", out var message) ? Compact(message.GetString()) : "Evenement reseau Windows"))
                .ToArray();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or JsonException or OperationCanceledException)
        {
            return Array.Empty<WindowsNetworkEvent>();
        }
    }

    private static string Compact(string? value) => string.Join(" ", (value ?? string.Empty).Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(2));
}
public sealed class WindowsNetworkStateReader : IWindowsNetworkStateReader
{
    public async Task<WindowsNetworkState> CaptureAsync(string? gateway, CancellationToken cancellationToken)
    {
        var routes = await RunAsync("route", "print -4", cancellationToken);
        var defaultRoute = routes.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries)
            .Select(x => Regex.Replace(x.Trim(), "\\s+", " "))
            .FirstOrDefault(x => Regex.IsMatch(x, "^0\\.0\\.0\\.0 0\\.0\\.0\\.0 "));
        var arp = string.IsNullOrWhiteSpace(gateway) ? string.Empty : await RunAsync("arp", "-a " + gateway, cancellationToken);
        var arpLine = arp.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries)
            .Select(x => Regex.Replace(x.Trim(), "\\s+", " "))
            .FirstOrDefault(x => x.Contains(gateway!, StringComparison.OrdinalIgnoreCase));
        return new WindowsNetworkState(defaultRoute, arpLine, routes, arp);
    }
    private static async Task<string> RunAsync(string fileName, string arguments, CancellationToken cancellationToken)
    {
        try
        {
            var info = new ProcessStartInfo(fileName, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(info); if (process is null) return string.Empty;
            var outputTask = process.StandardOutput.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } } catch { }
                throw;
            }
            return process.ExitCode == 0 ? await outputTask : string.Empty;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or OperationCanceledException) { return string.Empty; }
    }
}
public sealed class PublicIpProvider(HttpClient client) : NetSentinel.Core.IPublicIpProvider { public async Task<string?> GetAsync(CancellationToken cancellationToken) { try { return (await client.GetStringAsync("https://api.ipify.org", cancellationToken)).Trim(); } catch (HttpRequestException) { return null; } } }
public sealed class WindowsTraceRouteService : NetSentinel.Core.ITraceRouteService
{
    private static readonly Regex HopLineRegex = new(@"^\s*(\d+)\s+(.*)$", RegexOptions.Compiled);
    private static readonly Regex RttTokenRegex = new(@"^(\*|<\s*\d+\s*(?:ms)?|\d+\s*(?:ms)?)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex BracketAddressRegex = new(@"^(?<host>.+?)\s*\[(?<ip>[\d\.]+)\]$", RegexOptions.Compiled);
    private static readonly Regex UnresolvedHostRegex = new(@"(Request timed out|Timed out|Unable to resolve|Impossible de trouver|non résolu|non trouvé|Unknown host|Nom introuvable|no such host|hôte introuvable|non esiste|unable to resolve|could not resolve|temporisation)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public async Task<TraceRouteResult> CaptureAsync(string destination, CancellationToken cancellationToken)
    {
        try
        {
            var start = new ProcessStartInfo("tracert", $"-h 8 -w 700 {destination}") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(start);
            if (process is null)
                return new(false, "Impossible de lancer tracert.");

            var outputTask = process.StandardOutput.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } } catch { }
                throw;
            }
            var output = await outputTask;
            return ParseTraceRouteOutput(output);
        }
        catch (OperationCanceledException)
        {
            return new(false, "Trace réseau annulée.");
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            return new(false, $"Trace réseau indisponible : {ex.Message}");
        }
    }

    private static readonly Regex HopDetailRegex = new(@"^(?<rtt1>(?:\*|<\s*\d+\s*ms|\d+\s*ms))\s+(?<rtt2>(?:\*|<\s*\d+\s*ms|\d+\s*ms))\s+(?<rtt3>(?:\*|<\s*\d+\s*ms|\d+\s*ms))\s+(?<target>.+)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static TraceRouteResult ParseTraceRouteOutput(string output)
    {
        var rawOutput = output ?? string.Empty;
        var hops = new List<TraceRouteHop>();
        var lines = rawOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
        foreach (var line in lines)
        {
            var match = HopLineRegex.Match(line);
            if (!match.Success)
                continue;

            if (!int.TryParse(match.Groups[1].Value, out var hopNumber))
                continue;

            var remainder = match.Groups[2].Value.Trim();
            if (string.IsNullOrEmpty(remainder))
                continue;

            var detailMatch = HopDetailRegex.Match(remainder);
            string? hostName = null;
            string? ipAddress = null;
            bool timeout = false;
            bool unresolved = false;
            double? rtt1 = null;
            double? rtt2 = null;
            double? rtt3 = null;
            string targetText = remainder;

            if (detailMatch.Success)
            {
                rtt1 = ParseRttValue(detailMatch.Groups["rtt1"].Value);
                rtt2 = ParseRttValue(detailMatch.Groups["rtt2"].Value);
                rtt3 = ParseRttValue(detailMatch.Groups["rtt3"].Value);
                targetText = detailMatch.Groups["target"].Value.Trim();
            }
            else
            {
                var tokens = Regex.Split(remainder, "\\s+").Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
                var rtts = new List<string>();
                var index = 0;
                while (index < tokens.Length && rtts.Count < 3)
                {
                    var next = tokens[index];
                    if (index + 1 < tokens.Length && IsRttToken(next + " " + tokens[index + 1]))
                    {
                        rtts.Add(next + " " + tokens[index + 1]);
                        index += 2;
                        continue;
                    }

                    if (IsRttToken(next))
                    {
                        rtts.Add(next);
                        index++;
                        continue;
                    }

                    break;
                }

                while (rtts.Count < 3)
                    rtts.Add("*");

                rtt1 = ParseRttValue(rtts[0]);
                rtt2 = ParseRttValue(rtts[1]);
                rtt3 = ParseRttValue(rtts[2]);
                targetText = string.Join(' ', tokens.Skip(index)).Trim();
            }

            if (!string.IsNullOrEmpty(targetText))
            {
                var bracketMatch = BracketAddressRegex.Match(targetText);
                if (bracketMatch.Success)
                {
                    hostName = bracketMatch.Groups["host"].Value.Trim();
                    ipAddress = bracketMatch.Groups["ip"].Value.Trim();
                }
                else if (IPAddress.TryParse(targetText.TrimEnd('.', ' '), out var parsedIp))
                {
                    ipAddress = parsedIp.ToString();
                }
                else
                {
                    var parts = targetText.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 1 && IPAddress.TryParse(parts[^1].TrimEnd('.', ' '), out var parsedLastIp))
                    {
                        ipAddress = parsedLastIp.ToString();
                        hostName = string.Join(' ', parts.Take(parts.Length - 1));
                    }
                    else
                    {
                        hostName = targetText;
                    }
                }
            }

            timeout = (rtt1 is null && rtt2 is null && rtt3 is null) || UnresolvedHostRegex.IsMatch(targetText);
            unresolved = timeout || string.IsNullOrWhiteSpace(targetText);

            hops.Add(new TraceRouteHop(
                hopNumber,
                ipAddress,
                hostName,
                rtt1,
                rtt2,
                rtt3,
                timeout,
                unresolved));
        }

        var summary = hops.Count == 0
            ? "Trace réseau sans saut exploitable."
            : string.Join(" | ", hops.Select(h => $"{h.Hop}:{h.IpAddress ?? h.HostName ?? "?"} {h.Rtt1Ms?.ToString("F0") ?? "*"} {h.Rtt2Ms?.ToString("F0") ?? "*"} {h.Rtt3Ms?.ToString("F0") ?? "*"}"));

        return new TraceRouteResult(hops.Count > 0, summary, hops, rawOutput);
    }

    private static bool IsRttToken(string token)
    {
        return RttTokenRegex.IsMatch(token.Trim());
    }

    private static double? ParseRttValue(string? token)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Trim() == "*")
            return null;

        var normalized = token.Trim().Replace("ms", string.Empty, StringComparison.OrdinalIgnoreCase).Trim();
        if (normalized.StartsWith("<", StringComparison.Ordinal))
            normalized = normalized[1..].Trim();

        return int.TryParse(normalized, out var value) ? value : null;
    }
}
public static class DefaultTargets { public static IReadOnlyList<ProbeTarget> Create(string? gateway) => new ProbeTarget[] { new(ProbeKind.Icmp,"Passerelle",gateway ?? "192.168.1.1", IsGateway:true), new(ProbeKind.Icmp,"Ping Cloudflare","1.1.1.1"), new(ProbeKind.Icmp,"Ping Google","8.8.8.8"), new(ProbeKind.Icmp,"Ping Quad9","9.9.9.9"), new(ProbeKind.Tcp,"TCP Cloudflare","cloudflare.com",443), new(ProbeKind.Tcp,"TCP Google","google.com",443), new(ProbeKind.Tcp,"TCP Microsoft","microsoft.com",443), new(ProbeKind.Http,"HTTP Cloudflare","cloudflare.com",443), new(ProbeKind.Http,"HTTP Google","google.com",443), new(ProbeKind.Http,"HTTP Microsoft","microsoft.com",443), new(ProbeKind.Dns,"DNS Google","google.com"), new(ProbeKind.Dns,"DNS Cloudflare","cloudflare.com"), new(ProbeKind.Dns,"DNS Microsoft","microsoft.com"), new(ProbeKind.Dns,"DNS Orange","orange.be") }; }
