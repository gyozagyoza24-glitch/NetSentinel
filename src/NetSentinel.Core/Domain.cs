using System.Text.Json;

namespace NetSentinel.Core;

public enum ProbeKind { Icmp, Tcp, Http, Dns, PublicIp, TraceRoute, Interface, WindowsEvent, NetworkState, Arp, RouteTable, Dhcp, IPv6, Snmp, SpeedTest, PacketCapture, LiveboxApi, Other }
public enum ProbeStatus { Success, Timeout, Failed, Cancelled }
public enum ProbeHealth { Unknown, Healthy, Degraded, Unhealthy }
[Flags]
public enum ProbeCapability { None = 0, Icmp = 1, Tcp = 2, Http = 4, Dns = 8, PublicIp = 16, TraceRoute = 32, Arp = 64, RouteTable = 128, WindowsEvent = 256, Wifi = 512, Dhcp = 1024, IPv6 = 2048, Snmp = 4096, SpeedTest = 8192, PacketCapture = 16384, LiveboxApi = 32768, Other = 65536 }
public enum IncidentKind { AdapterDisconnect, NetworkChange, PublicIpChange, ConfigurationChange, WindowsEvent, TraceRoute, Other, GatewayUnreachable, InternetUnreachable, DnsFailure, TcpFailure, HttpFailure, PacketLossBurst, SleepResume }
public enum IncidentTrigger { InternetLost, InternetRestored, PacketLossThreshold, LatencyThreshold, JitterThreshold, PublicIpChanged, GatewayChanged, DnsServersChanged, DhcpRenewal, DhcpExpiration, InterfaceDisconnected, InterfaceConnected, NetworkProfileChanged, RoutingTableChanged, WifiRoaming, SsidChanged, BssidChanged, WindowsNetworkEvent, ManualCapture }
public enum EvidenceCategory { Probe, Interface, Wifi, PublicIp, TraceRoute, SpeedTest, WindowsEvent, NetworkState, Configuration, System, Other }

public sealed record ProbeTarget(ProbeKind Kind, string Name, string Host, int? Port = null, string? Path = null, bool IsGateway = false);
public sealed record ProbeResult(ProbeTarget Target, DateTimeOffset At, ProbeStatus Status, double? LatencyMs, string? Detail = null, string? Value = null, string? RawOutput = null, string? Error = null, string? Environment = null, string? Category = null, string? Description = null, string? StructuredDataJson = null, IReadOnlyDictionary<string, string>? Metadata = null, double? ExecutionTimeMs = null)
{
    public bool IsSuccess => Status == ProbeStatus.Success;
    public string ProbeName => Description ?? Target.Name;
    public string ProbeCategory => Category ?? Target.Kind.ToString();
    public string ProbeDescription => Description ?? Target.Name;
}
public interface IProbe
{
    Guid Id { get; }
    string Name { get; }
    string Category { get; }
    string Description { get; }
    TimeSpan ExecutionInterval { get; }
    int Priority { get; }
    ProbeCapability Capabilities { get; }
    ProbeHealth Health { get; }
    Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken);
}
public sealed record CollectorMetadata(string CollectorVersion, string OperatingSystem, string HostName, string ProcessPath, string? ConfigurationSnapshot = null);
public sealed record InterfaceSnapshot(DateTimeOffset At, string Id, string Name, string Status, long BytesSent, long BytesReceived, long ErrorsSent, long ErrorsReceived, long SpeedBitsPerSecond, string? Gateway, string? PhysicalAddress, int? Mtu, bool? DhcpEnabled, DateTimeOffset? DhcpLeaseExpires, IReadOnlyList<string> Ipv4Addresses, IReadOnlyList<string> Ipv6Addresses, IReadOnlyList<string> DnsServers, int? WifiSignalPercent = null, string? WifiSsid = null, string? WifiBssid = null, string? WifiChannel = null, string? WifiAuthentication = null, string? WifiRadioType = null, bool? WifiRoaming = null);
public sealed record NetworkSample(DateTimeOffset At, IReadOnlyList<ProbeResult> Results, IReadOnlyList<InterfaceSnapshot> Interfaces, string? PublicIp, CollectorMetadata Metadata)
{
    public IEnumerable<ProbeResult> Failures => Results.Where(x => !x.IsSuccess);
}
public sealed record Evidence(Guid Id, DateTimeOffset UtcAt, DateTimeOffset LocalAt, EvidenceCategory Category, string Source, string Description, string? ProbeName, string? Target, double? DurationMs, string? Status, string? RawOutput, string? StructuredDataJson, string? Error, string CollectorVersion, string OperatingSystem, string HostName, string ProcessPath, string? InterfaceId, string? InterfaceName, IReadOnlyDictionary<string, string>? Metadata, Guid SessionId, Guid CorrelationId, Guid? IncidentId = null)
{
    public static Evidence FromProbeResult(ProbeResult result, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string?>
        {
            ["ProbeKind"] = result.Target.Kind.ToString(),
            ["IsGateway"] = result.Target.IsGateway.ToString(),
            ["Host"] = result.Target.Host,
            ["Port"] = result.Target.Port?.ToString(),
            ["Path"] = result.Target.Path
        }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!);
        if (result.Metadata is not null)
        {
            foreach (var pair in result.Metadata)
                metadata[pair.Key] = pair.Value;
        }
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.Probe,
            result.Target.Name,
            result.ProbeDescription,
            result.Target.Name,
            result.Target.Host,
            result.ExecutionTimeMs,
            result.Status.ToString(),
            result.RawOutput,
            result.StructuredDataJson,
            result.Error,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromInterfaceSnapshot(InterfaceSnapshot snapshot, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string?>
        {
            ["PhysicalAddress"] = snapshot.PhysicalAddress,
            ["Mtu"] = snapshot.Mtu?.ToString(),
            ["DhcpEnabled"] = snapshot.DhcpEnabled?.ToString(),
            ["DhcpLeaseExpires"] = snapshot.DhcpLeaseExpires?.ToString("O"),
            ["Ipv4Addresses"] = string.Join(',', snapshot.Ipv4Addresses),
            ["Ipv6Addresses"] = string.Join(',', snapshot.Ipv6Addresses),
            ["Gateway"] = snapshot.Gateway,
            ["DnsServers"] = string.Join(',', snapshot.DnsServers),
            ["WifiSignalPercent"] = snapshot.WifiSignalPercent?.ToString(),
            ["WifiSsid"] = snapshot.WifiSsid,
            ["WifiBssid"] = snapshot.WifiBssid,
            ["WifiChannel"] = snapshot.WifiChannel,
            ["WifiAuthentication"] = snapshot.WifiAuthentication,
            ["WifiRadioType"] = snapshot.WifiRadioType,
            ["WifiRoaming"] = snapshot.WifiRoaming?.ToString()
        }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!);
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            snapshot.WifiSsid is not null ? EvidenceCategory.Wifi : EvidenceCategory.Interface,
            "NetworkSnapshotProvider",
            snapshot.Status,
            snapshot.Name,
            snapshot.Id,
            null,
            snapshot.Status,
            null,
            JsonSerializer.Serialize(metadata),
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            snapshot.Id,
            snapshot.Name,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromSystemInfo(CollectorMetadata metadata, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var structured = JsonSerializer.Serialize(new
        {
            metadata.CollectorVersion,
            metadata.OperatingSystem,
            metadata.HostName,
            metadata.ProcessPath,
            metadata.ConfigurationSnapshot
        });
        var meta = new Dictionary<string, string?>
        {
            ["CollectorVersion"] = metadata.CollectorVersion,
            ["OperatingSystem"] = metadata.OperatingSystem,
            ["HostName"] = metadata.HostName,
            ["ProcessPath"] = metadata.ProcessPath,
            ["ConfigurationSnapshot"] = metadata.ConfigurationSnapshot
        }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!);
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.System,
            "CollectorMetadata",
            "System information snapshot",
            null,
            null,
            null,
            "Collected",
            null,
            structured,
            null,
            metadata.CollectorVersion,
            metadata.OperatingSystem,
            metadata.HostName,
            metadata.ProcessPath,
            null,
            null,
            meta,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromPublicIp(string ipAddress, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string> { ["PublicIp"] = ipAddress };
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.PublicIp,
            "PublicIpProvider",
            ipAddress,
            "Public IP",
            ipAddress,
            null,
            "Collected",
            null,
            JsonSerializer.Serialize(metadata),
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromTraceRoute(TraceRouteResult route, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string> { ["Success"] = route.Success.ToString() };
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.TraceRoute,
            "TraceRouteService",
            route.Summary,
            "TraceRoute",
            null,
            null,
            route.Success ? "Success" : "Failure",
            route.Summary,
            JsonSerializer.Serialize(route),
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromPathPing(PathPingResult result, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string>
        {
            ["Success"] = result.Success.ToString(),
            ["Summary"] = result.Summary
        };
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.TraceRoute,
            "PathPingService",
            result.Summary,
            "PathPing",
            null,
            null,
            result.Success ? "Success" : "Failure",
            result.Summary,
            JsonSerializer.Serialize(result),
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromSpeedTestResult(SpeedTestResult result, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string?>
        {
            ["DownloadMbps"] = result.DownloadMbps.ToString("F2"),
            ["UploadMbps"] = result.UploadMbps.ToString("F2"),
            ["LatencyMs"] = result.LatencyMs?.ToString("F2"),
            ["JitterMs"] = result.JitterMs?.ToString("F2"),
            ["PacketLossPercent"] = result.PacketLossPercent?.ToString("F2"),
            ["ServerName"] = result.ServerName,
            ["ServerLocation"] = result.ServerLocation
        }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!);

        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.SpeedTest,
            "SpeedTestService",
            result.Summary,
            "SpeedTest",
            null,
            result.DurationMs,
            result.Success ? "Success" : "Failure",
            result.RawOutput,
            JsonSerializer.Serialize(result),
            result.Error,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromCommandResult(CommandResult command, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string>
        {
            ["Command"] = command.Command,
            ["Arguments"] = command.Arguments,
            ["ExitCode"] = command.ExitCode.ToString()
        };
        if (!string.IsNullOrWhiteSpace(command.Error)) metadata["Error"] = command.Error;
        return new(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.Configuration,
            "CommandCapture",
            string.IsNullOrWhiteSpace(command.Arguments) ? command.Command : command.Arguments,
            command.Command,
            command.Arguments,
            command.DurationMs,
            command.ExitCode == 0 ? "Success" : "Failed",
            command.Output,
            JsonSerializer.Serialize(command),
            string.IsNullOrWhiteSpace(command.Error) ? null : command.Error,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromWindowsEvent(WindowsNetworkEvent evt, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string> { ["ProviderName"] = evt.Provider };
        return new Evidence(
            Guid.NewGuid(),
            evt.At,
            evt.At.ToLocalTime(),
            EvidenceCategory.WindowsEvent,
            evt.Provider,
            evt.Description,
            null,
            null,
            null,
            evt.Description,
            JsonSerializer.Serialize(evt),
            null,
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }

    public static Evidence FromNetworkState(WindowsNetworkState state, EvidenceCollectionContext context, Guid? incidentId = null)
    {
        var metadata = new Dictionary<string, string?> { ["DefaultRoute"] = state.DefaultRoute, ["GatewayArp"] = state.GatewayArp }.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!);
        return new Evidence(
            Guid.NewGuid(),
            context.UtcAt,
            context.LocalAt,
            EvidenceCategory.NetworkState,
            "NetworkStateReader",
            "Network state captured",
            "NetworkState",
            null,
            null,
            null,
            JsonSerializer.Serialize(metadata),
            null,
            null,
            context.Metadata.CollectorVersion,
            context.Metadata.OperatingSystem,
            context.Metadata.HostName,
            context.Metadata.ProcessPath,
            null,
            null,
            metadata,
            context.SessionId,
            context.CorrelationId,
            incidentId);
    }
}
public sealed record IncidentTimelineEntry(Guid Id, DateTimeOffset Timestamp, string Description, string Collector, double DurationMs, int Sequence);
public sealed record IncidentBundle(Guid Id, Guid SessionId, DateTimeOffset CreatedAt, IReadOnlyList<IncidentTrigger> Triggers, IReadOnlyList<IncidentTimelineEntry> Timeline, TimeSpan Duration, IReadOnlyList<Evidence> Evidence, string? Description = null);
public sealed record Incident(Guid Id, IncidentKind Kind, DateTimeOffset StartedAt, DateTimeOffset? EndedAt, IReadOnlyList<Evidence> Evidence)
{
    public TimeSpan? Duration => EndedAt - StartedAt;
    public bool IsOpen => EndedAt is null;
}
public sealed record EvidenceCollectionContext(Guid SessionId, Guid CorrelationId, CollectorMetadata Metadata, DateTimeOffset UtcAt, DateTimeOffset LocalAt);
public interface IEvidenceCollector { Task<IReadOnlyList<Evidence>> CollectAsync(EvidenceCollectionContext context, CancellationToken cancellationToken); }
public interface IEvidenceRepository { Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken cancellationToken); Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken); }
public interface IProbeExecutor { Task<ProbeResult> ExecuteAsync(ProbeTarget target, CancellationToken cancellationToken); }
public interface IPublicIpProvider { Task<string?> GetAsync(CancellationToken cancellationToken); }
public interface ITraceRouteService { Task<TraceRouteResult> CaptureAsync(string destination, CancellationToken cancellationToken); }
public interface ISpeedTestService { Task<SpeedTestResult> MeasureAsync(CancellationToken cancellationToken); }
public sealed record ProbeStatistics(int Count, int Successes, double? AverageMs, double? MinMs, double? MaxMs, double? MedianMs, double? P95Ms, double? P99Ms, double? JitterMs)
{
    public double SuccessRate => Count == 0 ? 0 : (double)Successes / Count;
}
public sealed class MonitoringOptions
{
    public int IntervalSeconds { get; set; } = 1;
    public int TimeoutMilliseconds { get; set; } = 1500;
    public int PublicIpEveryCycles { get; set; } = 60;
    public bool StartWithWindows { get; set; }
    public bool StartMinimized { get; set; }
    public int RetentionDays { get; set; } = 90;
    public int IncidentGroupingSeconds { get; set; } = 120;
    public double PacketLossThresholdPercent { get; set; } = 30;
    public double LatencyThresholdMs { get; set; } = 250;
    public double JitterThresholdMs { get; set; } = 80;
    public bool EnableManualSpeedTest { get; set; } = true;
    public bool EnableIncidentSpeedTest { get; set; } = true;
    public int IncidentDelaySeconds { get; set; } = 30;
    public int SpeedTestTimeoutSeconds { get; set; } = 120;
    public int CaptureCommandTimeoutMilliseconds { get; set; } = 15000;
    public bool PathPingEnabled { get; set; } = true;
    public bool StartCaptureOnManualRequest { get; set; } = true;
    public string BackupDirectory { get; set; } = string.Empty;
    public static MonitoringOptions Default => new();
}

public interface INetworkSnapshotProvider { Task<IReadOnlyList<InterfaceSnapshot>> CaptureAsync(CancellationToken cancellationToken); }
public interface ISampleRepository { Task InitializeAsync(CancellationToken cancellationToken); Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken cancellationToken); Task SaveSampleAsync(NetworkSample sample, CancellationToken cancellationToken); Task SaveIncidentAsync(Incident incident, CancellationToken cancellationToken); Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken cancellationToken); Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken); Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken); Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken); }
public interface IReportGenerator { Task<string> GenerateAsync(DateTimeOffset from, DateTimeOffset to, ReportFormat format, string outputDirectory, CancellationToken cancellationToken); }
public interface IIncidentCaptureService
{
    event EventHandler<IncidentBundle>? IncidentBundleCaptured;
    Task<Guid?> RequestManualCaptureAsync(CancellationToken cancellationToken);
    Task<Guid?> ProcessSampleAsync(NetworkSample sample, CancellationToken cancellationToken);
    Task<IncidentBundle?> FlushAsync(CancellationToken cancellationToken);
}
public sealed record TraceRouteResult(bool Success, string Summary, IReadOnlyList<TraceRouteHop>? Hops = null, string? RawOutput = null);
public sealed record TraceRouteHop(int Hop, string? IpAddress, string? HostName, double? Rtt1Ms, double? Rtt2Ms, double? Rtt3Ms, bool Timeout, bool Unresolved);
public sealed record SpeedTestResult(bool Success, string Summary, double DownloadMbps, double UploadMbps, double? LatencyMs, double? JitterMs, double? PacketLossPercent, string ServerName, string ServerLocation, DateTimeOffset Timestamp, double DurationMs, string? RawOutput = null, string? Error = null);
public sealed record PathPingResult(bool Success, string Summary, IReadOnlyList<PathPingHop>? Hops = null, string? RawOutput = null);
public sealed record PathPingHop(int Hop, double? LossPercent, double? AvgLatencyMs, string? Address, string? HostName);
public sealed record CommandResult(string Command, string Arguments, string Output, string Error, int ExitCode, double DurationMs);
public sealed record WindowsNetworkEvent(DateTimeOffset At, int Id, string Provider, string Description);
public interface IWindowsNetworkEventReader { Task<IReadOnlyList<WindowsNetworkEvent>> GetSinceAsync(DateTimeOffset from, IReadOnlyList<string> logNames, CancellationToken cancellationToken); }
public interface IPathPingService { Task<PathPingResult> CaptureAsync(string destination, CancellationToken cancellationToken); }
public sealed record WindowsNetworkState(string? DefaultRoute, string? GatewayArp, string RouteTable, string ArpTable);
public interface IWindowsNetworkStateReader { Task<WindowsNetworkState> CaptureAsync(string? gateway, CancellationToken cancellationToken); }
public interface ISettingsService : IDisposable { MonitoringOptions Current { get; } event EventHandler<MonitoringOptions>? Changed; Task SaveAsync(MonitoringOptions options, CancellationToken cancellationToken); }
public interface IStartupRegistrationService { bool IsEnabled { get; } void SetEnabled(bool enabled); }
public interface IAppLogger { Task WriteAsync(string level, string message, Exception? exception, CancellationToken cancellationToken); }
public enum ReportFormat { Html, Csv, Json, Markdown }
