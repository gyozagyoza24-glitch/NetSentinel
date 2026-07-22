using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Network;

public sealed class TargetProbe : IProbe
{
    private readonly ProbeTarget _target;
    private readonly IProbeExecutor _executor;

    public TargetProbe(ProbeTarget target, IProbeExecutor executor, TimeSpan executionInterval, int priority = 1)
    {
        Id = Guid.NewGuid();
        _target = target;
        _executor = executor;
        ExecutionInterval = executionInterval;
        Priority = priority;
    }

    public Guid Id { get; }
    public string Name => _target.Name;
    public string Category => _target.Kind.ToString();
    public string Description => _target.Name;
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => MapCapability(_target.Kind);
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var result = await _executor.ExecuteAsync(_target, cancellationToken);
        Health = result.IsSuccess ? ProbeHealth.Healthy : ProbeHealth.Degraded;
        return result;
    }

    private static ProbeCapability MapCapability(ProbeKind kind) => kind switch
    {
        ProbeKind.Icmp => ProbeCapability.Icmp,
        ProbeKind.Tcp => ProbeCapability.Tcp,
        ProbeKind.Http => ProbeCapability.Http,
        ProbeKind.Dns => ProbeCapability.Dns,
        ProbeKind.PublicIp => ProbeCapability.PublicIp,
        ProbeKind.TraceRoute => ProbeCapability.TraceRoute,
        ProbeKind.Arp => ProbeCapability.Arp,
        ProbeKind.RouteTable => ProbeCapability.RouteTable,
        ProbeKind.WindowsEvent => ProbeCapability.WindowsEvent,
        ProbeKind.NetworkState => ProbeCapability.Other,
        ProbeKind.Dhcp => ProbeCapability.Dhcp,
        ProbeKind.IPv6 => ProbeCapability.IPv6,
        ProbeKind.Snmp => ProbeCapability.Snmp,
        ProbeKind.SpeedTest => ProbeCapability.SpeedTest,
        ProbeKind.PacketCapture => ProbeCapability.PacketCapture,
        ProbeKind.LiveboxApi => ProbeCapability.LiveboxApi,
        _ => ProbeCapability.Other,
    };
}

public sealed class PublicIpProbe : IProbe
{
    private readonly IPublicIpProvider _provider;
    private string? _lastIp;

    public PublicIpProbe(IPublicIpProvider provider, TimeSpan executionInterval, int priority = 2)
    {
        Id = Guid.NewGuid();
        _provider = provider;
        ExecutionInterval = executionInterval;
        Priority = priority;
    }

    public Guid Id { get; }
    public string Name => "Public IP";
    public string Category => ProbeKind.PublicIp.ToString();
    public string Description => "Public IP history";
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.PublicIp;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow;
        var ip = await _provider.GetAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(ip))
        {
            Health = ProbeHealth.Degraded;
            return new ProbeResult(new ProbeTarget(ProbeKind.PublicIp, Name, string.Empty), at, ProbeStatus.Failed, null, "Unable to retrieve public IP", null, null, "No public IP", null, Category, Description, null, null, null);
        }

        var metadata = new Dictionary<string, string>
        {
            ["PublicIp"] = ip,
            ["PublicIpChanged"] = (ip != _lastIp).ToString()
        };
        Health = ProbeHealth.Healthy;
        _lastIp = ip;
        return new ProbeResult(new ProbeTarget(ProbeKind.PublicIp, Name, ip), at, ProbeStatus.Success, null, "Public IP retrieved", ip, null, null, null, Category, Description, JsonSerializer.Serialize(new { ip }), metadata, null);
    }
}

public sealed class TraceRouteProbe : IProbe
{
    private readonly ITraceRouteService _service;
    private readonly string _destination;

    public TraceRouteProbe(ITraceRouteService service, string destination, TimeSpan executionInterval, int priority = 4)
    {
        Id = Guid.NewGuid();
        _service = service;
        _destination = destination;
        ExecutionInterval = executionInterval;
        Priority = priority;
    }

    public Guid Id { get; }
    public string Name => $"Traceroute {_destination}";
    public string Category => ProbeKind.TraceRoute.ToString();
    public string Description => "Traceroute history";
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.TraceRoute;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow;
        var result = await _service.CaptureAsync(_destination, cancellationToken);
        Health = result.Success ? ProbeHealth.Healthy : ProbeHealth.Degraded;
        var status = result.Success ? ProbeStatus.Success : ProbeStatus.Failed;
        return new ProbeResult(
            new ProbeTarget(ProbeKind.TraceRoute, Name, _destination),
            at,
            status,
            null,
            result.Summary,
            null,
            result.Summary,
            result.Success ? null : "Trace route failed",
            null,
            Category,
            Description,
            JsonSerializer.Serialize(result),
            new Dictionary<string, string>
            {
                ["Destination"] = _destination,
                ["Success"] = result.Success.ToString()
            },
            null);
    }
}

public sealed class NetworkStateProbe : IProbe
{
    private readonly IWindowsNetworkStateReader _reader;

    public NetworkStateProbe(IWindowsNetworkStateReader reader, TimeSpan executionInterval, int priority = 3)
    {
        Id = Guid.NewGuid();
        _reader = reader;
        ExecutionInterval = executionInterval;
        Priority = priority;
    }

    public Guid Id { get; }
    public string Name => "Network State";
    public string Category => ProbeKind.NetworkState.ToString();
    public string Description => "Routing and ARP snapshot";
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.RouteTable | ProbeCapability.Arp;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow;
        var state = await _reader.CaptureAsync(null, cancellationToken);
        Health = ProbeHealth.Healthy;
        var metadata = new Dictionary<string, string>();
        if (state.DefaultRoute is not null) metadata["DefaultRoute"] = state.DefaultRoute;
        if (state.GatewayArp is not null) metadata["GatewayArp"] = state.GatewayArp;
        if (state.RouteTable?.Length is int routeLength) metadata["RouteTableLength"] = routeLength.ToString();
        if (state.ArpTable?.Length is int arpLength) metadata["ArpTableLength"] = arpLength.ToString();
        return new ProbeResult(
            new ProbeTarget(ProbeKind.NetworkState, Name, string.Empty),
            at,
            ProbeStatus.Success,
            null,
            "Network state captured",
            null,
            state.RouteTable,
            null,
            null,
            Category,
            Description,
            JsonSerializer.Serialize(state),
            metadata,
            null);
    }
}

public sealed class WindowsEventProbe : IProbe
{
    private readonly IWindowsNetworkEventReader _reader;
    private readonly IReadOnlyList<string> _logNames;
    private DateTimeOffset _lastChecked;

    public WindowsEventProbe(IWindowsNetworkEventReader reader, IReadOnlyList<string> logNames, TimeSpan executionInterval, int priority = 5)
    {
        Id = Guid.NewGuid();
        _reader = reader;
        _logNames = logNames;
        ExecutionInterval = executionInterval;
        Priority = priority;
        _lastChecked = DateTimeOffset.UtcNow.AddMinutes(-5);
    }

    public Guid Id { get; }
    public string Name => "Windows Network Events";
    public string Category => ProbeKind.WindowsEvent.ToString();
    public string Description => "Windows network event logs";
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.WindowsEvent;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public async Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var from = _lastChecked;
        var at = DateTimeOffset.UtcNow;
        var events = await _reader.GetSinceAsync(from, _logNames, cancellationToken);
        _lastChecked = at;
        if (events.Count == 0)
        {
            Health = ProbeHealth.Healthy;
            return new ProbeResult(
                new ProbeTarget(ProbeKind.WindowsEvent, Name, string.Empty),
                at,
                ProbeStatus.Success,
                null,
                "No new events",
                null,
                null,
                null,
                null,
                Category,
                Description,
                null,
                new Dictionary<string, string>
                {
                    ["EventLogs"] = string.Join(',', _logNames),
                    ["EventCount"] = "0"
                },
                null);
        }

        Health = ProbeHealth.Healthy;
        var payload = JsonSerializer.Serialize(events);
        return new ProbeResult(
            new ProbeTarget(ProbeKind.WindowsEvent, Name, string.Empty),
            at,
            ProbeStatus.Success,
            null,
            $"{events.Count} events captured",
            events.Count.ToString(),
            null,
            null,
            null,
            Category,
            Description,
            payload,
            new Dictionary<string, string>
            {
                ["EventLogs"] = string.Join(',', _logNames),
                ["EventCount"] = events.Count.ToString()
            },
            null);
    }
}

public sealed class SystemInfoProbe : IProbe
{
    private readonly string _description;

    public SystemInfoProbe(TimeSpan executionInterval, int priority = 10)
    {
        Id = Guid.NewGuid();
        ExecutionInterval = executionInterval;
        Priority = priority;
        _description = "System and collector metadata";
    }

    public Guid Id { get; }
    public string Name => "System Info";
    public string Category => ProbeKind.Other.ToString();
    public string Description => _description;
    public TimeSpan ExecutionInterval { get; }
    public int Priority { get; }
    public ProbeCapability Capabilities => ProbeCapability.Other;
    public ProbeHealth Health { get; private set; } = ProbeHealth.Unknown;

    public Task<ProbeResult> ExecuteAsync(CancellationToken cancellationToken)
    {
        var at = DateTimeOffset.UtcNow;
        var info = new
        {
            CollectorVersion = Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown",
            OperatingSystem = RuntimeInformation.OSDescription,
            HostName = Environment.MachineName,
            ProcessPath = Environment.ProcessPath,
            Framework = RuntimeInformation.FrameworkDescription,
            TimeZone = TimeZoneInfo.Local.StandardName,
            UtcNow = at.ToString("O")
        };
        var payload = JsonSerializer.Serialize(info);
        Health = ProbeHealth.Healthy;
        return Task.FromResult(new ProbeResult(
            new ProbeTarget(ProbeKind.Other, Name, string.Empty),
            at,
            ProbeStatus.Success,
            null,
            "System information collected",
            null,
            null,
            null,
            null,
            Category,
            Description,
            payload,
            new Dictionary<string, string>
            {
                ["HostName"] = Environment.MachineName,
                ["OperatingSystem"] = RuntimeInformation.OSDescription
            },
            null));
    }
}

public static class ProbeFactory
{
    public static IReadOnlyList<IProbe> CreateDefaultProbes(HttpClient client, MonitoringOptions options, string? gateway = null)
    {
        var executor = new DefaultProbeExecutor(client, options);
        var interval = TimeSpan.FromSeconds(Math.Max(1, options.IntervalSeconds));
        var probes = DefaultTargets.Create(gateway).Select(target => new TargetProbe(target, executor, interval)).Cast<IProbe>().ToList();
        probes.Add(new PublicIpProbe(new PublicIpProvider(client), TimeSpan.FromSeconds(Math.Max(30, options.PublicIpEveryCycles)), priority: 2));
        probes.Add(new TraceRouteProbe(new WindowsTraceRouteService(), "8.8.8.8", TimeSpan.FromSeconds(120), priority: 4));
        probes.Add(new NetworkStateProbe(new WindowsNetworkStateReader(), TimeSpan.FromSeconds(60), priority: 3));
        probes.Add(new WindowsEventProbe(new WindowsNetworkEventReader(), new[] { "System", "Microsoft-Windows-DHCP-Client/Operational", "Microsoft-Windows-DNS-Client/Operational", "Microsoft-Windows-WLAN-AutoConfig/Operational", "Microsoft-Windows-NetworkProfile/Operational", "Microsoft-Windows-NDIS/Operational", "Microsoft-Windows-TCPIP/Operational" }, TimeSpan.FromSeconds(60), priority: 5));
        probes.Add(new SystemInfoProbe(TimeSpan.FromMinutes(5), priority: 10));
        // SpeedTest probe is not added to periodic probes by default (disabled periodic execution)
        if (options.EnableManualSpeedTest || options.EnableIncidentSpeedTest)
        {
            // provide a probe instance that can be executed manually or by incident hook when needed
            probes.Add(new SpeedTestProbe(new SpeedTestService(client, options), TimeSpan.FromDays(1)));
        }
        return probes;
    }
}
