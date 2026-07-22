using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using NetSentinel.Core;
using NetSentinel.Infrastructure;
using System.Diagnostics;

namespace NetSentinel.UI;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly MonitoringService _monitor; private readonly IReportGenerator _reports; private readonly ISampleRepository _repository; private readonly ISettingsService _settings; private readonly IStartupRegistrationService _startup; private readonly string _root; private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow; private NetworkSample? _last; private IncidentLine? _selectedIncident;
    public ObservableCollection<SampleLine> RecentSamples { get; } = []; public ObservableCollection<IncidentLine> Incidents { get; } = []; public ObservableCollection<InterfaceLine> Interfaces { get; } = []; public ObservableCollection<ProbeLine> ProbeResults { get; } = []; public ObservableCollection<double> LatencyHistory { get; } = []; public ObservableCollection<double> AvailabilityHistory { get; } = []; public ObservableCollection<double> PacketLossHistory { get; } = []; public ObservableCollection<double> HealthHistory { get; } = []; public ObservableCollection<double> IncidentDurationHistory { get; } = []; public ObservableCollection<double> IncidentFrequencyHistory { get; } = [];
    public string Status => _monitor.IsRunning ? "Surveillance active" : "Surveillance arrêtée";
    public string Health => _last is null ? "Démarrage…" : _last.Failures.Any() ? "Dégradé" : "Sain";
    public double HealthScore => _last is null || _last.Results.Count == 0 ? 0 : Math.Round(_last.Results.Count(x => x.IsSuccess) * 100d / _last.Results.Count);
    public string CurrentLatency => _last?.Results.Where(x=>x.IsSuccess && x.LatencyMs.HasValue).Select(x=>x.LatencyMs!.Value).DefaultIfEmpty().Average() is double v && v > 0 ? $"{v:F0} ms" : "En attente…";
    public string Availability => _last is null ? "—" : $"{HealthScore:F0}%";
    public string PublicIp => _last?.PublicIp is null ? "IP publique : vérifiée chaque minute" : $"IP publique : {_last.PublicIp}";
    public string LastIncident { get; private set; } = "Aucun incident terminé pour le moment.";
    public string CurrentDiagnosis => _last is null ? "Démarrage…" : !_last.Failures.Any() ? "Aucune anomalie mesurée" : $"{_last.Failures.Count()} échec(s) détecté(s)";
    public string CurrentDiagnosisReason => _last is null ? "En attente du premier cycle." : !_last.Failures.Any() ? "Toutes les sondes du dernier cycle ont réussi." : $"{_last.Failures.Count()} sonde(s) ont échoué. Consultez les incidents pour l’historique.";
    public double EvidenceScore => _last is null || _last.Results.Count == 0 ? 0 : Math.Round(_last.Results.Count(x => x.IsSuccess) * 100d / _last.Results.Count);
    public string CurrentPacketLoss
    {
        get
        {
            var probes = _last?.Results.Where(x => x.Target.Kind == ProbeKind.Icmp && !x.Target.IsGateway).ToArray() ?? [];
            return probes.Length == 0 ? "Non mesuré" : $"{100d * probes.Count(x => !x.IsSuccess) / probes.Length:F0} %";
        }
    }
    public string IncidentCounter => Incidents.Count.ToString();
    public string GatewayStatus => StateFor(x => x.Target.IsGateway);
    public string DnsStatus => StateFor(x => x.Target.Kind == ProbeKind.Dns);
    public string TcpStatus => StateFor(x => x.Target.Kind == ProbeKind.Tcp);
    public string HttpStatus => StateFor(x => x.Target.Kind == ProbeKind.Http);
    public string ProbeSummary => _last is null ? "En attente du premier cycle de sondes" : $"{_last.Results.Count(x => x.IsSuccess)} réussies · {_last.Failures.Count()} en échec · Mise à jour {_last.At:HH:mm:ss}";
    public string Uptime => $"Actif depuis {DateTimeOffset.UtcNow - _startedAt:hh\\:mm\\:ss}";
    public string StatisticsSummary => _last is null ? "Aucune mesure pour le moment." : $"Cycle actuel : {HealthScore:F0}% de réussite, latence moyenne {CurrentLatency}, {_last.Failures.Count()} échec(s).";
    public string CurrentProbeCount => _last is null ? "—" : _last.Results.Count.ToString();
    public string CurrentSuccessCount => _last is null ? "—" : _last.Results.Count(x => x.IsSuccess).ToString();
    public string CurrentFailureCount => _last is null ? "—" : _last.Failures.Count().ToString();
    public string PingLatency => AverageFor(ProbeKind.Icmp);
    public string DnsLatency => AverageFor(ProbeKind.Dns);
    public string TcpLatency => AverageFor(ProbeKind.Tcp);
    public string HttpLatency => AverageFor(ProbeKind.Http);
    public string LastMeasurement => _last is null ? "En attente" : _last.At.LocalDateTime.ToString("HH:mm:ss");
    public string ReportPath { get; private set; } = string.Empty;
    public string ChartPeriod { get; private set; } = "Dernières 24 heures";
    public IncidentLine? SelectedIncident { get => _selectedIncident; set { _selectedIncident=value; Raise(nameof(SelectedIncident),nameof(IncidentDetails)); } }
    public string IncidentDetails => SelectedIncident is null ? "Sélectionnez un incident pour afficher le diagnostic, les preuves et la trace réseau." : BuildIncidentDetails(SelectedIncident.Value);
    public int IntervalSeconds { get => _settings.Current.IntervalSeconds; set { _settings.Current.IntervalSeconds = value; Raise(nameof(IntervalSeconds)); } }
    public int TimeoutMilliseconds { get => _settings.Current.TimeoutMilliseconds; set { _settings.Current.TimeoutMilliseconds = value; Raise(nameof(TimeoutMilliseconds)); } }
    public bool StartWithWindows { get => _settings.Current.StartWithWindows; set { _settings.Current.StartWithWindows = value; Raise(nameof(StartWithWindows)); } }
    public int RetentionDays { get => _settings.Current.RetentionDays; set { _settings.Current.RetentionDays = value; Raise(nameof(RetentionDays)); } }
    public ICommand ExportReportCommand { get; } public ICommand SaveSettingsCommand { get; } public ICommand LoadChartCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;
    public MainViewModel(MonitoringService monitor,IReportGenerator reports,ISampleRepository repository,ISettingsService settings,IStartupRegistrationService startup,string root)
    { _monitor=monitor;_reports=reports;_repository=repository;_settings=settings;_startup=startup;_root=root;_monitor.SampleCollected+=OnSample;_monitor.SampleCollected+=OnChartSample;_settings.Changed+=OnSettingsChanged;ExportReportCommand=new AsyncCommand(ExportAsync);SaveSettingsCommand=new AsyncCommand(SaveSettingsAsync);LoadChartCommand=new ParameterizedAsyncCommand(LoadChartAsync); }
    public async Task StartAsync() { await _monitor.StartAsync(CancellationToken.None); await LoadHistoryAsync(TimeSpan.FromHours(24), "Dernières 24 heures"); }
    private void OnSample(object? sender,NetworkSample sample) { System.Windows.Application.Current.Dispatcher.Invoke(() => { _last=sample; RecentSamples.Insert(0,new SampleLine(sample)); while(RecentSamples.Count>500)RecentSamples.RemoveAt(RecentSamples.Count-1); ProbeResults.Clear();foreach(var x in sample.Results)ProbeResults.Add(new ProbeLine(x)); Interfaces.Clear();foreach(var x in sample.Interfaces)Interfaces.Add(new InterfaceLine(x)); Raise(nameof(Status),nameof(Health),nameof(HealthScore),nameof(CurrentLatency),nameof(Availability),nameof(PublicIp),nameof(GatewayStatus),nameof(DnsStatus),nameof(TcpStatus),nameof(HttpStatus),nameof(ProbeSummary),nameof(Uptime),nameof(StatisticsSummary),nameof(CurrentProbeCount),nameof(CurrentSuccessCount),nameof(CurrentFailureCount),nameof(PingLatency),nameof(DnsLatency),nameof(TcpLatency),nameof(HttpLatency),nameof(LastMeasurement),nameof(CurrentDiagnosis),nameof(CurrentDiagnosisReason),nameof(EvidenceScore),nameof(CurrentPacketLoss)); }); }
    private void OnChartSample(object? sender, NetworkSample sample) => System.Windows.Application.Current.Dispatcher.Invoke(() => { var rate = sample.Results.Count == 0 ? 0 : sample.Results.Count(x => x.IsSuccess) * 100d / sample.Results.Count; PacketLossHistory.Add(100 - rate); HealthHistory.Add(rate); Trim(PacketLossHistory); Trim(HealthHistory); });
    private static void Trim(ObservableCollection<double> values) { while (values.Count > 500) values.RemoveAt(0); }
    private async Task ExportAsync() { ReportPath=await _reports.GenerateAsync(DateTimeOffset.UtcNow.AddDays(-7),DateTimeOffset.UtcNow,ReportFormat.Html,Path.Combine(_root,"Reports"),CancellationToken.None);Raise(nameof(ReportPath)); }
    private async Task SaveSettingsAsync() { await _settings.SaveAsync(_settings.Current, CancellationToken.None); _startup.SetEnabled(_settings.Current.StartWithWindows); }
    private async Task LoadChartAsync(object? argument)
    {
        var key = argument?.ToString();
        var (duration, label) = key switch
        {
            "5m" => (TimeSpan.FromMinutes(5), "5 dernières minutes"),
            "1h" => (TimeSpan.FromHours(1), "Dernière heure"),
            "6h" => (TimeSpan.FromHours(6), "6 dernières heures"),
            "7d" => (TimeSpan.FromDays(7), "7 derniers jours"),
            "30d" => (TimeSpan.FromDays(30), "30 derniers jours"),
            _ => (TimeSpan.FromHours(24), "Dernières 24 heures")
        };
        await LoadHistoryAsync(duration, label);
    }
    private async Task LoadHistoryAsync(TimeSpan duration, string label) { var samples=await _repository.GetSamplesAsync(DateTimeOffset.UtcNow-duration,DateTimeOffset.UtcNow,CancellationToken.None); var rows=samples.TakeLast(500).ToArray(); LatencyHistory.Clear(); AvailabilityHistory.Clear(); foreach(var sample in rows) { var values=sample.Results.Where(x=>x.IsSuccess && x.LatencyMs.HasValue).Select(x=>x.LatencyMs!.Value).ToArray(); LatencyHistory.Add(values.Length == 0 ? 0 : values.Average()); AvailabilityHistory.Add(sample.Results.Count == 0 ? 0 : sample.Results.Count(x=>x.IsSuccess)*100d/sample.Results.Count); } ChartPeriod=label; Raise(nameof(ChartPeriod)); }
    private void OnSettingsChanged(object? sender, MonitoringOptions value) => System.Windows.Application.Current.Dispatcher.Invoke(() => Raise(nameof(IntervalSeconds),nameof(TimeoutMilliseconds),nameof(StartWithWindows),nameof(RetentionDays)));
    private void Raise(params string[] names) { foreach(var n in names)PropertyChanged?.Invoke(this,new PropertyChangedEventArgs(n)); }
    private string StateFor(Func<ProbeResult,bool> selector) { if (_last is null) return "En attente"; var results=_last.Results.Where(selector).ToArray(); return results.Length == 0 ? "Indisponible" : results.All(x=>x.IsSuccess) ? "En ligne" : results.Any(x=>x.IsSuccess) ? "Partiel" : "Hors ligne"; }
    private string AverageFor(ProbeKind kind) { var values=_last?.Results.Where(x=>x.Target.Kind==kind && x.IsSuccess && x.LatencyMs.HasValue).Select(x=>x.LatencyMs!.Value).ToArray() ?? []; return values.Length == 0 ? "—" : $"{values.Average():F0} ms"; }
    private static string BuildIncidentDetails(Incident incident)
    {
        var grouped = incident.Evidence.GroupBy(x => x.Source).Select(group => $"• {group.Key} : {string.Join(" ; ", group.Select(x => x.Description).Distinct())}");
        var details = incident.Evidence.OrderBy(x => x.UtcAt).Select(x => $"[{x.UtcAt.LocalDateTime:G}] {x.Source} : {x.Description}");
        return $"TYPE : {FrenchText.Incident(incident.Kind)}\nDébut : {incident.StartedAt.LocalDateTime:G}\nFin : {incident.EndedAt?.LocalDateTime:G}\nDurée : {incident.Duration?.TotalSeconds:F1} secondes\n\nFAITS MESURÉS ET CONFIGURATION\n{string.Join('\n', grouped)}\n\nDÉTAILS BRUTS\n{string.Join('\n', details)}";
    }
}
public sealed record SampleLine(NetworkSample Value) { public string Summary => $"{Value.At:HH:mm:ss} — {Value.Results.Count(x=>x.IsSuccess)}/{Value.Results.Count} sondes réussies"; }
public sealed record IncidentLine(Incident Value) { public string Summary => $"{FrenchText.Incident(Value.Kind)} | {Value.StartedAt:G} | {Value.Duration?.TotalSeconds:F1}s | {Value.Evidence.Count} preuve(s)"; }
public sealed record InterfaceLine(InterfaceSnapshot Value)
{
    public string Summary => $"{Value.Name}: {Value.Status}, {string.Join(',', Value.Ipv4Addresses.Concat(Value.Ipv6Addresses))}, passerelle {Value.Gateway}, Wi‑Fi {Value.WifiSsid ?? "—"} {Value.WifiSignalPercent?.ToString() ?? "—"}% | erreurs entrée/sortie : {Value.ErrorsReceived}/{Value.ErrorsSent}";
}
public sealed record ProbeLine(ProbeResult Value) { public string Target => Value.Target.Name; public string Type => FrenchText.Probe(Value.Target.Kind); public string State => Value.IsSuccess ? "En ligne" : FrenchText.Status(Value.Status); public string Latency => Value.LatencyMs is double ms ? $"{ms:F0} ms" : "—"; public string Detail => Value.Detail ?? Value.Value ?? "Connecté"; }
public static class FrenchText
{
    public static string Probe(ProbeKind kind) => kind switch { ProbeKind.Icmp => "PING", ProbeKind.Tcp => "TCP", ProbeKind.Http => "HTTP", ProbeKind.Dns => "DNS", _ => kind.ToString() };
    public static string Status(ProbeStatus status) => status switch { ProbeStatus.Timeout => "Délai dépassé", ProbeStatus.Failed => "Échec", ProbeStatus.Cancelled => "Annulé", _ => "En ligne" };
    public static string Incident(IncidentKind kind) => kind switch { IncidentKind.AdapterDisconnect => "Adaptateur déconnecté", IncidentKind.ConfigurationChange => "Changement de configuration", IncidentKind.NetworkChange => "Changement réseau", IncidentKind.PublicIpChange => "Changement d’IP publique", IncidentKind.TraceRoute => "Trace de routage", IncidentKind.WindowsEvent => "Événement Windows", IncidentKind.Other => "Autre", _ => kind.ToString() };
}
public sealed class AsyncCommand(Func<Task> action) : ICommand { private bool _running; public event EventHandler? CanExecuteChanged; public bool CanExecute(object? parameter)=>!_running; public async void Execute(object? parameter) { _running=true;CanExecuteChanged?.Invoke(this,EventArgs.Empty);try{ try { await action(); } catch(Exception ex) { Trace.TraceError($"AsyncCommand exception: {ex}"); } }finally{_running=false;CanExecuteChanged?.Invoke(this,EventArgs.Empty);}} }
public sealed class ParameterizedAsyncCommand(Func<object?,Task> action) : ICommand { private bool _running; public event EventHandler? CanExecuteChanged; public bool CanExecute(object? parameter) => !_running; public async void Execute(object? parameter) { _running=true; CanExecuteChanged?.Invoke(this,EventArgs.Empty); try { try { await action(parameter); } catch(Exception ex) { Trace.TraceError($"ParameterizedAsyncCommand exception: {ex}"); } } finally { _running=false; CanExecuteChanged?.Invoke(this,EventArgs.Empty); } } }
