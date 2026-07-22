using System.Net;
using System.Text;
using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Reporting;

public sealed class ReportGenerator(ISampleRepository repository) : IReportGenerator
{
    public async Task<string> GenerateAsync(DateTimeOffset from, DateTimeOffset to, ReportFormat format, string outputDirectory, CancellationToken ct)
    {
        Directory.CreateDirectory(outputDirectory);
        var samples = await repository.GetSamplesAsync(from, to, ct);
        var incidents = await repository.GetIncidentsAsync(from, to, ct);
        var summary = ReportSummary.Create(from, to, samples, incidents);
        var name = $"NetSentinel-{from:yyyyMMdd}-{to:yyyyMMdd}.{Extension(format)}";
        var path = Path.Combine(outputDirectory, name);
        var content = format switch
        {
            ReportFormat.Json => JsonSerializer.Serialize(new { generatedAt = DateTimeOffset.UtcNow, summary, samples, incidents }, new JsonSerializerOptions { WriteIndented = true }),
            ReportFormat.Csv => Csv(samples, incidents),
            ReportFormat.Html => Html(summary, incidents),
            _ => Markdown(summary, incidents)
        };
        await File.WriteAllTextAsync(path, content, new UTF8Encoding(true), ct);
        return path;
    }

    private static string Extension(ReportFormat format) => format switch { ReportFormat.Html => "html", ReportFormat.Csv => "csv", ReportFormat.Json => "json", _ => "md" };

    private static string Csv(IReadOnlyList<NetworkSample> samples, IReadOnlyList<Incident> incidents)
    {
        var csv = new StringBuilder("type,timestamp,name,details\n");
        foreach (var sample in samples)
            foreach (var probe in sample.Results)
                csv.AppendLine($"probe,{sample.At:O},\"{Escape(probe.Target.Name)}\",\"{Escape(probe.Detail ?? probe.Value)}\"");
        foreach (var incident in incidents)
            csv.AppendLine($"incident,{incident.StartedAt:O},\"{incident.Kind}\",\"{Escape(string.Join(" ; ", incident.Evidence.Select(x => x.Description).Distinct()))}\"");
        return csv.ToString();
    }

    private static string Markdown(ReportSummary summary, IReadOnlyList<Incident> incidents)
    {
        var output = new StringBuilder();
        output.AppendLine("# Rapport technique NetSentinel");
        output.AppendLine();
        output.AppendLine($"Période surveillée : {summary.From.LocalDateTime:G} — {summary.To.LocalDateTime:G}");
        output.AppendLine($"Rapport généré : {DateTimeOffset.Now.LocalDateTime:G}");
        output.AppendLine();
        output.AppendLine("## Résumé exécutif — faits mesurés");
        output.AppendLine();
        foreach (var fact in summary.Facts) output.AppendLine($"- {fact}");
        output.AppendLine();
        if (summary.Patterns.Count > 0)
        {
            output.AppendLine("## Tendances mesurées");
            output.AppendLine();
            foreach (var pattern in summary.Patterns) output.AppendLine($"- {pattern}");
            output.AppendLine();
        }
        output.AppendLine("## Synthèse destinée au fournisseur d’accès");
        output.AppendLine();
        output.AppendLine("Les éléments suivants sont des observations basées sur les preuves collectées. Elles ne constituent pas une attribution de responsabilité.");
        foreach (var line in summary.IspSummary) output.AppendLine($"- {line}");
        output.AppendLine();
        output.AppendLine("## Incidents et éléments de preuve");
        output.AppendLine();
        foreach (var incident in incidents.OrderBy(x => x.StartedAt)) AppendIncidentMarkdown(output, incident);
        output.AppendLine("## Actions recommandées");
        output.AppendLine();
        foreach (var recommendation in Recommendations(summary)) output.AppendLine($"- {recommendation}");
        return output.ToString();
    }

    private static void AppendIncidentMarkdown(StringBuilder output, Incident incident)
    {
        output.AppendLine($"### {French(incident.Kind)} — {incident.StartedAt.LocalDateTime:G}");
        output.AppendLine($"Durée mesurée : {incident.Duration?.TotalSeconds:F1} secondes.");
        output.AppendLine();
        output.AppendLine("**Faits mesurés**");
        foreach (var group in incident.Evidence.GroupBy(x => x.Source))
            output.AppendLine($"- {group.Key} : {string.Join(" ; ", group.Select(x => x.Description).Distinct())}");
        output.AppendLine();
    }

    private static string Html(ReportSummary summary, IReadOnlyList<Incident> incidents)
    {
        var facts = string.Join(string.Empty, summary.Facts.Select(x => $"<li>{WebUtility.HtmlEncode(x)}</li>"));
        var patternItems = string.Join(string.Empty, summary.Patterns.Select(x => "<li>" + WebUtility.HtmlEncode(x) + "</li>"));
        var patterns = summary.Patterns.Count == 0 ? string.Empty : $"<h2>Tendances mesurées</h2><div class=\"facts\"><ul>{patternItems}</ul></div>";
        var isp = string.Join(string.Empty, summary.IspSummary.Select(x => $"<li>{WebUtility.HtmlEncode(x)}</li>"));
        var incidentSections = string.Join(string.Empty, incidents.OrderBy(x => x.StartedAt).Select(IncidentHtml));
        var actions = string.Join(string.Empty, Recommendations(summary).Select(x => $"<li>{WebUtility.HtmlEncode(x)}</li>"));
        return $"<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport NetSentinel</title><style>body{{font-family:Segoe UI,Arial,sans-serif;margin:38px;color:#172033;line-height:1.5;max-width:1100px}}h1{{color:#0d5cab}}h2{{margin-top:32px;color:#173f6f}}h3{{margin-bottom:4px}}.notice{{background:#fff8e5;border-left:4px solid #e6a700;padding:12px}}.facts{{background:#edf6ff;border-left:4px solid #1673c7;padding:12px}}.conclusion{{background:#f5f1ff;border-left:4px solid #7654c8;padding:12px}}.cardgrid{{display:grid;grid-template-columns:repeat(4,minmax(150px,1fr));gap:12px}}.card{{background:#f2f6fa;border-radius:9px;padding:14px}}.value{{font-size:24px;font-weight:650}}.incident{{border:1px solid #d7e0ec;border-radius:9px;padding:16px;margin:16px 0}}ul{{margin-top:6px}}</style></head><body><h1>Rapport technique NetSentinel</h1><p><strong>Période :</strong> {summary.From.LocalDateTime:G} — {summary.To.LocalDateTime:G}<br><strong>Généré :</strong> {DateTimeOffset.Now.LocalDateTime:G}</p><h2>Résumé exécutif</h2><div class=\"cardgrid\"><div class=\"card\">Disponibilité<div class=\"value\">{summary.Availability:F2}%</div></div><div class=\"card\">Temps indisponible<div class=\"value\">{summary.TotalDowntime.TotalSeconds:F0}s</div></div><div class=\"card\">Incidents<div class=\"value\">{summary.IncidentCount}</div></div><div class=\"card\">Score de stabilité<div class=\"value\">{summary.HealthScore}/100</div></div></div><h2>Faits mesurés</h2><div class=\"facts\"><ul>{facts}</ul></div>{patterns}<h2>Synthèse pour le fournisseur d’accès</h2><div class=\"notice\"><p>Les formulations suivantes décrivent une cohérence avec les données observées. Elles ne constituent pas une attribution certaine de responsabilité.</p><ul>{isp}</ul></div><h2>Incidents</h2>{incidentSections}<h2>Actions recommandées</h2><ul>{actions}</ul></body></html>";
    }

    private static string IncidentHtml(Incident incident)
    {
        var evidence = string.Join(string.Empty, incident.Evidence.GroupBy(x => x.Source).Select(x => $"<li><strong>{WebUtility.HtmlEncode(x.Key)}</strong> : {WebUtility.HtmlEncode(string.Join(" ; ", x.Select(y => y.Description).Distinct()))}</li>"));
        return $"<article class=\"incident\"><h3>{WebUtility.HtmlEncode(French(incident.Kind))}</h3><p>Début : {incident.StartedAt.LocalDateTime:G} · durée : {incident.Duration?.TotalSeconds:F1} secondes</p><div class=\"facts\"><strong>Faits mesurés</strong><ul>{evidence}</ul></div></article>";
    }

    private static IReadOnlyList<string> Recommendations(ReportSummary summary)
    {
        var actions = new List<string> { "Conserver ce rapport avec l’heure exacte des incidents et ne pas redémarrer le routeur avant l’export des preuves." };
        if (summary.GatewayFailureCount > 0) actions.Add("Vérifier le routeur, son alimentation, les câbles et l’état du réseau local : des échecs de passerelle ont été mesurés.");
        if (summary.DnsIncidentCount > 0) actions.Add("Contrôler les serveurs DNS configurés sur le routeur et comparer avec un DNS public durant un test isolé.");
        if (summary.PublicIpChanges > 0) actions.Add("Vérifier les changements d’IP publique observés ; cela peut indiquer un renouvellement DHCP ou un basculement de liaison.");
        if (summary.LocalIpChanges > 0) actions.Add("Examiner les changements de configuration IP locale détectés sur les interfaces réseau.");
        return actions;
    }

    private static string French(IncidentKind kind) => kind switch
    {
        IncidentKind.GatewayUnreachable => "Passerelle inaccessible",
        IncidentKind.DnsFailure => "Incident DNS",
        IncidentKind.TcpFailure => "Incident TCP",
        IncidentKind.HttpFailure => "Incident HTTP",
        IncidentKind.InternetUnreachable => "Coupure Internet",
        IncidentKind.PacketLossBurst => "Pic de pertes",
        IncidentKind.AdapterDisconnect => "Adaptateur déconnecté",
        IncidentKind.NetworkChange => "Changement réseau",
        IncidentKind.PublicIpChange => "Changement d’IP publique",
        IncidentKind.SleepResume => "Reprise après veille",
        IncidentKind.ConfigurationChange => "Changement de configuration",
        _ => kind.ToString()
    };

    private static string Escape(string? value) => (value ?? string.Empty).Replace("\"", "\"\"");
}

public sealed record ReportSummary(DateTimeOffset From, DateTimeOffset To, int SampleCount, int ProbeCount, int IncidentCount, TimeSpan TotalDowntime, double Availability, TimeSpan AverageIncidentDuration, TimeSpan LongestOutage, int GatewayFailureCount, double GatewayAvailability, int DnsIncidentCount, int TcpIncidentCount, int HttpIncidentCount, double AverageLatency, double PacketLoss, int PublicIpChanges, int LocalIpChanges, int HealthScore, IReadOnlyList<string> Facts, IReadOnlyList<string> IspSummary)
{
    public IReadOnlyList<string> Patterns { get; init; } = [];
    public static ReportSummary Create(DateTimeOffset from, DateTimeOffset to, IReadOnlyList<NetworkSample> samples, IReadOnlyList<Incident> incidents)
    {
        var probes = samples.SelectMany(x => x.Results).ToArray();
        var period = (to - from).Duration();
        var durations = incidents.Select(x => x.Duration ?? TimeSpan.Zero).Where(x => x > TimeSpan.Zero).ToArray();
        var downtime = TimeSpan.FromTicks(durations.Sum(x => x.Ticks));
        var availability = samples.Count == 0 || period <= TimeSpan.Zero ? 0 : Math.Max(0, 100 * (1 - Math.Min(1, downtime.TotalSeconds / period.TotalSeconds)));
        var latency = probes.Where(x => x.IsSuccess && x.LatencyMs.HasValue).Select(x => x.LatencyMs!.Value).DefaultIfEmpty().Average();
        var lossProbes = probes.Where(x => x.Target.Kind == ProbeKind.Icmp && !x.Target.IsGateway).ToArray();
        var loss = lossProbes.Length == 0 ? 0 : 100d * lossProbes.Count(x => !x.IsSuccess) / lossProbes.Length;
        var gateway = probes.Where(x => x.Target.IsGateway).ToArray();
        var gatewayAvailability = gateway.Length == 0 ? 0 : 100d * gateway.Count(x => x.IsSuccess) / gateway.Length;
        var publicChanges = ChangeCount(samples.Select(x => x.PublicIp));
        var localChanges = samples.SelectMany(x => x.Interfaces).GroupBy(x => x.Id).Sum(group => ChangeCount(group.Select(x => x.Gateway)));
        var health = (int)Math.Round(Math.Clamp(availability - loss * 0.5 - Math.Max(0, latency - 40) * 0.05 - incidents.Count * 1.5, 0, 100));
        var medianDuration = durations.Length == 0 ? TimeSpan.Zero : durations.OrderBy(x => x).ElementAt(durations.Length / 2);
        var facts = new List<string>
        {
            $"Période de surveillance : {period.TotalHours:F2} heure(s).",
            $"Échantillons enregistrés : {samples.Count}; sondes exécutées : {probes.Length}.",
            $"Disponibilité calculée à partir des incidents : {availability:F2}%.",
            $"Incidents : {incidents.Count}; indisponibilité totale : {downtime.TotalSeconds:F1} secondes; durée moyenne : {(durations.Length == 0 ? 0 : durations.Average(x => x.TotalSeconds)):F1} secondes; médiane : {medianDuration.TotalSeconds:F1} secondes; plus longue : {durations.DefaultIfEmpty().Max().TotalSeconds:F1} secondes.",
            $"Latence moyenne des sondes réussies : {latency:F1} ms; perte de sondes observée : {loss:F2}%.",
            $"Passerelle : {gatewayAvailability:F2}% disponible; incidents de passerelle : {incidents.Count(x => x.Kind == IncidentKind.GatewayUnreachable)}; incidents DNS/TCP/HTTP : {incidents.Count(x => x.Kind == IncidentKind.DnsFailure)}/{incidents.Count(x => x.Kind == IncidentKind.TcpFailure)}/{incidents.Count(x => x.Kind == IncidentKind.HttpFailure)}.",
            $"Changements d’IP publique observés : {publicChanges}; changements d’IP locale observés : {localChanges}.",
            $"Score de stabilité : {health}/100; preuves structurées : {incidents.Count(x => x.Evidence.Count > 0)} incident(s) avec éléments de preuve."
        };
        var isp = new List<string>();
        if (incidents.Count(x => x.Kind == IncidentKind.GatewayUnreachable) > 0) isp.Add("Des indisponibilités de passerelle ont également été mesurées ; ces événements peuvent relever du routeur ou du réseau local.");
        if (isp.Count == 0) isp.Add("Les données disponibles ne mettent pas en évidence de signature récurrente suffisamment forte pour localiser la panne.");
        return new(from, to, samples.Count, probes.Length, incidents.Count, downtime, availability, durations.Length == 0 ? TimeSpan.Zero : TimeSpan.FromTicks((long)durations.Average(x => x.Ticks)), durations.DefaultIfEmpty().Max(), incidents.Count(x => x.Kind == IncidentKind.GatewayUnreachable), gatewayAvailability, incidents.Count(x => x.Kind == IncidentKind.DnsFailure), incidents.Count(x => x.Kind == IncidentKind.TcpFailure), incidents.Count(x => x.Kind == IncidentKind.HttpFailure), latency, loss, publicChanges, localChanges, health, facts, isp) { Patterns = DetectPatterns(incidents, samples) };
    }
    private static IReadOnlyList<string> DetectPatterns(IReadOnlyList<Incident> incidents, IReadOnlyList<NetworkSample> samples)
    {
        var patterns = new List<string>();
        foreach (var group in incidents.Where(x => x.Duration is not null).GroupBy(x => x.Kind).Where(x => x.Count() >= 2))
            patterns.Add($"Récurrence : {group.Count()} incident(s) de type {KindName(group.Key)} ont été regroupés dans la période.");
        var busyHour = incidents.Where(x => x.Duration is not null).GroupBy(x => x.StartedAt.LocalDateTime.Hour).OrderByDescending(x => x.Count()).FirstOrDefault();
        if (busyHour is not null && busyHour.Count() >= 2) patterns.Add($"Regroupement horaire : {busyHour.Count()} incident(s) ont débuté entre {busyHour.Key:D2}:00 et {busyHour.Key:D2}:59.");
        var measured = incidents.Where(x => x.Duration is not null).OrderBy(x => x.StartedAt).ToArray();
        var midpoint = samples.Count == 0 ? DateTimeOffset.UtcNow : samples[samples.Count / 2].At;
        var earlyCount = measured.Count(x => x.StartedAt < midpoint); var lateCount = measured.Count(x => x.StartedAt >= midpoint);
        if (measured.Length >= 4 && lateCount >= earlyCount + 2) patterns.Add("Instabilité croissante : davantage d’incidents ont été mesurés pendant la seconde moitié de la période.");
        var latency = samples.SelectMany(x => x.Results).Where(x => x.IsSuccess && x.LatencyMs.HasValue).Select(x => x.LatencyMs!.Value).ToArray();
        if (latency.Length >= 8)
        {
            var pivot = latency.Length / 2; var first = latency.Take(pivot).Average(); var last = latency.Skip(pivot).Average();
            if (last > first * 1.3 && last - first >= 10) patterns.Add($"Dégradation de latence : moyenne passée de {first:F0} ms à {last:F0} ms entre les deux moitiés de la période.");
        }
        return patterns;
    }
    private static string KindName(IncidentKind kind) => kind switch
    {
        IncidentKind.GatewayUnreachable => "passerelle",
        IncidentKind.DnsFailure => "DNS",
        IncidentKind.TcpFailure => "TCP",
        IncidentKind.HttpFailure => "HTTP",
        IncidentKind.InternetUnreachable => "Internet",
        IncidentKind.PacketLossBurst => "perte de paquets",
        IncidentKind.AdapterDisconnect => "adaptateur",
        IncidentKind.NetworkChange => "changement réseau",
        IncidentKind.PublicIpChange => "changement d’IP publique",
        IncidentKind.SleepResume => "reprise après veille",
        IncidentKind.ConfigurationChange => "changement de configuration",
        _ => kind.ToString()
    };
    private static int ChangeCount(IEnumerable<string?> values) { string? previous = null; var count = 0; foreach (var value in values.Where(x => !string.IsNullOrWhiteSpace(x))) { if (previous is not null && !string.Equals(previous, value, StringComparison.Ordinal)) count++; previous = value; } return count; }
}
