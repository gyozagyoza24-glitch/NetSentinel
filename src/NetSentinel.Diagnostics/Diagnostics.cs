using NetSentinel.Core;

namespace NetSentinel.Diagnostics;

public sealed class WeightedDiagnosisEngine : IDiagnosisEngine
{
    public IReadOnlyList<Diagnosis> Diagnose(NetworkSample sample, IncidentKind kind)
    {
        var candidates = new Dictionary<string, Candidate>(StringComparer.Ordinal)
        {
            ["Liaison WAN / fournisseur d’accès"] = new("Liaison WAN / fournisseur d’accès"),
            ["Routeur ou passerelle locale"] = new("Routeur ou passerelle locale"),
            ["Résolution DNS"] = new("Résolution DNS"),
            ["Ordinateur local, Wi‑Fi ou adaptateur"] = new("Ordinateur local, Wi‑Fi ou adaptateur"),
            ["Service Internet distant"] = new("Service Internet distant")
        };
        var gateway = sample.Results.FirstOrDefault(x => x.Target.IsGateway);
        var external = sample.Results.Where(x => !x.Target.IsGateway).ToArray();
        var icmpFailures = external.Where(x => x.Target.Kind == ProbeKind.Icmp && !x.IsSuccess).ToArray();
        var tcpFailures = external.Where(x => x.Target.Kind == ProbeKind.Tcp && !x.IsSuccess).ToArray();
        var httpFailures = external.Where(x => x.Target.Kind == ProbeKind.Http && !x.IsSuccess).ToArray();
        var dnsFailures = external.Where(x => x.Target.Kind == ProbeKind.Dns && !x.IsSuccess).ToArray();
        var adaptersDown = sample.Interfaces.Where(x => !string.Equals(x.Status, "Up", StringComparison.OrdinalIgnoreCase)).ToArray();
        var tcpWorking = external.Any(x => x.Target.Kind == ProbeKind.Tcp && x.IsSuccess);
        var httpWorking = external.Any(x => x.Target.Kind == ProbeKind.Http && x.IsSuccess);
        var failedHosts = external.Where(x => !x.IsSuccess).Select(x => x.Target.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var externalSuccesses = external.Count(x => x.IsSuccess);

        if (gateway is { IsSuccess: true })
        {
            Support("Liaison WAN / fournisseur d’accès", 40, "Passerelle", "La passerelle locale est restée joignable pendant l’incident.");
            Contradict("Routeur ou passerelle locale", 25, "Passerelle", "La passerelle locale a répondu, ce qui réduit la probabilité d’une panne totale du routeur.");
        }
        else if (gateway is not null)
        {
            Support("Routeur ou passerelle locale", 60, "Passerelle", "La passerelle locale n’a pas répondu.");
            Support("Ordinateur local, Wi‑Fi ou adaptateur", 30, "Passerelle", "L’échec de la passerelle peut provenir du lien local entre cet ordinateur et le routeur.");
            Contradict("Liaison WAN / fournisseur d’accès", 20, "Passerelle", "La passerelle locale est indisponible ; la panne peut être située avant la liaison WAN.");
        }
        if (adaptersDown.Length > 0)
        {
            Support("Ordinateur local, Wi‑Fi ou adaptateur", 80, "Adaptateur", $"Adaptateur(s) non opérationnel(s) : {string.Join(", ", adaptersDown.Select(x => x.Name))}.");
            Contradict("Liaison WAN / fournisseur d’accès", 25, "Adaptateur", "Un adaptateur local est indisponible.");
        }
        else if (sample.Interfaces.Any(x => string.Equals(x.Status, "Up", StringComparison.OrdinalIgnoreCase)))
        {
            Support("Liaison WAN / fournisseur d’accès", 15, "Adaptateur", "Au moins un adaptateur réseau est opérationnel.");
            Contradict("Ordinateur local, Wi‑Fi ou adaptateur", 15, "Adaptateur", "L’adaptateur réseau actif est resté opérationnel.");
        }
        AddExternalEvidence("ICMP", icmpFailures, 30, "Liaison WAN / fournisseur d’accès", "destinations ICMP indépendantes ne répondent pas");
        AddExternalEvidence("TCP", tcpFailures, 20, "Liaison WAN / fournisseur d’accès", "connexions TCP indépendantes ont échoué");
        AddExternalEvidence("HTTP", httpFailures, 15, "Liaison WAN / fournisseur d’accès", "requêtes HTTP indépendantes ont échoué");
        if (gateway is { IsSuccess: true } && failedHosts.Length == 1 && externalSuccesses > 0)
        {
            Support("Service Internet distant", 70, "Cible distante", $"Une seule destination ({failedHosts[0]}) a échoué alors que d’autres services restaient joignables.");
            Contradict("Service Internet distant", 10, "Limite de mesure", "Le service n’a pas été vérifié depuis un second réseau indépendant pendant cet incident.");
            Contradict("Liaison WAN / fournisseur d’accès", 35, "Cible distante", "Les autres destinations ont répondu ; une coupure Internet générale est moins probable.");
        }
        if (dnsFailures.Length >= 2)
        {
            Support("Résolution DNS", 20, "DNS", $"{dnsFailures.Length} résolution(s) DNS ont échoué : {string.Join(", ", dnsFailures.Select(x => x.Target.Name))}.");
            if (tcpWorking || httpWorking) Support("Résolution DNS", 40, "DNS", "Les couches TCP ou HTTP restaient utilisables pendant les échecs DNS.");
        }
        if (kind == IncidentKind.PacketLossBurst) Support("Liaison WAN / fournisseur d’accès", 15, "Perte de paquets", "Un groupe d’échecs corrélés a été détecté sur des destinations indépendantes.");
        if (kind == IncidentKind.GatewayOutage) Support("Routeur ou passerelle locale", 25, "Type d’incident", "L’incident a été classé comme une indisponibilité de passerelle.");

        var active = candidates.Values.Where(x => x.Score > 0).ToArray();
        if (active.Length == 0) { Support("Liaison WAN / fournisseur d’accès", 1, "Observation", "Les données disponibles ne permettent pas une attribution plus précise."); active = candidates.Values.Where(x => x.Score > 0).ToArray(); }
        var total = active.Sum(x => x.Score);
        return active.OrderByDescending(x => x.Score).Select(x => new Diagnosis(x.Name, Math.Round(x.Score / total * 100, 1), x.Supporting, x.Contradicting, BuildRationale(x))).ToArray();

        void Support(string candidate, double weight, string source, string text) => candidates[candidate].Support(weight, source, text);
        void Contradict(string candidate, double weight, string source, string text) => candidates[candidate].Contradict(weight, source, text);
        void AddExternalEvidence(string source, ProbeResult[] failures, double weight, string candidate, string wording)
        {
            var independent = failures.Select(x => x.Target.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            if (independent >= 2) Support(candidate, weight, source, $"{independent} {wording} : {string.Join(", ", failures.Select(x => x.Target.Name).Distinct())}.");
        }
    }
    private static string BuildRationale(Candidate candidate) => candidate.Supporting.Count == 0 ? "Les observations sont insuffisantes pour soutenir cette hypothèse." : $"Cette conclusion est fondée sur {candidate.Supporting.Count} observation(s) favorable(s) et {candidate.Contradicting.Count} observation(s) contraire(s).";
    private sealed class Candidate(string name)
    {
        public string Name { get; } = name;
        public double Score { get; private set; }
        public List<Evidence> Supporting { get; } = [];
        public List<Evidence> Contradicting { get; } = [];
        public void Support(double weight, string source, string text) { Score += weight; Supporting.Add(new Evidence(source, weight, text)); }
        public void Contradict(double weight, string source, string text) { Score = Math.Max(0, Score - weight); Contradicting.Add(new Evidence(source, weight, text)); }
    }
}

public sealed class IncidentDetector(IDiagnosisEngine diagnosis, MonitoringOptions options) : IIncidentDetector
{
    private readonly List<NetworkSample> _failureRun = []; private Incident? _open;
    public Incident? Process(NetworkSample sample)
    {
        var externalFailures = sample.Results.Count(x => !x.IsSuccess && !x.Target.IsGateway); var failed = externalFailures > 0 || sample.Results.Any(x => !x.IsSuccess && x.Target.IsGateway);
        if (failed)
        {
            _failureRun.Add(sample);
            if (_open is null && _failureRun.Count >= options.ConsecutiveFailuresForIncident)
            {
                var kind = Classify(_failureRun);
                _open = new Incident(Guid.NewGuid(), kind, _failureRun[0].At, null, Confidence(_failureRun), diagnosis.Diagnose(_failureRun[^1], kind), []);
            }
            return null;
        }
        if (_open is not { } open) { _failureRun.Clear(); return null; }
        var run = _failureRun.ToArray(); _failureRun.Clear(); _open = null;
        var finalKind = Classify(run); var lastFailure = run[^1];
        return open with { Kind = finalKind, EndedAt = sample.At, Confidence = Confidence(run), Diagnoses = diagnosis.Diagnose(lastFailure, finalKind), Evidence = Summarize(run) };
    }
    public Incident? Flush(DateTimeOffset at)
    {
        if (_open is not { } open) return null;
        var run = _failureRun.ToArray(); _failureRun.Clear(); _open = null;
        var kind = Classify(run); return open with { Kind = kind, EndedAt = at, Confidence = Confidence(run), Diagnoses = diagnosis.Diagnose(run[^1], kind), Evidence = Summarize(run) };
    }
    private static IncidentKind Classify(IReadOnlyList<NetworkSample> samples)
    {
        var results = samples.SelectMany(x => x.Results).Where(x => !x.IsSuccess).ToArray();
        var gatewayResults = samples.SelectMany(x => x.Results).Where(x => x.Target.IsGateway).ToArray();
        var gatewayFailures = gatewayResults.Count(x => !x.IsSuccess);
        if (gatewayFailures > 0 && gatewayFailures * 2 > gatewayResults.Length) return IncidentKind.GatewayOutage;
        var independentIcmpFailures = results.Where(x => x.Target.Kind == ProbeKind.Icmp && !x.Target.IsGateway).Select(x => x.Target.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        if (independentIcmpFailures >= 2) return IncidentKind.InternetOutage;
        var layers = results.Where(x => !x.Target.IsGateway).Select(x => x.Target.Kind).Distinct().Count();
        if (layers >= 2) return IncidentKind.InternetOutage;
        if (results.Count(x => x.Target.Kind == ProbeKind.Dns) >= 2) return IncidentKind.DnsOutage;
        if (results.Count(x => x.Target.Kind == ProbeKind.Tcp) >= 2) return IncidentKind.TcpOutage;
        if (results.Count(x => x.Target.Kind == ProbeKind.Http) >= 2) return IncidentKind.HttpOutage;
        return IncidentKind.MicroCutout;
    }
    private static double Confidence(IReadOnlyList<NetworkSample> samples)
    {
        var results = samples.SelectMany(x => x.Results).ToArray();
        var failureRatio = results.Length == 0 ? 0 : results.Count(x => !x.IsSuccess) / (double)results.Length;
        var independentTargets = results.Where(x => !x.IsSuccess && !x.Target.IsGateway).Select(x => x.Target.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var persistence = Math.Min(1, samples.Count / 5d);
        return Math.Round(Math.Clamp(35 + failureRatio * 35 + Math.Min(independentTargets, 5) * 5 + persistence * 10, 0, 99), 1);
    }
    private static IReadOnlyList<Evidence> Summarize(IReadOnlyList<NetworkSample> samples)
    {
        var totalCycles = samples.Count;
        var gatewayFacts = samples.SelectMany(x => x.Results).Where(x => x.Target.IsGateway)
            .GroupBy(x => new { x.Target.Name, x.Target.Host })
            .Select(group =>
            {
                var successes = group.Count(x => x.IsSuccess); var failures = group.Count() - successes;
                return new Evidence("Passerelle", group.Count(), $"{group.Key.Name} ({group.Key.Host}) : {successes} réponse(s), {failures} échec(s) sur {totalCycles} cycle(s).");
            });
        var failures = samples.SelectMany(x => x.Results).Where(x => !x.IsSuccess && !x.Target.IsGateway)
            .GroupBy(x => new { Source = x.Target.IsGateway ? "Passerelle" : x.Target.Kind.ToString().ToUpperInvariant(), x.Target.Name, x.Target.Host })
            .OrderBy(x => x.Key.Source == "Passerelle" ? 0 : 1).ThenBy(x => x.Key.Source).ThenBy(x => x.Key.Name)
            .Select(group => new Evidence(group.Key.Source, group.Count(), $"{group.Key.Name} ({group.Key.Host}) : {group.Count()} échec(s) sur {totalCycles} cycle(s) ; dernier état : {group.Last().Status}."));
        return gatewayFacts.Concat(failures).ToArray();
    }
}

public static class Statistics { public static ProbeStatistics Calculate(IEnumerable<ProbeResult> source) { var data = source.ToArray(); var values = data.Where(x => x.IsSuccess && x.LatencyMs.HasValue).Select(x => x.LatencyMs!.Value).OrderBy(x => x).ToArray(); double? P(double p) => values.Length == 0 ? null : values[(int)Math.Ceiling((values.Length - 1) * p)]; return new(data.Length, data.Count(x => x.IsSuccess), values.Length == 0 ? null : values.Average(), values.FirstOrDefault(), values.LastOrDefault(), P(.5), P(.95), P(.99), values.Length < 2 ? null : values.Zip(values.Skip(1), (a,b) => Math.Abs(a-b)).Average()); } }
