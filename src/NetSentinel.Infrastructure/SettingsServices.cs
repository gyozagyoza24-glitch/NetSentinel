using System.Text.Json;
using System.Runtime.Versioning;
using Microsoft.Win32;
using NetSentinel.Core;

namespace NetSentinel.Infrastructure;

public sealed class JsonSettingsService : ISettingsService
{
    private readonly string _path;
    private readonly FileSystemWatcher _watcher;
    private readonly object _sync = new();
    private DateTime _lastWrite;
    public MonitoringOptions Current { get; private set; }
    public event EventHandler<MonitoringOptions>? Changed;

    public JsonSettingsService(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? throw new ArgumentException("Chemin de configuration invalide.", nameof(path)));
        Current = LoadOrCreate();
        _watcher = new FileSystemWatcher(Path.GetDirectoryName(path)!, Path.GetFileName(path)) { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size };
        _watcher.Changed += OnChanged;
        _watcher.EnableRaisingEvents = true;
    }
    public async Task SaveAsync(MonitoringOptions options, CancellationToken cancellationToken)
    {
        Validate(options);
        var json = JsonSerializer.Serialize(options, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(_path, json, cancellationToken);
        Apply(options);
    }
    private MonitoringOptions LoadOrCreate()
    {
        if (!File.Exists(_path))
        {
            var defaults = MonitoringOptions.Default;
            File.WriteAllText(_path, JsonSerializer.Serialize(defaults, new JsonSerializerOptions { WriteIndented = true }));
            return defaults;
        }
        try { var loaded = JsonSerializer.Deserialize<MonitoringOptions>(File.ReadAllText(_path)) ?? MonitoringOptions.Default; Validate(loaded); return loaded; }
        catch (JsonException) { return MonitoringOptions.Default; }
    }
    private void OnChanged(object? sender, FileSystemEventArgs e)
    {
        if ((DateTime.UtcNow - _lastWrite).TotalMilliseconds < 300) return;
        _lastWrite = DateTime.UtcNow;
        try { Apply(LoadOrCreate()); } catch (IOException) { }
    }
    private void Apply(MonitoringOptions next)
    {
        lock (_sync)
        {
            Current.IntervalSeconds = next.IntervalSeconds;
            Current.TimeoutMilliseconds = next.TimeoutMilliseconds;
            Current.PublicIpEveryCycles = next.PublicIpEveryCycles;
            Current.StartWithWindows = next.StartWithWindows;
            Current.StartMinimized = next.StartMinimized;
            Current.RetentionDays = next.RetentionDays;
        }
        Changed?.Invoke(this, Current);
    }
    private static void Validate(MonitoringOptions value)
    {
        if (value.IntervalSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(value.IntervalSeconds), "L’intervalle doit être compris entre 1 et 3600 secondes.");
        if (value.TimeoutMilliseconds is < 100 or > 60000) throw new ArgumentOutOfRangeException(nameof(value.TimeoutMilliseconds), "Le délai doit être compris entre 100 et 60000 millisecondes.");
        if (value.PublicIpEveryCycles is < 1 or > 86400) throw new ArgumentOutOfRangeException(nameof(value.PublicIpEveryCycles));
        if (value.RetentionDays is < 1 or > 3650) throw new ArgumentOutOfRangeException(nameof(value.RetentionDays), "La conservation doit être comprise entre 1 et 3650 jours.");
    }
    public void Dispose() => _watcher.Dispose();
}

[SupportedOSPlatform("windows")]
public sealed class StartupRegistrationService : IStartupRegistrationService
{
    private const string RegistryPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    private const string ValueName = "NetSentinel";
    public bool IsEnabled => Registry.CurrentUser.OpenSubKey(RegistryPath, false)?.GetValue(ValueName) is string;
    public void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RegistryPath, true) ?? throw new InvalidOperationException("Impossible d’ouvrir la clé de démarrage Windows.");
        if (enabled)
        {
            var path = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(path) || !Path.GetFileNameWithoutExtension(path).Equals("NetSentinel", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Le démarrage automatique est disponible depuis NetSentinel.exe publié.");
            key.SetValue(ValueName, $"\"{path}\"");
        }
        else key.DeleteValue(ValueName, false);
    }
}
