using System.IO;
using System.Net.Http;
using System.Windows;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Infrastructure;
using NetSentinel.Network;
using NetSentinel.Reporting;

namespace NetSentinel.UI;
public partial class App : System.Windows.Application
{
    private MonitoringService? _monitor;
    private ISettingsService? _settings;
    private TrayController? _tray;
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetSentinel");
            var settings = new JsonSettingsService(Path.Combine(root, "settings.json"));
            _settings = settings;
            var options = settings.Current;
            options.BackupDirectory = Path.Combine(root, "Backups");
            var client = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
            var repository = new SqliteSampleRepository(Path.Combine(root, "netsentinel.db"));
            var speedService = new SpeedTestService(client, options);
            var incidentCaptureService = new IncidentCaptureService(repository, repository, options);
            var monitor = new MonitoringService(
                ProbeFactory.CreateDefaultProbes(client, options),
                new WindowsNetworkSnapshotProvider(),
                repository,
                repository,
                options,
                new RollingFileLogger(Path.Combine(root, "Logs")),
                incidentCaptureService: incidentCaptureService,
                speedTestService: speedService);
            _monitor = monitor;
            var reports = new ReportGenerator(repository);
            var viewModel = new MainViewModel(monitor, reports, repository, settings, new StartupRegistrationService(), root);
            MainWindow = new MainWindow { DataContext = viewModel };
            _tray = new TrayController(MainWindow);
            MainWindow.Show();
            MainWindow.Activate();
            MainWindow.Focus();
            await viewModel.StartAsync();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"NetSentinel n’a pas pu démarrer.\n\n{ex.Message}", "NetSentinel", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            Shutdown(-1);
        }
    }
    protected override async void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        if (_monitor is not null)
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await _monitor.StopAsync(cts.Token);
            await _monitor.DisposeAsync();
        }
        _settings?.Dispose();
        base.OnExit(e);
    }
}
