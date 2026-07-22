using System.Diagnostics;
using System.Text;

namespace NetSentinel.Network;

public sealed record CliResult(int ExitCode, string StdOut, string StdErr, double DurationMs, string Executable, string Arguments);

public interface ISpeedTestCliRunner
{
    Task<CliResult> RunAsync(string executable, string arguments, TimeSpan timeout, CancellationToken cancellationToken);
}

public sealed class SpeedTestCliRunner : ISpeedTestCliRunner
{
    public async Task<CliResult> RunAsync(string executable, string arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var psi = new ProcessStartInfo(executable, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        try
        {
            using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start process {executable}");

            var stdOut = new StringBuilder();
            var stdErr = new StringBuilder();

            var outputTask = Task.Run(async () =>
            {
                var buffer = new char[4096];
                while (true)
                {
                    var read = await proc.StandardOutput.ReadAsync(buffer, 0, buffer.Length);
                    if (read <= 0) break;
                    stdOut.Append(buffer, 0, read);
                }
            }, cancellationToken);

            var errorTask = Task.Run(async () =>
            {
                var buffer = new char[4096];
                while (true)
                {
                    var read = await proc.StandardError.ReadAsync(buffer, 0, buffer.Length);
                    if (read <= 0) break;
                    stdErr.Append(buffer, 0, read);
                }
            }, cancellationToken);

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            linked.CancelAfter(timeout);

            var waitTask = proc.WaitForExitAsync(linked.Token);
            try
            {
                await Task.WhenAll(waitTask, outputTask, errorTask).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        await proc.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch { }
                throw;
            }

            sw.Stop();
            return new CliResult(proc.ExitCode, stdOut.ToString(), stdErr.ToString(), sw.Elapsed.TotalMilliseconds, executable, arguments);
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            throw;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException)
        {
            sw.Stop();
            throw new FileNotFoundException($"Executable not found: {executable}", ex);
        }
    }
}
