using System.Text.Json;
using NetSentinel.Core;

namespace NetSentinel.Infrastructure;

public sealed class RollingFileLogger(string directory) : IAppLogger
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    public async Task WriteAsync(string level, string message, Exception? exception, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(directory);
        var record = JsonSerializer.Serialize(new { at = DateTimeOffset.UtcNow, level, message, exception = exception?.ToString() });
        var path = Path.Combine(directory, $"netsentinel-{DateTimeOffset.UtcNow:yyyyMMdd}.log");
        await _gate.WaitAsync(cancellationToken);
        try { await File.AppendAllTextAsync(path, record + Environment.NewLine, cancellationToken); }
        finally { _gate.Release(); }
    }
}
