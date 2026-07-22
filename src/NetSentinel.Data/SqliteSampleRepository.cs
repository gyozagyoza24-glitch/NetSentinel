using System.Diagnostics;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetSentinel.Core;

namespace NetSentinel.Data;

public sealed class SqliteSampleRepository(string databasePath) : ISampleRepository, IEvidenceRepository
{
    private readonly string _connectionString = new SqliteConnectionStringBuilder { DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 30 }.ToString();

    public async Task InitializeAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);

        // Migration system using PRAGMA user_version

        // Read current user_version
        int userVersion = 0;
        await using (var readVer = c.CreateCommand())
        {
            readVer.CommandText = "PRAGMA user_version;";
            var res = await readVer.ExecuteScalarAsync(ct);
            userVersion = Convert.ToInt32(res ?? 0);
        }

        static async Task<bool> ColumnExistsAsync(SqliteConnection conn, CancellationToken ct, string table, string column)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"PRAGMA table_info({table});";
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        if (userVersion < 1)
        {
            var sql = @"PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS samples (id INTEGER PRIMARY KEY, at TEXT NOT NULL, public_ip TEXT, interfaces_json TEXT NOT NULL, metadata_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS probes (id INTEGER PRIMARY KEY, sample_id INTEGER NOT NULL, kind INTEGER NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL, status INTEGER NOT NULL, latency REAL, detail TEXT, value TEXT, FOREIGN KEY(sample_id) REFERENCES samples(id));
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, kind INTEGER NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, evidence_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_bundles (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, created_at TEXT NOT NULL, duration_seconds REAL NOT NULL, triggers_json TEXT NOT NULL, timeline_json TEXT NOT NULL, evidence_json TEXT NOT NULL, description TEXT);
CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, utc_at TEXT NOT NULL, local_at TEXT NOT NULL, category INTEGER NOT NULL, source TEXT NOT NULL, description TEXT NOT NULL, probe_name TEXT, target TEXT, duration_ms REAL, status TEXT, raw_output TEXT, structured_json TEXT, error TEXT, collector_version TEXT NOT NULL, operating_system TEXT NOT NULL, host_name TEXT NOT NULL, process_path TEXT NOT NULL, interface_id TEXT, interface_name TEXT, metadata_json TEXT, session_id TEXT NOT NULL, correlation_id TEXT NOT NULL, incident_id TEXT);
CREATE INDEX IF NOT EXISTS ix_samples_at ON samples(at);
CREATE INDEX IF NOT EXISTS ix_probes_sample ON probes(sample_id);
CREATE INDEX IF NOT EXISTS ix_incidents_started ON incidents(started_at);
CREATE INDEX IF NOT EXISTS ix_incident_bundles_created ON incident_bundles(created_at);
CREATE INDEX IF NOT EXISTS ix_evidence_utc_at ON evidence(utc_at);
CREATE INDEX IF NOT EXISTS ix_evidence_category ON evidence(category);
CREATE INDEX IF NOT EXISTS ix_evidence_incident ON evidence(incident_id);";
            await using var cmd = c.CreateCommand(); cmd.CommandText = sql; await cmd.ExecuteNonQueryAsync(ct);

            await using var setVer = c.CreateCommand(); setVer.CommandText = "PRAGMA user_version = 1;"; await setVer.ExecuteNonQueryAsync(ct);
            userVersion = 1;
        }

        if (userVersion < 2)
        {
            if (!await ColumnExistsAsync(c, ct, "evidence", "metadata_json"))
            {
                await using var alter = c.CreateCommand();
                alter.CommandText = "ALTER TABLE evidence ADD COLUMN metadata_json TEXT;";
                await alter.ExecuteNonQueryAsync(ct);
            }

            if (!await ColumnExistsAsync(c, ct, "samples", "metadata_json"))
            {
                await using var alter = c.CreateCommand();
                alter.CommandText = "ALTER TABLE samples ADD COLUMN metadata_json TEXT;";
                await alter.ExecuteNonQueryAsync(ct);
            }

            await using (var setVer = c.CreateCommand()) { setVer.CommandText = "PRAGMA user_version = 2;"; await setVer.ExecuteNonQueryAsync(ct); }
            userVersion = 2;
        }

        if (userVersion < 3)
        {
            if (!await ColumnExistsAsync(c, ct, "evidence", "incident_id"))
            {
                await using var alter = c.CreateCommand();
                alter.CommandText = "ALTER TABLE evidence ADD COLUMN incident_id TEXT;";
                await alter.ExecuteNonQueryAsync(ct);
            }

            if (!await ColumnExistsAsync(c, ct, "incident_bundles", "evidence_json"))
            {
                await using var alter = c.CreateCommand();
                alter.CommandText = "ALTER TABLE incident_bundles ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '[]';";
                await alter.ExecuteNonQueryAsync(ct);
            }

            await using var createBundle = c.CreateCommand();
            createBundle.CommandText = @"CREATE TABLE IF NOT EXISTS incident_bundles (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, created_at TEXT NOT NULL, duration_seconds REAL NOT NULL, triggers_json TEXT NOT NULL, timeline_json TEXT NOT NULL, evidence_json TEXT NOT NULL, description TEXT);";
            await createBundle.ExecuteNonQueryAsync(ct);

            await using (var setVer = c.CreateCommand()) { setVer.CommandText = "PRAGMA user_version = 3;"; await setVer.ExecuteNonQueryAsync(ct); }
            userVersion = 3;
        }
    }

    public async Task RunMaintenanceAsync(int retentionDays, string? backupDirectory, CancellationToken ct)
    {
        var cutoff = DateTimeOffset.UtcNow.AddDays(-Math.Clamp(retentionDays, 1, 3650)).ToString("O");
        await using var connection = new SqliteConnection(_connectionString); await connection.OpenAsync(ct);
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = "DELETE FROM probes WHERE sample_id IN (SELECT id FROM samples WHERE at < $cutoff); DELETE FROM samples WHERE at < $cutoff; DELETE FROM incidents WHERE started_at < $cutoff; DELETE FROM incident_bundles WHERE created_at < $cutoff; DELETE FROM evidence WHERE utc_at < $cutoff; PRAGMA optimize;";
            command.Parameters.AddWithValue("$cutoff", cutoff);
            await command.ExecuteNonQueryAsync(ct);
        }
        await using (var check = connection.CreateCommand())
        {
            check.CommandText = "PRAGMA integrity_check;";
            var result = (string?)await check.ExecuteScalarAsync(ct);
            if (!string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"Contrôle d’intégrité SQLite échoué : {result}");
        }
        if (!string.IsNullOrWhiteSpace(backupDirectory))
        {
            Directory.CreateDirectory(backupDirectory);
            var backupPath = Path.Combine(backupDirectory, $"netsentinel-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.db");
            await using var destination = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = backupPath, Mode = SqliteOpenMode.ReadWriteCreate }.ToString());
            await destination.OpenAsync(ct);
            connection.BackupDatabase(destination);
        }
    }

    public async Task SaveSampleAsync(NetworkSample sample, CancellationToken ct)
    {
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO samples(at,public_ip,interfaces_json,metadata_json) VALUES($at,$ip,$interfaces,$metadata); SELECT last_insert_rowid();";
        cmd.Parameters.AddWithValue("$at", sample.At.ToString("O"));
        cmd.Parameters.AddWithValue("$ip", (object?)sample.PublicIp ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$interfaces", JsonSerializer.Serialize(sample.Interfaces));
        cmd.Parameters.AddWithValue("$metadata", JsonSerializer.Serialize(sample.Metadata));
        var id = (long)(await cmd.ExecuteScalarAsync(ct) ?? throw new InvalidOperationException("Sample insert failed"));
        foreach (var p in sample.Results)
        {
            cmd.Parameters.Clear();
            cmd.CommandText = "INSERT INTO probes(sample_id,kind,name,host,status,latency,detail,value) VALUES($sample,$kind,$name,$host,$status,$latency,$detail,$value);";
            cmd.Parameters.AddWithValue("$sample", id);
            cmd.Parameters.AddWithValue("$kind", (int)p.Target.Kind);
            cmd.Parameters.AddWithValue("$name", p.Target.Name);
            cmd.Parameters.AddWithValue("$host", p.Target.Host);
            cmd.Parameters.AddWithValue("$status", (int)p.Status);
            cmd.Parameters.AddWithValue("$latency", (object?)p.LatencyMs ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$detail", (object?)p.Detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$value", (object?)p.Value ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public async Task SaveIncidentAsync(Incident i, CancellationToken ct)
    {
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO incidents(id,kind,started_at,ended_at,evidence_json) VALUES($id,$kind,$start,$end,$e)";
        cmd.Parameters.AddWithValue("$id", i.Id.ToString());
        cmd.Parameters.AddWithValue("$kind", (int)i.Kind);
        cmd.Parameters.AddWithValue("$start", i.StartedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$end", (object?)i.EndedAt?.ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$e", JsonSerializer.Serialize(i.Evidence));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task SaveEvidenceAsync(IEnumerable<Evidence> evidence, CancellationToken ct)
    {
        var items = evidence.ToArray();
        var attempts = 0;
        while (true)
        {
            attempts++;
            try
            {
                await using var c = new SqliteConnection(_connectionString);
                await c.OpenAsync(ct);
                await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
                await using var cmd = c.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = "INSERT OR REPLACE INTO evidence(id,utc_at,local_at,category,source,description,probe_name,target,duration_ms,status,raw_output,structured_json,error,collector_version,operating_system,host_name,process_path,interface_id,interface_name,metadata_json,session_id,correlation_id,incident_id) VALUES($id,$utc,$local,$category,$source,$description,$probe,$target,$duration,$status,$raw,$structured,$error,$collector,$os,$host,$process,$interface,$interfaceName,$metadata,$session,$correlation,$incident)";
                foreach (var item in items)
                {
                    cmd.Parameters.Clear();
                    cmd.Parameters.AddWithValue("$id", item.Id.ToString());
                    cmd.Parameters.AddWithValue("$utc", item.UtcAt.ToString("O"));
                    cmd.Parameters.AddWithValue("$local", item.LocalAt.ToString("O"));
                    cmd.Parameters.AddWithValue("$category", (int)item.Category);
                    cmd.Parameters.AddWithValue("$source", item.Source);
                    cmd.Parameters.AddWithValue("$description", item.Description);
                    cmd.Parameters.AddWithValue("$probe", (object?)item.ProbeName ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$target", (object?)item.Target ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$duration", (object?)item.DurationMs ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$status", (object?)item.Status ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$raw", (object?)item.RawOutput ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$structured", (object?)item.StructuredDataJson ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$error", (object?)item.Error ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$collector", item.CollectorVersion);
                    cmd.Parameters.AddWithValue("$os", item.OperatingSystem);
                    cmd.Parameters.AddWithValue("$host", item.HostName);
                    cmd.Parameters.AddWithValue("$process", item.ProcessPath);
                    cmd.Parameters.AddWithValue("$interface", (object?)item.InterfaceId ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$interfaceName", (object?)item.InterfaceName ?? DBNull.Value);
                    cmd.Parameters.AddWithValue("$metadata", (object?)item.Metadata is IReadOnlyDictionary<string, string> m ? JsonSerializer.Serialize(m) : DBNull.Value);
                    cmd.Parameters.AddWithValue("$session", item.SessionId.ToString());
                    cmd.Parameters.AddWithValue("$correlation", item.CorrelationId.ToString());
                    cmd.Parameters.AddWithValue("$incident", (object?)item.IncidentId?.ToString() ?? DBNull.Value);
                    await cmd.ExecuteNonQueryAsync(ct);
                }
                await tx.CommitAsync(ct);
                break;
            }
            catch (SqliteException ex) when (ex.SqliteErrorCode == 5 && attempts <= 5)
            {
                var delay = Math.Pow(2, attempts) * 50;
                await Task.Delay(TimeSpan.FromMilliseconds(delay), ct);
                continue;
            }
        }
    }

    public async Task<IReadOnlyList<Evidence>> GetEvidenceAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var list = new List<Evidence>();
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,utc_at,local_at,category,source,description,probe_name,target,duration_ms,status,raw_output,structured_json,error,collector_version,operating_system,host_name,process_path,interface_id,interface_name,metadata_json,session_id,correlation_id,incident_id FROM evidence WHERE utc_at BETWEEN $from AND $to ORDER BY utc_at";
        cmd.Parameters.AddWithValue("$from", from.ToString("O"));
        cmd.Parameters.AddWithValue("$to", to.ToString("O"));
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var metadataJson = reader.IsDBNull(19) ? null : reader.GetString(19);
            var metadata = string.IsNullOrWhiteSpace(metadataJson) ? null : SafeDeserialize(metadataJson, (Dictionary<string, string>?)null);
            list.Add(new(
                Guid.Parse(reader.GetString(0)),
                DateTimeOffset.Parse(reader.GetString(1)),
                DateTimeOffset.Parse(reader.GetString(2)),
                (EvidenceCategory)reader.GetInt32(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.IsDBNull(6) ? null : reader.GetString(6),
                reader.IsDBNull(7) ? null : reader.GetString(7),
                reader.IsDBNull(8) ? null : reader.GetDouble(8),
                reader.IsDBNull(9) ? null : reader.GetString(9),
                reader.IsDBNull(10) ? null : reader.GetString(10),
                reader.IsDBNull(11) ? null : reader.GetString(11),
                reader.IsDBNull(12) ? null : reader.GetString(12),
                reader.GetString(13),
                reader.GetString(14),
                reader.GetString(15),
                reader.GetString(16),
                reader.IsDBNull(17) ? null : reader.GetString(17),
                reader.IsDBNull(18) ? null : reader.GetString(18),
                metadata,
                Guid.Parse(reader.GetString(20)),
                Guid.Parse(reader.GetString(21)),
                reader.IsDBNull(22) ? null : Guid.Parse(reader.GetString(22))));
        }
        return list;
    }

    public async Task<IReadOnlyList<NetworkSample>> GetSamplesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var rows = new List<(long Id, DateTimeOffset At, string? Ip, string Interfaces, string Metadata)>();
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT id,at,public_ip,interfaces_json,metadata_json FROM samples WHERE at BETWEEN $from AND $to ORDER BY at";
            cmd.Parameters.AddWithValue("$from", from.ToString("O"));
            cmd.Parameters.AddWithValue("$to", to.ToString("O"));
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) rows.Add((reader.GetInt64(0), DateTimeOffset.Parse(reader.GetString(1)), reader.IsDBNull(2) ? null : reader.GetString(2), reader.GetString(3), reader.GetString(4)));
        }
        var list = new List<NetworkSample>();
        foreach (var row in rows)
            list.Add(new(row.At, await GetProbesAsync(c, row.Id, row.At, ct), SafeDeserialize(row.Interfaces, new List<InterfaceSnapshot>()), row.Ip, SafeDeserialize(row.Metadata, new CollectorMetadata("unknown", "unknown", "unknown", "unknown"))));
        return list;
    }

    private static async Task<IReadOnlyList<ProbeResult>> GetProbesAsync(SqliteConnection c, long id, DateTimeOffset sampleAt, CancellationToken ct)
    {
        var r = new List<ProbeResult>();
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kind,name,host,status,latency,detail,value FROM probes WHERE sample_id=$id";
        cmd.Parameters.AddWithValue("$id", id);
        await using var x = await cmd.ExecuteReaderAsync(ct);
        while (await x.ReadAsync(ct))
            r.Add(new(new((ProbeKind)x.GetInt32(0), x.GetString(1), x.GetString(2)), sampleAt, (ProbeStatus)x.GetInt32(3), x.IsDBNull(4) ? null : x.GetDouble(4), x.IsDBNull(5) ? null : x.GetString(5), x.IsDBNull(6) ? null : x.GetString(6)));
        return r;
    }

    public async Task<IReadOnlyList<Incident>> GetIncidentsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var list = new List<Incident>();
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,kind,started_at,ended_at,evidence_json FROM incidents WHERE started_at BETWEEN $from AND $to ORDER BY started_at DESC";
        cmd.Parameters.AddWithValue("$from", from.ToString("O"));
        cmd.Parameters.AddWithValue("$to", to.ToString("O"));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new(Guid.Parse(r.GetString(0)), (IncidentKind)r.GetInt32(1), DateTimeOffset.Parse(r.GetString(2)), r.IsDBNull(3) ? null : DateTimeOffset.Parse(r.GetString(3)), SafeDeserialize(r.GetString(4), new List<Evidence>())));
        return list;
    }

    public async Task SaveIncidentBundleAsync(IncidentBundle bundle, CancellationToken ct)
    {
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO incident_bundles(id,session_id,created_at,duration_seconds,triggers_json,timeline_json,evidence_json,description) VALUES($id,$session,$created,$duration,$triggers,$timeline,$evidence,$description)";
        cmd.Parameters.AddWithValue("$id", bundle.Id.ToString());
        cmd.Parameters.AddWithValue("$session", bundle.SessionId.ToString());
        cmd.Parameters.AddWithValue("$created", bundle.CreatedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$duration", bundle.Duration.TotalSeconds);
        cmd.Parameters.AddWithValue("$triggers", JsonSerializer.Serialize(bundle.Triggers));
        cmd.Parameters.AddWithValue("$timeline", JsonSerializer.Serialize(bundle.Timeline));
        cmd.Parameters.AddWithValue("$evidence", JsonSerializer.Serialize(bundle.Evidence));
        cmd.Parameters.AddWithValue("$description", (object?)bundle.Description ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<IncidentBundle>> GetIncidentBundlesAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var list = new List<IncidentBundle>();
        await using var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id,session_id,created_at,duration_seconds,triggers_json,timeline_json,evidence_json,description FROM incident_bundles WHERE created_at BETWEEN $from AND $to ORDER BY created_at DESC";
        cmd.Parameters.AddWithValue("$from", from.ToString("O"));
        cmd.Parameters.AddWithValue("$to", to.ToString("O"));
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var triggers = SafeDeserialize(reader.GetString(4), new List<IncidentTrigger>());
            var timeline = SafeDeserialize(reader.GetString(5), new List<IncidentTimelineEntry>());
            var evidence = SafeDeserialize(reader.GetString(6), new List<Evidence>());
            list.Add(new(
                Guid.Parse(reader.GetString(0)),
                Guid.Parse(reader.GetString(1)),
                DateTimeOffset.Parse(reader.GetString(2)),
                triggers,
                timeline,
                TimeSpan.FromSeconds(reader.GetDouble(3)),
                evidence,
                reader.IsDBNull(7) ? null : reader.GetString(7)));
        }
        return list;
    }

    private static T SafeDeserialize<T>(string? json, T fallback)
    {
        if (string.IsNullOrWhiteSpace(json)) return fallback;
        try
        {
            var v = JsonSerializer.Deserialize<T>(json);
            return v is null ? fallback : v;
        }
        catch (JsonException ex)
        {
            Trace.TraceError($"JSON deserialization failed: {ex.Message}");
            return fallback;
        }
        catch (Exception ex)
        {
            Trace.TraceError($"Unexpected error during JSON deserialization: {ex.Message}");
            return fallback;
        }
    }
}
