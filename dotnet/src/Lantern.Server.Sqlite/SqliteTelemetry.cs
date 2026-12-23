// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// An <see cref="ITelemetryStore"/> in a SQLite file, which survives a restart: give it to
/// <see cref="ServerOptions.Telemetry"/>, and dispose it once the server no longer uses it. The file is the one of the
/// Python, TypeScript, Rust and Go libraries.
/// </summary>
/// <remarks>
/// What is erased is erased from the file too: its pages are overwritten, and its log emptied. Keep the file out of the
/// server's own backups, which would bring back what a person erased (SPEC.md § 5.10, L-5.10-40).
/// </remarks>
public sealed class SqliteTelemetry : ITelemetryStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE telemetry (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT NOT NULL,
            console TEXT NOT NULL,
            homebrew TEXT NOT NULL,
            platform TEXT NOT NULL,
            consent TEXT NOT NULL,
            received TEXT NOT NULL,
            device TEXT NOT NULL,
            device_id TEXT NOT NULL,
            uses TEXT NOT NULL,
            sections TEXT NOT NULL,
            refused TEXT NOT NULL,
            stopped TEXT NOT NULL,
            size INTEGER NOT NULL,
            since TEXT,
            history_days INTEGER,
            history_size INTEGER NOT NULL,
            document TEXT NOT NULL,
            history TEXT,
            UNIQUE (user, console, homebrew)
        );
        CREATE TABLE telemetry_ended (
            user TEXT NOT NULL,
            console TEXT NOT NULL,
            homebrew TEXT NOT NULL,
            consent TEXT NOT NULL,
            PRIMARY KEY (user, console, homebrew)
        )
        """;

    /// <summary>
    /// What the rankings add, to a new file as to one made before them. The schema stays the same: who does not know them reads the
    /// file all the same.
    /// </summary>
    private const string AddRankings = """
        ALTER TABLE telemetry ADD COLUMN rankings_accounts INTEGER;
        CREATE TABLE telemetry_rankings (one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)
        """;

    private const string OfKey = " WHERE user = $user AND console = $console AND homebrew = $homebrew";

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteTelemetry(string path)
    {
        _file = new SqliteFile(path, "telemetry", Schema, Tables, erases: true);
        try
        {
            if (!Ranked())
            {
                _file.Write(() =>
                {
                    // Read again under the lock: another process may just have done it
                    if (!Ranked())
                    {
                        _file.Execute(AddRankings);
                    }

                    return 0;
                });
            }
        }
        catch
        {
            _file.Dispose();
            throw;
        }
    }

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    private bool Ranked() => _file.Scalar<long>("SELECT 1 FROM sqlite_master WHERE name = 'telemetry_rankings'") == 1;

    private static (string Name, object? Value)[] Named(TelemetryKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return [("$user", key.User), ("$console", key.Console), ("$homebrew", key.Homebrew)];
    }

    private static string[] Words(string text) => text.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredTelemetry>> EntriesAsync(string? user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredTelemetry>>(_file.All(
            row => new StoredTelemetry(
                new TelemetryKey(row.GetString(0), row.GetString(1), row.GetString(2)), row.GetString(3), row.GetString(4), SqliteFile.Time(row, 5), row.GetString(6), row.GetString(7))
            {
                Uses = Words(row.GetString(8)),
                Sections = Words(row.GetString(9)),
                Refused = Words(row.GetString(10)),
                Stopped = Words(row.GetString(11)),
                Size = row.GetInt64(12),
                Since = SqliteFile.Text(row, 13),
                HistoryDays = row.IsDBNull(14) ? null : row.GetInt64(14),
                HistorySize = row.GetInt64(15),
                RankingsAccounts = row.IsDBNull(16) ? null : row.GetInt64(16),
                Seq = row.GetInt64(17),
            },
            """
            SELECT user, console, homebrew, platform, consent, received, device, device_id, uses, sections, refused, stopped,
            size, since, history_days, history_size, rankings_accounts, seq FROM telemetry WHERE $user IS NULL OR user = $user ORDER BY seq
            """,
            ("$user", user)));

    /// <inheritdoc />
    public ValueTask<string?> DocumentAsync(TelemetryKey key, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<string>("SELECT document FROM telemetry" + OfKey, Named(key)));

    /// <inheritdoc />
    public ValueTask<string?> HistoryAsync(TelemetryKey key, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<string>("SELECT history FROM telemetry" + OfKey, Named(key)));

    /// <inheritdoc />
    public ValueTask<StoredTelemetry> SaveAsync(StoredTelemetry entry, string document, string? history, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return ValueTask.FromResult(_file.Write(() =>
        {
            _file.Execute("DELETE FROM telemetry" + OfKey, Named(entry.Key));
            _file.Execute("DELETE FROM telemetry_ended" + OfKey, Named(entry.Key));
            var seq = _file.Scalar<long>(
                """
                INSERT INTO telemetry (user, console, homebrew, platform, consent, received, device, device_id, uses, sections,
                refused, stopped, size, since, history_days, history_size, rankings_accounts, document, history, seq)
                VALUES ($user, $console, $homebrew, $platform, $consent, $received, $device, $device_id, $uses, $sections,
                $refused, $stopped, $size, $since, $history_days, $history_size, $rankings_accounts, $document, $history, $seq) RETURNING seq
                """,
                [
                    .. Named(entry.Key), ("$platform", entry.Platform), ("$consent", entry.Consent), ("$received", ServerTime.FormatRfc3339(entry.Received)),
                    ("$device", entry.Device), ("$device_id", entry.DeviceId), ("$uses", string.Join(' ', entry.Uses)),
                    ("$sections", string.Join(' ', entry.Sections)), ("$refused", string.Join(' ', entry.Refused)),
                    ("$stopped", string.Join(' ', entry.Stopped)), ("$size", entry.Size), ("$since", entry.Since), ("$history_days", entry.HistoryDays),
                    ("$history_size", entry.HistorySize), ("$rankings_accounts", entry.RankingsAccounts), ("$document", document), ("$history", history), ("$seq", entry.Seq == 0 ? null : entry.Seq),
                ]);
            return entry with { Seq = seq };
        }));
    }

    /// <inheritdoc />
    public ValueTask DropAsync(TelemetryKey key, string? ended = null, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM telemetry" + OfKey, Named(key));
            if (ended is not null)
            {
                _file.Execute("INSERT OR REPLACE INTO telemetry_ended VALUES ($user, $console, $homebrew, $consent)", [.. Named(key), ("$consent", ended)]);
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> EndedAsync(TelemetryKey key, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<string>("SELECT consent FROM telemetry_ended" + OfKey, Named(key)));

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM telemetry WHERE user = $user", ("$user", user));
            _file.Execute("DELETE FROM telemetry_ended WHERE user = $user", ("$user", user));
            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> RankingsAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<string>("SELECT rankings FROM telemetry_rankings"));

    /// <inheritdoc />
    public ValueTask KeepRankingsAsync(string? rankings, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM telemetry_rankings");
            if (rankings is not null)
            {
                _file.Execute("INSERT INTO telemetry_rankings VALUES (1, $rankings)", ("$rankings", rankings));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }
}
