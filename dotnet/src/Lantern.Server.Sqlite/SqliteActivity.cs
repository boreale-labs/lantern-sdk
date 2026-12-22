// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// An <see cref="IActivityStore"/> in a SQLite file, which survives a restart: give it to
/// <see cref="ServerOptions.Activity"/>, and dispose it once the server no longer uses it. The file is the one of the
/// Python, TypeScript, Rust and Go libraries. Calls may come together, from several processes too.
/// </summary>
public sealed class SqliteActivity : IActivityStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE activity (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL,
            user TEXT NOT NULL,
            kind TEXT NOT NULL,
            time TEXT NOT NULL,
            device TEXT NOT NULL,
            device_id TEXT NOT NULL,
            platform TEXT,
            title_id TEXT,
            homebrew TEXT,
            name TEXT
        );
        CREATE INDEX activity_by_user ON activity(user, seq);
        CREATE INDEX activity_by_time ON activity(time)
        """;

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteActivity(string path) => _file = new SqliteFile(path, "activity", Schema, Tables);

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    /// <inheritdoc />
    public ValueTask<bool> AddAsync(StoredActivity item, long since, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        return ValueTask.FromResult(_file.Write(() =>
        {
            if (item.Kind == "download" && _file.Scalar<long>(
                """
                SELECT 1 FROM activity WHERE user = $user AND kind = 'download' AND time > $since AND device_id = $device
                AND platform IS $platform AND title_id IS $title AND homebrew IS $homebrew LIMIT 1
                """,
                ("$user", item.User), ("$since", ServerTime.FormatRfc3339(since)), ("$device", item.DeviceId),
                ("$platform", item.Platform), ("$title", item.TitleId), ("$homebrew", item.Homebrew)) == 1)
            {
                return false;
            }

            _file.Execute(
                """
                INSERT INTO activity (id, user, kind, time, device, device_id, platform, title_id, homebrew, name)
                VALUES ($id, $user, $kind, $time, $device, $device_id, $platform, $title, $homebrew, $name)
                """,
                ("$id", item.Id), ("$user", item.User), ("$kind", item.Kind), ("$time", ServerTime.FormatRfc3339(item.Time)),
                ("$device", item.Device), ("$device_id", item.DeviceId), ("$platform", item.Platform), ("$title", item.TitleId),
                ("$homebrew", item.Homebrew), ("$name", item.Name));
            _file.Execute(
                """
                DELETE FROM activity WHERE user = $user AND seq <=
                (SELECT seq FROM activity WHERE user = $user ORDER BY seq DESC LIMIT 1 OFFSET $limit)
                """,
                ("$user", item.User), ("$limit", MemoryActivity.Limit));
            return true;
        }));
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredActivity>> ActivityAsync(string user, long since, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredActivity>>(_file.All(
            row => new StoredActivity(row.GetString(0), row.GetString(1), row.GetString(2), SqliteFile.Time(row, 3), row.GetString(4), row.GetString(5))
            {
                Platform = SqliteFile.Text(row, 6),
                TitleId = SqliteFile.Text(row, 7),
                Homebrew = SqliteFile.Text(row, 8),
                Name = SqliteFile.Text(row, 9),
                Seq = row.GetInt64(10),
            },
            """
            SELECT id, user, kind, time, device, device_id, platform, title_id, homebrew, name, seq FROM activity
            WHERE user = $user AND time > $since ORDER BY seq DESC
            """,
            ("$user", user), ("$since", ServerTime.FormatRfc3339(since))));

    /// <inheritdoc />
    public ValueTask PurgeAsync(long until, CancellationToken cancellationToken = default)
    {
        _file.Execute("DELETE FROM activity WHERE time <= $until", ("$until", ServerTime.FormatRfc3339(until)));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        _file.Execute("DELETE FROM activity WHERE user = $user", ("$user", user));
        return ValueTask.CompletedTask;
    }
}
