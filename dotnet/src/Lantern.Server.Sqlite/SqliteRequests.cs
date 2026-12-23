// SPDX-License-Identifier: MIT

using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IRequestStore"/> in a SQLite file, which survives a restart: give it to <see cref="ServerOptions.Requests"/>,
/// and dispose it once the server no longer uses it. The file is the one of the Python, TypeScript and Dart libraries.
/// </summary>
public sealed class SqliteRequests : IRequestStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE requests (
            id TEXT PRIMARY KEY,
            user TEXT NOT NULL,
            platform TEXT NOT NULL,
            title_id TEXT NOT NULL,
            status TEXT NOT NULL,
            created TEXT NOT NULL,
            name TEXT,
            updated TEXT,
            reason TEXT
        );
        CREATE INDEX requests_by_user ON requests(user)
        """;

    private const string Columns = "id, user, platform, title_id, status, created, name, updated, reason";

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteRequests(string path) => _file = new SqliteFile(path, "requests", Schema, Tables);

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    private static StoredRequest Request(SqliteDataReader row) =>
        new(row.GetString(0), row.GetString(1), row.GetString(2), row.GetString(3), row.GetString(4), SqliteFile.Time(row, 5))
        {
            Name = SqliteFile.Text(row, 6),
            Updated = SqliteFile.OptionalTime(row, 7),
            Reason = SqliteFile.Text(row, 8),
        };

    private StoredRequest? Find(string id) => _file.All(Request, $"SELECT {Columns} FROM requests WHERE id = $id", ("$id", id)).SingleOrDefault();

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredRequest>> RequestsAsync(string? user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredRequest>>(
            _file.All(Request, $"SELECT {Columns} FROM requests WHERE $user IS NULL OR user = $user ORDER BY rowid", ("$user", user)));

    /// <inheritdoc />
    public ValueTask AddAsync(StoredRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _file.Execute(
            $"""
            INSERT INTO requests ({Columns}) VALUES ($id, $user, $platform, $title, $status, $created, $name, $updated, $reason)
            ON CONFLICT (id) DO UPDATE SET user = excluded.user, platform = excluded.platform, title_id = excluded.title_id,
            status = excluded.status, created = excluded.created, name = excluded.name, updated = excluded.updated, reason = excluded.reason
            """,
            ("$id", request.Id),
            ("$user", request.User),
            ("$platform", request.Platform),
            ("$title", request.TitleId),
            ("$status", request.Status),
            ("$created", ServerTime.FormatRfc3339(request.Created)),
            ("$name", request.Name),
            ("$updated", SqliteFile.TimeText(request.Updated)),
            ("$reason", request.Reason));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<StoredRequest?> RemoveAsync(string user, string id, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() =>
        {
            var found = Find(id);
            if (found is null || found.User != user)
            {
                return null;
            }

            _file.Execute("DELETE FROM requests WHERE id = $id", ("$id", id));
            return found;
        }));

    /// <inheritdoc />
    public ValueTask<StoredRequest?> SetStatusAsync(string id, string status, string? reason, long updated, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() =>
        {
            _file.Execute(
                "UPDATE requests SET status = $status, reason = $reason, updated = $updated WHERE id = $id",
                ("$status", status),
                ("$reason", reason),
                ("$updated", ServerTime.FormatRfc3339(updated)),
                ("$id", id));
            return Find(id);
        }));

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        _file.Execute("DELETE FROM requests WHERE user = $user", ("$user", user));
        return ValueTask.CompletedTask;
    }
}
