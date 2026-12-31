// SPDX-License-Identifier: MIT

using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IGroupStore"/> in a SQLite file, which survives a restart: give it to <see cref="ServerOptions.Groups"/> in <see cref="GroupOptions"/>,
/// and dispose it once the server no longer uses it. The file is the one of the Python library.
/// </summary>
public sealed class SqliteGroups : IGroupStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE group_documents (
            user TEXT NOT NULL,
            homebrew TEXT NOT NULL,
            device TEXT NOT NULL,
            name TEXT NOT NULL,
            seq INTEGER NOT NULL,
            sealed TEXT NOT NULL,
            change INTEGER NOT NULL,
            PRIMARY KEY (user, homebrew, device, name)
        );
        CREATE TABLE group_seen (
            device TEXT PRIMARY KEY,
            at TEXT NOT NULL
        );
        CREATE TABLE group_change (
            last INTEGER NOT NULL
        );
        INSERT INTO group_change (last) VALUES (0)
        """;

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteGroups(string path) => _file = new SqliteFile(path, "groups", Schema, Tables);

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    private static StoredGroupDocument Document(SqliteDataReader row) =>
        new(row.GetString(0), row.GetString(1), row.GetString(2), row.GetString(3), row.GetInt64(4), row.GetString(5)) { Change = row.GetInt64(6) };

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredGroupDocument>> DocumentsAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredGroupDocument>>(_file.All(
            Document, "SELECT user, homebrew, device, name, seq, sealed, change FROM group_documents WHERE user = $user", ("$user", user)));

    /// <inheritdoc />
    public ValueTask KeepAsync(IReadOnlyList<StoredGroupDocument> documents, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(documents);
        _file.Write(() =>
        {
            var last = _file.Scalar<long>("SELECT last FROM group_change");
            foreach (var d in documents)
            {
                _file.Execute(
                    "INSERT OR REPLACE INTO group_documents (user, homebrew, device, name, seq, sealed, change) VALUES ($user, $homebrew, $device, $name, $seq, $sealed, $change)",
                    ("$user", d.User),
                    ("$homebrew", d.Homebrew),
                    ("$device", d.Device),
                    ("$name", d.Name),
                    ("$seq", d.Seq),
                    ("$sealed", d.Sealed),
                    ("$change", ++last));
            }

            return _file.Execute("UPDATE group_change SET last = $last", ("$last", last));
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<long> ChangeAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<long>("SELECT last FROM group_change"));

    /// <inheritdoc />
    public ValueTask SawAsync(string device, string at, CancellationToken cancellationToken = default)
    {
        _file.Write(() => _file.Execute("INSERT OR REPLACE INTO group_seen (device, at) VALUES ($device, $at)", ("$device", device), ("$at", at)));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> SeenAsync(string device, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Scalar<string>("SELECT at FROM group_seen WHERE device = $device", ("$device", device)));

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<string>> UsersAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<string>>(_file.All(row => row.GetString(0), "SELECT DISTINCT user FROM group_documents"));

    /// <inheritdoc />
    public ValueTask EraseAsync(string user, string? homebrew = null, string? device = null, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute(
                "DELETE FROM group_documents WHERE user = $user AND ($homebrew IS NULL OR homebrew = $homebrew) AND ($device IS NULL OR device = $device)",
                ("$user", user),
                ("$homebrew", homebrew),
                ("$device", device));
            return _file.Execute("DELETE FROM group_seen WHERE device NOT IN (SELECT device FROM group_documents)");
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        _file.Write(() => _file.Execute("DELETE FROM group_documents; DELETE FROM group_seen"));
        return ValueTask.CompletedTask;
    }
}
