// SPDX-License-Identifier: MIT

using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IOfflineStore"/> in a SQLite file, which survives a restart: give it to <see cref="OfflineOptions.Store"/>, and
/// dispose it once the server no longer uses it. Each of its changes reaches the disk: a permit that a power cut made the server
/// forget would never be withdrawn. The file is the one of the other libraries.
/// </summary>
public sealed class SqliteOffline : IOfflineStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE permits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device TEXT NOT NULL,
            platform TEXT,
            key TEXT NOT NULL,
            iat INTEGER NOT NULL,
            exp INTEGER NOT NULL,
            root TEXT NOT NULL
        );
        CREATE INDEX permits_by_root ON permits(root);
        CREATE TABLE lists (
            root TEXT NOT NULL PRIMARY KEY,
            files BLOB NOT NULL
        );
        CREATE TABLE withdrawn (
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            at INTEGER NOT NULL,
            PRIMARY KEY (kind, name)
        );
        CREATE TABLE changed (
            one INTEGER PRIMARY KEY CHECK (one = 1),
            at INTEGER NOT NULL
        );
        CREATE TABLE cards (
            peer TEXT NOT NULL PRIMARY KEY,
            device TEXT NOT NULL,
            exp INTEGER NOT NULL
        );
        CREATE TABLE accounts (
            user TEXT NOT NULL PRIMARY KEY,
            value TEXT NOT NULL
        )
        """;

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteOffline(string path)
    {
        _file = new SqliteFile(path, "offline", Schema, Tables);
        _file.Execute("PRAGMA synchronous = FULL");
    }

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    /// <inheritdoc />
    public ValueTask ChangeAsync(Action<IOfflineState> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        _file.Write(() =>
        {
            work(new State(_file));
            return 0;
        });
        return ValueTask.CompletedTask;
    }

    // What the file holds, inside a transaction.
    private sealed class State(SqliteFile file) : IOfflineState
    {
        public IReadOnlyList<StoredPermit> Permits() => file.All(
            row => new StoredPermit(row.GetInt64(0), row.GetString(1), SqliteFile.Text(row, 2), row.GetString(3), row.GetInt64(4), row.GetInt64(5), row.GetString(6)),
            "SELECT id, device, platform, key, iat, exp, root FROM permits ORDER BY id");

        public IReadOnlyList<string> Files(string root)
        {
            var raw = file.Scalar<byte[]>("SELECT files FROM lists WHERE root = $root", ("$root", root)) ?? [];
            return [.. raw.Chunk(32).Select(Convert.ToHexStringLower)];
        }

        public void Add(StoredPermit permit, IReadOnlyList<string> files)
        {
            file.Execute(
                "INSERT OR IGNORE INTO lists (root, files) VALUES ($root, $files)",
                ("$root", permit.Root),
                ("$files", Convert.FromHexString(string.Concat(files))));
            file.Execute(
                "INSERT INTO permits (device, platform, key, iat, exp, root) VALUES ($device, $platform, $key, $iat, $exp, $root)",
                ("$device", permit.Device),
                ("$platform", permit.Platform),
                ("$key", permit.Key),
                ("$iat", permit.Iat),
                ("$exp", permit.Exp),
                ("$root", permit.Root));
        }

        public void DropPermit(StoredPermit permit)
        {
            file.Execute("DELETE FROM permits WHERE id = $id", ("$id", permit.Id));
            file.Execute("DELETE FROM lists WHERE root = $root AND NOT EXISTS (SELECT 1 FROM permits WHERE root = $root)", ("$root", permit.Root));
        }

        public long WithdrawnAt() => file.Scalar<long>("SELECT at FROM changed");

        public Withdrawn Withdrawn()
        {
            Dictionary<string, long> Entries(string kind) => file
                .All(row => (Name: row.GetString(0), At: row.GetInt64(1)), "SELECT name, at FROM withdrawn WHERE kind = $kind", ("$kind", kind))
                .ToDictionary(e => e.Name, e => e.At);
            return new Withdrawn(WithdrawnAt(), Entries("key"), Entries("file"));
        }

        public void Withdraw(Withdrawn entries)
        {
            foreach (var (kind, named) in new[] { ("key", entries.Keys), ("file", entries.Files) })
            {
                foreach (var (name, at) in named)
                {
                    file.Execute(
                        "INSERT INTO withdrawn (kind, name, at) VALUES ($kind, $name, $at) ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)",
                        ("$kind", kind),
                        ("$name", name),
                        ("$at", at));
                }
            }

            Changed(entries.Iat);
        }

        public void ForgetWithdrawn(long iat, long before)
        {
            if (file.Execute("DELETE FROM withdrawn WHERE at < $before", ("$before", before)) > 0)
            {
                Changed(iat);
            }
        }

        public IReadOnlyList<StoredCard> Cards() =>
            file.All(row => new StoredCard(row.GetString(0), row.GetString(1), row.GetInt64(2)), "SELECT peer, device, exp FROM cards ORDER BY peer");

        public void KeepCard(StoredCard card) => file.Execute(
            "INSERT OR REPLACE INTO cards (peer, device, exp) VALUES ($peer, $device, $exp)", ("$peer", card.Peer), ("$device", card.Device), ("$exp", card.Exp));

        public void DropCard(string peer) => file.Execute("DELETE FROM cards WHERE peer = $peer", ("$peer", peer));

        public string Account(string user, string fresh)
        {
            file.Execute("INSERT OR IGNORE INTO accounts (user, value) VALUES ($user, $value)", ("$user", user), ("$value", fresh));
            return file.Scalar<string>("SELECT value FROM accounts WHERE user = $user", ("$user", user))!;
        }

        public void ForgetAccount(string user) => file.Execute("DELETE FROM accounts WHERE user = $user", ("$user", user));

        private void Changed(long at) => file.Execute("INSERT OR REPLACE INTO changed (one, at) VALUES (1, $at)", ("$at", at));
    }
}
