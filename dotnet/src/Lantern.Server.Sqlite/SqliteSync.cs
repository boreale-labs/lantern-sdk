// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="ISyncStore"/> in a SQLite file, which survives a restart: give it to <see cref="ServerOptions.Sync"/>, and
/// dispose it once the server no longer uses it. The file is the one of the Python, TypeScript and Dart libraries.
/// </summary>
public sealed class SqliteSync : ISyncStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE accounts (user TEXT PRIMARY KEY, generation TEXT NOT NULL);
        CREATE TABLE collections (
            user TEXT NOT NULL,
            name TEXT NOT NULL,
            rev INTEGER NOT NULL,
            floor INTEGER NOT NULL,
            PRIMARY KEY (user, name)
        );
        CREATE TABLE items (
            user TEXT NOT NULL,
            collection TEXT NOT NULL,
            key TEXT NOT NULL,
            updated TEXT NOT NULL,
            value TEXT,
            deleted INTEGER NOT NULL,
            rev INTEGER NOT NULL,
            kept TEXT NOT NULL,
            PRIMARY KEY (user, collection, key)
        )
        """;

    private const string OfCollection = " FROM items WHERE user = $user AND collection = $name";

    private const string Item = "SELECT key, value, deleted, updated, rev, kept" + OfCollection;

    /// <summary>The deletions kept longer than they must be.</summary>
    private const string TooOld = OfCollection + " AND deleted = 1 AND kept < $cutoff";

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly SqliteFile _file;
    private readonly Action<Span<byte>> _entropy;
    private readonly Func<long> _clock;
    private readonly long _retention;

    /// <summary>
    /// Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix). It keeps
    /// deletions <paramref name="retentionDays"/> days (30 at least). <paramref name="clock"/> gives the time in milliseconds,
    /// <paramref name="entropy"/> the generations.
    /// </summary>
    /// <exception cref="ArgumentException">Fewer than 30 days.</exception>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteSync(string path, int retentionDays = SyncRules.TombstoneDays, Func<long>? clock = null, Action<Span<byte>>? entropy = null)
    {
        if (retentionDays < SyncRules.TombstoneDays)
        {
            throw new ArgumentException(FormattableString.Invariant($"deletions are kept {SyncRules.TombstoneDays} days at least"), nameof(retentionDays));
        }

        _retention = retentionDays * 86_400_000L;
        _entropy = entropy ?? RandomNumberGenerator.Fill;
        _clock = clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        _file = new SqliteFile(path, "sync", Schema, Tables);
    }

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    /// <summary>A time in milliseconds, as it is kept: it sorts as text.</summary>
    private static string Moment(long time) =>
        DateTimeOffset.FromUnixTimeMilliseconds(time).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static StoredSync Stored(SqliteDataReader row) => new(
        row.GetString(0),
        SqliteFile.Text(row, 1) is { } value ? JsonNode.Parse(value) : null,
        row.GetInt64(2) != 0,
        row.GetString(3),
        row.GetInt64(4),
        DateTimeOffset.Parse(row.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal).ToUnixTimeMilliseconds());

    private static (string Name, object? Value)[] Named(string user, string name) => [("$user", user), ("$name", name)];

    private (string Name, object? Value)[] Aged(string user, string name) => [.. Named(user, name), ("$cutoff", Moment(_clock() - _retention))];

    private string NewGeneration()
    {
        var raw = new byte[9];
        _entropy(raw);
        return "g_" + Signatures.ToBase64Url(raw);
    }

    private string? KnownGeneration(string user) => _file.Scalar<string>("SELECT generation FROM accounts WHERE user = $user", ("$user", user));

    /// <summary>The account's generation, drawn when it has none: in a write.</summary>
    private string Generation(string user)
    {
        if (KnownGeneration(user) is { } known)
        {
            return known;
        }

        var generation = NewGeneration();
        _file.Execute("INSERT INTO accounts VALUES ($user, $generation)", ("$user", user), ("$generation", generation));
        return generation;
    }

    private (long Rev, long Floor)? Known(string user, string name) => _file
        .All(row => ((long, long)?)(row.GetInt64(0), row.GetInt64(1)), "SELECT rev, floor FROM collections WHERE user = $user AND name = $name", Named(user, name))
        .SingleOrDefault();

    /// <summary>The collection, made when it is not there, without its deletions that are too old, which raise its floor: in a write.</summary>
    private (long Rev, long Floor) Collection(string user, string name)
    {
        _file.Execute("INSERT OR IGNORE INTO collections VALUES ($user, $name, 0, 0)", Named(user, name));
        var aged = Aged(user, name);
        if (_file.Scalar<long>("SELECT MAX(rev)" + TooOld, aged) is > 0 and var gone)
        {
            _file.Execute("DELETE" + TooOld, aged);
            _file.Execute("UPDATE collections SET floor = MAX(floor, $gone) WHERE user = $user AND name = $name", [.. Named(user, name), ("$gone", gone)]);
        }

        return Known(user, name)!.Value;
    }

    /// <inheritdoc />
    public ValueTask<(string Generation, IReadOnlyDictionary<string, (long Rev, long Items)> Collections)> OverviewAsync(
        string user, IReadOnlyList<string> collections, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() =>
        {
            var found = new Dictionary<string, (long, long)>(StringComparer.Ordinal);
            foreach (var name in collections)
            {
                var (rev, _) = Collection(user, name);
                found[name] = (rev, _file.Scalar<long>("SELECT COUNT(*)" + OfCollection + " AND deleted = 0", Named(user, name)));
            }

            return (Generation(user), (IReadOnlyDictionary<string, (long, long)>)found);
        }));

    /// <inheritdoc />
    public ValueTask<SyncRead> ReadAsync(string user, string collection, long? since, CancellationToken cancellationToken = default)
    {
        // The usual read writes nothing, and waits for no write: only the first one of an account or of a collection, and one
        // that finds deletions too old, has something to write
        var quiet = _file.Read(() =>
            KnownGeneration(user) is { } generation
            && Known(user, collection) is { } known
            && _file.Scalar<long>("SELECT EXISTS (SELECT 1" + TooOld + ")", Aged(user, collection)) == 0
                ? Items(user, collection, since, generation, known)
                : null);
        return ValueTask.FromResult(quiet ?? _file.Write(() => Items(user, collection, since, Generation(user), Collection(user, collection))));
    }

    private SyncRead Items(string user, string collection, long? since, string generation, (long Rev, long Floor) known)
    {
        if (since is null)
        {
            return new SyncRead(generation, known.Rev, _file.All(Stored, Item + " AND deleted = 0 ORDER BY rev", Named(user, collection)));
        }

        if (since > known.Rev)
        {
            throw ServerProblemException.BadRequest("This revision was never given: read the collection whole.");
        }

        if (since < known.Floor)
        {
            throw ServerProblemException.Gone("Its deletions are gone: read the collection whole.");
        }

        return new SyncRead(generation, known.Rev, _file.All(Stored, Item + " AND rev > $since ORDER BY rev", [.. Named(user, collection), ("$since", since)]));
    }

    /// <inheritdoc />
    public ValueTask<SyncRead> MergeAsync(
        string user,
        string collection,
        string generation,
        IReadOnlyList<SyncItem> items,
        string? ifMatch,
        long now,
        long skew,
        int limit,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        return ValueTask.FromResult(_file.Write(() =>
        {
            var held = Generation(user);
            var (rev, _) = Collection(user, collection);
            if (generation != held)
            {
                throw new ServerProblemException(409, "conflict", "This sync data was deleted since: ask the user again (SPEC.md § 20.3).");
            }

            if (ifMatch is not null && ifMatch.Trim() != FormattableString.Invariant($"\"{held}-{rev}\""))
            {
                throw new ServerProblemException(
                    412, "precondition_failed", "The collection changed since it was read: read it again.", "Precondition failed");
            }

            StoredSync? Have(string key) => _file.All(Stored, Item + " AND key = $key", [.. Named(user, collection), ("$key", key)]).SingleOrDefault();
            var count = _file.Scalar<long>("SELECT COUNT(*)" + OfCollection, Named(user, collection));
            var fresh = items.Select(i => i.Key).Distinct(StringComparer.Ordinal).Count(key => Have(key) is null);
            if (count + fresh > limit)
            {
                throw new ServerProblemException(413, "too_large", FormattableString.Invariant($"A collection holds {limit} items at most here."));
            }

            var kept = new List<StoredSync>();
            foreach (var sent in items)
            {
                var have = Have(sent.Key);
                var (item, replaced) = SyncRules.Merge(have?.Item, sent, now, skew);
                if (!replaced)
                {
                    kept.Add(have!);
                    continue;
                }

                var stored = new StoredSync(sent.Key, sent.IsDeleted() ? null : sent.Value, sent.IsDeleted(), item.Updated, ++rev, now);
                _file.Execute(
                    """
                    INSERT INTO items (user, collection, key, updated, value, deleted, rev, kept)
                    VALUES ($user, $name, $key, $updated, $value, $deleted, $rev, $kept)
                    ON CONFLICT (user, collection, key) DO UPDATE SET updated = excluded.updated, value = excluded.value,
                    deleted = excluded.deleted, rev = excluded.rev, kept = excluded.kept
                    """,
                    [
                        .. Named(user, collection), ("$key", stored.Key), ("$updated", stored.Updated), ("$value", stored.Value?.ToJsonString(Plain)),
                        ("$deleted", stored.Deleted ? 1 : 0), ("$rev", stored.Rev), ("$kept", Moment(now)),
                    ]);
                kept.Add(stored);
            }

            _file.Execute("UPDATE collections SET rev = $rev WHERE user = $user AND name = $name", [.. Named(user, collection), ("$rev", rev)]);
            return new SyncRead(held, rev, kept);
        }));
    }

    /// <inheritdoc />
    public ValueTask EraseAsync(string user, string? collection = null, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM items WHERE user = $user AND ($name IS NULL OR collection = $name)", ("$user", user), ("$name", collection));
            _file.Execute("DELETE FROM collections WHERE user = $user AND ($name IS NULL OR name = $name)", ("$user", user), ("$name", collection));
            _file.Execute("INSERT OR REPLACE INTO accounts VALUES ($user, $generation)", ("$user", user), ("$generation", NewGeneration()));
            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM items WHERE user = $user", ("$user", user));
            _file.Execute("DELETE FROM collections WHERE user = $user", ("$user", user));
            _file.Execute("DELETE FROM accounts WHERE user = $user", ("$user", user));
            return 0;
        });
        return ValueTask.CompletedTask;
    }
}
