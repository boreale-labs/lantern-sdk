// SPDX-License-Identifier: MIT

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IEventStore"/> in a SQLite file, which survives a restart, and which the processes of a server share: a client
/// that comes back with the last id it read gets what it missed. Give it to <see cref="EventOptions.Store"/>, and dispose it
/// once the server no longer uses it. The file is the one of the Python and Dart libraries.
/// </summary>
/// <remarks>
/// <see cref="ServerOptions.Secret"/> seals the ids: give the same one each time, and to each process, or they are refused.
/// </remarks>
public sealed class SqliteEvents : IEventStore, IDisposable
{
    private const string Table = """
        CREATE TABLE events (
            position INTEGER PRIMARY KEY,
            id TEXT NOT NULL,
            event TEXT NOT NULL,
            data TEXT NOT NULL,
            scope TEXT,
            user TEXT,
            platform TEXT,
            title_id TEXT,
            changes TEXT NOT NULL
        )
        """;

    private const string Columns = "position, id, event, data, scope, user, platform, title_id, changes";

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly SqlitePositions _positions;

    /// <summary>
    /// Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).
    /// <paramref name="poll"/> is how often the streams and the long polls look for the events of other processes (200 ms by default).
    /// </summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteEvents(string path, TimeSpan? poll = null)
    {
        var every = poll ?? TimeSpan.FromMilliseconds(200);
        ArgumentOutOfRangeException.ThrowIfLessThan(every, TimeSpan.FromMilliseconds(1), nameof(poll));
        Poll = every;
        _positions = new SqlitePositions(path, "events", 1, Table, overwrites: true);
    }

    /// <inheritdoc />
    public string Epoch => _positions.Epoch;

    /// <inheritdoc />
    public int Seq => _positions.Last;

    /// <inheritdoc />
    public int Floor => _positions.Floor;

    /// <inheritdoc />
    public TimeSpan? Poll { get; }

    /// <summary>Closes the file.</summary>
    public void Dispose() => _positions.Dispose();

    /// <inheritdoc />
    public StoredEvent Add(Func<int, StoredEvent> make, int keep)
    {
        ArgumentNullException.ThrowIfNull(make);
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        return _positions.Add(
            seq =>
            {
                var made = make(seq);
                _positions.File.Execute(
                    $"INSERT INTO events ({Columns}) VALUES ($seq, $id, $event, $data, $scope, $user, $platform, $title, $changes)",
                    ("$seq", seq),
                    ("$id", made.Id),
                    ("$event", made.Event),
                    ("$data", made.Data.ToJsonString(Plain)),
                    ("$scope", made.Audience.Scope),
                    ("$user", made.Audience.User),
                    ("$platform", made.Audience.Platform),
                    ("$title", made.Audience.TitleId),
                    ("$changes", new JsonArray([.. made.Changes.Select(Written)]).ToJsonString(Plain)));
                return made;
            },
            keep);
    }

    /// <inheritdoc />
    public IReadOnlyList<StoredEvent> After(int seq) =>
        _positions.File.All(Event, $"SELECT {Columns} FROM events WHERE position > $seq ORDER BY position", ("$seq", seq));

    /// <inheritdoc />
    public void Forget(string user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var file = _positions.File;
        file.Write(() =>
        {
            var erased = file.Execute("DELETE FROM events WHERE user = $user", ("$user", user));
            foreach (var kept in file.All(Event, $"SELECT {Columns} FROM events WHERE event = 'message'"))
            {
                if (kept.Without(user) is { } left && !ReferenceEquals(left, kept))
                {
                    erased += file.Execute(
                        "UPDATE events SET data = $data WHERE position = $seq", ("$data", left.Data.ToJsonString(Plain)), ("$seq", kept.Seq));
                }
            }

            return erased;
        });
        file.EmptyLog();
    }

    private static StoredEvent Event(SqliteDataReader row) =>
        new(row.GetInt32(0), row.GetString(1), row.GetString(2), JsonNode.Parse(row.GetString(3))!.AsObject())
        {
            Audience = new EventAudience
            {
                Scope = SqliteFile.Text(row, 4),
                User = SqliteFile.Text(row, 5),
                Platform = SqliteFile.Text(row, 6),
                TitleId = SqliteFile.Text(row, 7),
            },
            Changes = [.. JsonNode.Parse(row.GetString(8))!.AsArray().Select(Read)],
        };

    private static JsonNode? Written(LibraryChange change) => new JsonObject
    {
        ["family"] = change.Family,
        ["platform"] = change.Platform,
        ["title_id"] = change.TitleId,
        ["ratings"] = change.Ratings is { } ratings
            ? new JsonArray([.. ratings.Select(r => (JsonNode?)new JsonObject
            {
                ["system"] = r.System,
                ["rating"] = r.RatingValue,
                ["extra"] = new JsonObject(r.Extra.Select(e => KeyValuePair.Create(e.Key, e.Value?.DeepClone()))),
            })])
            : null,
    };

    private static LibraryChange Read(JsonNode? change) => new(
        change!["family"]!.GetValue<string>(),
        change["platform"]!.GetValue<string>(),
        change["title_id"]?.GetValue<string>(),
        change["ratings"] is JsonArray ratings
            ? [.. ratings.Select(r => new Rating
            {
                System = r!["system"]!.GetValue<string>(),
                RatingValue = r["rating"]!.GetValue<string>(),
                Extra = r["extra"] is JsonObject extra ? extra.ToDictionary(e => e.Key, e => e.Value?.DeepClone(), StringComparer.Ordinal) : [],
            })]
            : null);
}
