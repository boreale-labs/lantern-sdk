// SPDX-License-Identifier: MIT

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// An <see cref="IMessageStore"/> in a SQLite file, which survives a restart: give it to
/// <see cref="ServerOptions.Messages"/>, and dispose it once the server no longer uses it. The file is the one of the
/// Python, TypeScript, Rust and Go libraries.
/// </summary>
public sealed class SqliteMessages : IMessageStore, IDisposable
{
    private const long Schema = 1;

    private const string Tables = """
        CREATE TABLE messages (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            sender TEXT NOT NULL,
            by TEXT NOT NULL,
            user TEXT,
            client_id TEXT NOT NULL,
            created TEXT NOT NULL,
            body TEXT NOT NULL,
            language TEXT,
            reply_to TEXT,
            subject_kind TEXT,
            subject_platform TEXT,
            subject_ident TEXT,
            level TEXT,
            expires TEXT,
            author TEXT,
            device TEXT,
            hidden INTEGER NOT NULL DEFAULT 0,
            UNIQUE (sender, by, client_id)
        );
        CREATE INDEX messages_by_user ON messages(user, seq);
        CREATE TABLE message_to (
            message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            user TEXT NOT NULL,
            PRIMARY KEY (message, user)
        );
        CREATE INDEX message_to_by_user ON message_to(user);
        CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)
        """;

    /// <summary>
    /// What came after the tables above, with the messages that hold more than a text. They are made when they are not
    /// there, and the schema stays: a version that does not know them opens the file as before, reads the texts, and what
    /// hangs on a message goes with it.
    /// </summary>
    private const string Added = """
        CREATE TABLE IF NOT EXISTS message_parts (
            message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            display TEXT,
            rich TEXT,
            image TEXT,
            actions TEXT
        );
        CREATE TABLE IF NOT EXISTS message_removed (
            message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            user TEXT NOT NULL,
            PRIMARY KEY (message, user)
        );
        CREATE TABLE IF NOT EXISTS message_answers (
            message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            user TEXT NOT NULL,
            choice TEXT NOT NULL,
            time TEXT NOT NULL,
            PRIMARY KEY (message, user)
        );
        CREATE TABLE IF NOT EXISTS message_seen (
            message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            user TEXT NOT NULL,
            time TEXT NOT NULL,
            PRIMARY KEY (message, user)
        );
        CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS message_images (
            sha256 TEXT PRIMARY KEY,
            type TEXT NOT NULL,
            width INTEGER NOT NULL,
            height INTEGER NOT NULL,
            size INTEGER NOT NULL,
            added TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            data BLOB NOT NULL
        )
        """;

    /// <summary>What came after those, in the same way: the messages chosen by telemetry, with their consoles as a JSON list.</summary>
    private const string Targets = """
        CREATE TABLE IF NOT EXISTS message_targets (
            message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            targets TEXT NOT NULL
        )
        """;

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteMessages(string path)
    {
        _file = new SqliteFile(path, "messages", Schema, Tables);
        try
        {
            foreach (var (last, tables) in new[] { ("message_images", Added), ("message_targets", Targets) })
            {
                if (!Has("SELECT 1 FROM sqlite_master WHERE name = $name", ("$name", last)))
                {
                    _file.Write(() =>
                    {
                        _file.Execute(tables.ReplaceLineEndings("\n"));
                        return 0;
                    });
                }
            }
        }
        catch
        {
            _file.Dispose();
            throw;
        }
    }

    private bool Has(string sql, params ReadOnlySpan<(string Name, object? Value)> values) => _file.Scalar<long>(sql, values) != 0;

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

    private static string? Written<T>(IReadOnlyList<T>? list, Func<T, JsonObject> json) =>
        list is null ? null : new JsonArray([.. list.Select(json)]).ToJsonString(Plain);

    private static List<T>? Listed<T>(string? text, Func<JsonElement, T> item)
    {
        if (text is null)
        {
            return null;
        }

        using var document = JsonDocument.Parse(text);
        return [.. document.RootElement.EnumerateArray().Select(item)];
    }

    private static JsonObject Json(StoredTarget target) =>
        new() { ["console"] = target.Console, ["homebrew"] = target.Homebrew, ["device"] = target.Device };

    private static StoredTarget Target(JsonElement kept) =>
        new(kept.GetProperty("console").GetString()!, kept.GetProperty("homebrew").GetString()!, kept.GetProperty("device").GetString()!);

    private static StoredMessage Read(SqliteDataReader row) => new(
        row.GetString(0), row.GetString(1), row.GetString(2), SqliteFile.Text(row, 3), row.GetString(4), SqliteFile.Time(row, 5), row.GetString(6))
    {
        Language = SqliteFile.Text(row, 7),
        ReplyTo = SqliteFile.Text(row, 8),
        Subject = SqliteFile.Text(row, 9) is { } kind && SqliteFile.Text(row, 10) is { } platform && SqliteFile.Text(row, 11) is { } ident
            ? new StoredSubject(kind, platform, ident)
            : null,
        Level = SqliteFile.Text(row, 12),
        Expires = row.IsDBNull(13) ? null : SqliteFile.Time(row, 13),
        Author = SqliteFile.Text(row, 14),
        Device = SqliteFile.Text(row, 15),
        Seq = row.GetInt64(16),
        Display = SqliteFile.Text(row, 17),
        Rich = Listed(SqliteFile.Text(row, 18), b => MessageBlock.FromJson(b)),
        Image = SqliteFile.Text(row, 19),
        Actions = Listed(SqliteFile.Text(row, 20), a => MessageAction.FromJson(a)),
    };

    /// <summary>The messages <c>m</c> that <paramref name="where"/> keeps, the oldest first.</summary>
    private List<StoredMessage> Where(string where, params ReadOnlySpan<(string Name, object? Value)> values) => _file.All(
        Read,
        "SELECT id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, subject_ident, "
            + "level, expires, author, device, seq, p.display, p.rich, p.image, p.actions "
            + "FROM messages m LEFT JOIN message_parts p ON p.message = m.id WHERE " + where + " ORDER BY seq",
        values);

    private StoredMessage? Find(string from, string by, string clientId) =>
        Where("sender = $from AND by = $by AND client_id = $client", ("$from", from), ("$by", by), ("$client", clientId)).FirstOrDefault();

    private long ReadUpTo(string user) => _file.Scalar<long>("SELECT seq FROM message_read WHERE user = $user", ("$user", user));

    /// <inheritdoc />
    public ValueTask<StoredMessage> AddAsync(
        StoredMessage message, IReadOnlyCollection<string> accounts, IReadOnlyList<StoredTarget>? targets = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        return ValueTask.FromResult(_file.Write(() =>
        {
            if (Find(message.From, message.By, message.ClientId) is { } old)
            {
                return old;
            }

            if (message.Image is { } image && !Has("UPDATE message_images SET used = 1 WHERE sha256 = $sha256 RETURNING 1", ("$sha256", image)))
            {
                throw new NoSuchImageException();
            }

            var seq = _file.Scalar<long>(
                """
                INSERT INTO messages (id, sender, by, user, client_id, created, body, language, reply_to, subject_kind,
                subject_platform, subject_ident, level, expires, author, device)
                VALUES ($id, $from, $by, $user, $client, $created, $body, $language, $reply_to, $kind, $platform, $ident, $level,
                $expires, $author, $device) RETURNING seq
                """,
                ("$id", message.Id), ("$from", message.From), ("$by", message.By), ("$user", message.User), ("$client", message.ClientId),
                ("$created", ServerTime.FormatRfc3339(message.Created)), ("$body", message.Body), ("$language", message.Language),
                ("$reply_to", message.ReplyTo), ("$kind", message.Subject?.Kind), ("$platform", message.Subject?.Platform),
                ("$ident", message.Subject?.Id), ("$level", message.Level),
                ("$expires", message.Expires is { } expires ? ServerTime.FormatRfc3339(expires) : null),
                ("$author", message.Author), ("$device", message.Device));
            if (message.User is null)
            {
                foreach (var user in accounts)
                {
                    _file.Execute("INSERT OR IGNORE INTO message_to VALUES ($message, $user)", ("$message", message.Id), ("$user", user));
                }
            }

            var (rich, actions) = (Written(message.Rich, b => b.ToJson()), Written(message.Actions, a => a.ToJson()));
            if ((message.Display ?? rich ?? message.Image ?? actions) is not null)
            {
                _file.Execute(
                    "INSERT INTO message_parts VALUES ($message, $display, $rich, $image, $actions)",
                    ("$message", message.Id), ("$display", message.Display), ("$rich", rich), ("$image", message.Image), ("$actions", actions));
            }

            if (Written(targets, Json) is { } chosen)
            {
                _file.Execute("INSERT INTO message_targets VALUES ($message, $targets)", ("$message", message.Id), ("$targets", chosen));
            }

            return message with { Seq = seq };
        }));
    }

    /// <inheritdoc />
    public ValueTask<StoredMessage?> FindAsync(string from, string by, string clientId, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Find(from, by, clientId));

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredMessage>> ViewAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredMessage>>(Where(
            "(user = $user AND NOT hidden) OR "
                + "(user IS NULL AND EXISTS (SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = $user))",
            ("$user", user)));

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredMessage>> EveryAsync(string? user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredMessage>>(user is null ? Where("1") : Where("user = $user", ("$user", user)));

    /// <inheritdoc />
    public ValueTask<long> ReadUpToAsync(string user, CancellationToken cancellationToken = default) => ValueTask.FromResult(ReadUpTo(user));

    /// <inheritdoc />
    public ValueTask<bool> MarkReadAsync(string user, long seq, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() =>
        {
            if (seq <= ReadUpTo(user))
            {
                return false;
            }

            _file.Execute(
                "INSERT INTO message_read VALUES ($user, $seq) ON CONFLICT(user) DO UPDATE SET seq = excluded.seq",
                ("$user", user), ("$seq", seq));
            return true;
        }));

    /// <inheritdoc />
    public ValueTask HideAsync(string user, string id, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("UPDATE messages SET hidden = 1 WHERE id = $id AND user = $user", ("$id", id), ("$user", user));
            if (Has("DELETE FROM message_to WHERE message = $id AND user = $user RETURNING 1", ("$id", id), ("$user", user)))
            {
                _file.Execute("INSERT INTO message_removed VALUES ($id, $user)", ("$id", id), ("$user", user));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask TrimAsync(string? user, int kept, CancellationToken cancellationToken = default)
    {
        _file.Execute(
            """
            DELETE FROM messages WHERE user IS $user AND seq <=
            (SELECT seq FROM messages WHERE user IS $user ORDER BY seq DESC LIMIT 1 OFFSET $kept)
            """,
            ("$user", user), ("$kept", kept));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask PurgeAsync(long until, long now, CancellationToken cancellationToken = default)
    {
        _file.Execute(
            "DELETE FROM messages WHERE created <= $until OR expires <= $now",
            ("$until", ServerTime.FormatRfc3339(until)), ("$now", ServerTime.FormatRfc3339(now)));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            foreach (var table in (string[])
                ["messages", "message_to", "message_read", "message_removed", "message_answers", "message_seen", "message_views"])
            {
                _file.Execute("DELETE FROM " + table + " WHERE user = $user", ("$user", user));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> AnswerAsync(string user, string id, string choice, long time, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() => Has(
            """
            INSERT INTO message_answers SELECT id, $user, $choice, $time FROM messages WHERE id = $id ON CONFLICT(message, user)
            DO UPDATE SET choice = excluded.choice, time = excluded.time WHERE choice != excluded.choice RETURNING 1
            """,
            ("$user", user), ("$choice", choice), ("$time", ServerTime.FormatRfc3339(time)), ("$id", id))));

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, string>> AnswersAsync(string user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyDictionary<string, string>>(_file.All(
            r => KeyValuePair.Create(r.GetString(0), r.GetString(1)), "SELECT message, choice FROM message_answers WHERE user = $user", ("$user", user))
            .ToDictionary(StringComparer.Ordinal));

    /// <inheritdoc />
    public ValueTask ShareViewsAsync(string user, bool share, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            foreach (var sql in share
                ? (string[])["INSERT OR IGNORE INTO message_views VALUES ($user)"]
                : ["DELETE FROM message_views WHERE user = $user", "DELETE FROM message_seen WHERE user = $user"])
            {
                _file.Execute(sql, ("$user", user));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    private bool Shares(string user) => Has("SELECT 1 FROM message_views WHERE user = $user", ("$user", user));

    /// <inheritdoc />
    public ValueTask<bool> SharesViewsAsync(string user, CancellationToken cancellationToken = default) => ValueTask.FromResult(Shares(user));

    /// <inheritdoc />
    public ValueTask StopViewsAsync(CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            _file.Execute("DELETE FROM message_views");
            _file.Execute("DELETE FROM message_seen");
            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask SawAsync(string user, IReadOnlyCollection<string> ids, long time, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ids);
        _file.Write(() =>
        {
            foreach (var id in Shares(user) ? ids : [])
            {
                _file.Execute(
                    "INSERT INTO message_seen SELECT id, $user, $time FROM messages WHERE id = $id ON CONFLICT(message, user) DO NOTHING",
                    ("$user", user), ("$time", ServerTime.FormatRfc3339(time)), ("$id", id));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredRecipient>> RecipientsAsync(string id, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<StoredRecipient>>(_file.All(
            r => new StoredRecipient(r.GetString(0), r.GetBoolean(1))
            {
                Seen = r.IsDBNull(2) ? null : SqliteFile.Time(r, 2),
                Choice = SqliteFile.Text(r, 3),
                Answered = r.IsDBNull(4) ? null : SqliteFile.Time(r, 4),
            },
            """
            SELECT u.user, v.user IS NOT NULL, s.time, a.choice, a.time FROM (
            SELECT user FROM messages WHERE id = $id AND user IS NOT NULL UNION
            SELECT user FROM message_to WHERE message = $id UNION
            SELECT user FROM message_removed WHERE message = $id) u
            LEFT JOIN message_views v ON v.user = u.user
            LEFT JOIN message_seen s ON s.message = $id AND s.user = u.user
            LEFT JOIN message_answers a ON a.message = $id AND a.user = u.user ORDER BY u.user
            """,
            ("$id", id)));

    private List<(string Message, List<StoredTarget> Targets)> TargetsOf(string? user) => _file.All(
        r => (r.GetString(0), Listed(r.GetString(1), Target)!),
        "SELECT t.message, t.targets FROM message_targets t JOIN messages m ON m.id = t.message WHERE $user IS NULL OR m.user = $user",
        ("$user", user));

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>>> TargetsAsync(string? user, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>>>(
            TargetsOf(user).ToDictionary(t => t.Message, t => (IReadOnlyList<StoredTarget>)t.Targets, StringComparer.Ordinal));

    /// <inheritdoc />
    public ValueTask UntargetAsync(TelemetryKey? key, CancellationToken cancellationToken = default)
    {
        _file.Write(() =>
        {
            foreach (var (message, targets) in TargetsOf(key?.User))
            {
                if (targets.RemoveAll(t => key is null || (t.Console == key.Console && t.Homebrew == key.Homebrew)) > 0)
                {
                    _file.Execute(
                        "UPDATE message_targets SET targets = $targets WHERE message = $message",
                        ("$targets", Written(targets, Json)), ("$message", message));
                }
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask KeepImageAsync(StoredImage image, ReadOnlyMemory<byte> data, long time, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(image);
        _file.Execute(
            """
            INSERT INTO message_images (sha256, type, width, height, size, added, data)
            VALUES ($sha256, $type, $width, $height, $size, $added, $data) ON CONFLICT(sha256) DO UPDATE SET added = excluded.added
            """,
            ("$sha256", image.Sha256), ("$type", image.Type), ("$width", image.Width), ("$height", image.Height), ("$size", image.Size),
            ("$added", ServerTime.FormatRfc3339(time)), ("$data", data.ToArray()));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<StoredImage?> ImageAsync(string sha256, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.All(
            r => new StoredImage(r.GetString(0), r.GetString(1), r.GetInt64(2), r.GetInt64(3), r.GetInt64(4)),
            "SELECT sha256, type, width, height, size FROM message_images WHERE sha256 = $sha256",
            ("$sha256", sha256)).FirstOrDefault());

    /// <inheritdoc />
    public ValueTask<byte[]?> ImageDataAsync(string sha256, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.All(
            r => r.GetFieldValue<byte[]>(0), "SELECT data FROM message_images WHERE sha256 = $sha256", ("$sha256", sha256)).FirstOrDefault());

    /// <inheritdoc />
    public ValueTask SweepImagesAsync(long before, CancellationToken cancellationToken = default)
    {
        _file.Execute(
            """
            DELETE FROM message_images WHERE (used OR added < $before) AND NOT EXISTS
            (SELECT 1 FROM message_parts p WHERE p.image = message_images.sha256)
            """,
            ("$before", ServerTime.FormatRfc3339(before)));
        return ValueTask.CompletedTask;
    }
}
