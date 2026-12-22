// SPDX-License-Identifier: MIT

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

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteMessages(string path) => _file = new SqliteFile(path, "messages", Schema, Tables);

    /// <summary>Closes the file.</summary>
    public void Dispose() => _file.Dispose();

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
    };

    /// <summary>The messages <c>m</c> that <paramref name="where"/> keeps, the oldest first.</summary>
    private List<StoredMessage> Where(string where, params ReadOnlySpan<(string Name, object? Value)> values) => _file.All(
        Read,
        "SELECT id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, subject_ident, "
            + "level, expires, author, device, seq FROM messages m WHERE " + where + " ORDER BY seq",
        values);

    private StoredMessage? Find(string from, string by, string clientId) =>
        Where("sender = $from AND by = $by AND client_id = $client", ("$from", from), ("$by", by), ("$client", clientId)).FirstOrDefault();

    private long ReadUpTo(string user) => _file.Scalar<long>("SELECT seq FROM message_read WHERE user = $user", ("$user", user));

    /// <inheritdoc />
    public ValueTask<StoredMessage> AddAsync(StoredMessage message, IReadOnlyCollection<string> accounts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        return ValueTask.FromResult(_file.Write(() =>
        {
            if (Find(message.From, message.By, message.ClientId) is { } old)
            {
                return old;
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
            _file.Execute("DELETE FROM message_to WHERE message = $id AND user = $user", ("$id", id), ("$user", user));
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
            foreach (var table in (string[])["messages", "message_to", "message_read"])
            {
                _file.Execute("DELETE FROM " + table + " WHERE user = $user", ("$user", user));
            }

            return 0;
        });
        return ValueTask.CompletedTask;
    }
}
