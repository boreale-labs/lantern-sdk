// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// The accounts, their devices' tokens and the invitations in one SQLite file, which survives a restart: give it to
/// <see cref="ServerAuth"/> as its accounts, its tokens and its <see cref="ServerAuth.Admin"/>, and dispose it once the server
/// no longer uses it. The file is the one of the Python, TypeScript and Dart libraries.
/// </summary>
/// <remarks>
/// A token is kept by its hash, never itself. An invitation's code is kept as it was shown, since an administrator may see it
/// again (SPEC.md § 5.7): the file is readable by its owner alone (on Unix). A device goes with its account, and so do the
/// account's invitations; an account's scopes cut back are cut back on its devices too, for good.
/// </remarks>
public sealed class SqliteAccounts : IAccounts, IAccountAdmin, ITokens, IDeviceHolds, IAccountSuspensions, IDisposable
{
    private const long Schema = 2;

    private const string Tables = """
        CREATE TABLE users (
            name TEXT PRIMARY KEY,
            scopes TEXT NOT NULL,
            state TEXT NOT NULL,
            created TEXT NOT NULL,
            rating_cap TEXT
        );
        CREATE TABLE devices (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
            device TEXT NOT NULL,
            scopes TEXT NOT NULL,
            created TEXT NOT NULL,
            key BLOB,
            rating_cap TEXT,
            invitation TEXT,
            expires TEXT,
            last_used TEXT,
            suspended INTEGER NOT NULL DEFAULT 0,
            app TEXT
        );
        CREATE INDEX devices_by_user ON devices(user);
        CREATE TABLE invitations (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
            scopes TEXT NOT NULL,
            expires TEXT NOT NULL,
            devices INTEGER NOT NULL,
            used INTEGER NOT NULL,
            rating_cap TEXT,
            note TEXT,
            created TEXT NOT NULL
        )
        """;

    // Made at every open rather than with a new schema: a file of schema 2 gains it, and an older library leaves it be.
    private const string HoldsTable = """
        CREATE TABLE IF NOT EXISTS holds (
            id TEXT PRIMARY KEY,
            user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
            device TEXT NOT NULL,
            key BLOB NOT NULL,
            created TEXT NOT NULL
        )
        """;

    private const string User = "name, scopes, state, created, rating_cap, suspension";

    private const string Device = "id, token_hash, user, device, scopes, created, key, rating_cap, invitation, expires, last_used, suspended, app, suspension";

    private const string Invitation = "id, code, user, scopes, expires, devices, used, rating_cap, note, created";

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly SqliteFile _file;

    /// <summary>Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix).</summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteAccounts(string path)
    {
        _file = new SqliteFile(path, "accounts", Schema, Tables);
        try
        {
            // Each write is on the disk when it is answered: a token that was revoked does not come back after a power cut
            _file.Execute("PRAGMA synchronous = FULL");
            // One text in the file, however git wrote the source out. Before the columns a file may lack are looked at
            _file.Execute(HoldsTable.ReplaceLineEndings("\n"));
            if (Behind())
            {
                _file.Write(() =>
                {
                    // Looked at again under the lock: another process may just have done it
                    TakeUp();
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

    // A file of schema 1, from before an account had a rating cap and a device could be held back, and one of schema 2 from
    // before some column, which an older version or the library of another language may still write: each goes when none is
    // left to open. Added without a new schema: whoever does not know one reads the rest as before.

    private static readonly (string Table, string Column, string Type)[] Later =
    [
        ("users", "rating_cap", "TEXT"), ("devices", "suspended", "INTEGER NOT NULL DEFAULT 0"), ("devices", "app", "TEXT"),
        ("users", "suspension", "TEXT"), ("devices", "suspension", "TEXT"), ("holds", "until", "TEXT"),
    ];

    private bool Has(string table, string column) =>
        _file.Scalar<long>("SELECT 1 FROM pragma_table_info($table) WHERE name = $column", ("$table", table), ("$column", column)) == 1;

    private bool Behind() => _file.Scalar<long>("PRAGMA user_version") < Schema || Later.Any(c => !Has(c.Table, c.Column));

    private void TakeUp()
    {
        foreach (var (table, column, type) in Later)
        {
            if (!Has(table, column))
            {
                _file.Execute($"ALTER TABLE {table} ADD COLUMN {column} {type}");
            }
        }

        _file.Execute(FormattableString.Invariant($"PRAGMA user_version = {Schema}"));
    }

    // What is kept as JSON.

    private static string Json(IReadOnlyList<string> scopes) => JsonSerializer.Serialize(scopes, Plain);

    private static string? Json(JsonObject? document) => document?.ToJsonString(Plain);

    private static string[] Scopes(SqliteDataReader row, int column) => JsonSerializer.Deserialize<string[]>(row.GetString(column)) ?? [];

    private static T? Document<T>(SqliteDataReader row, int column, Func<JsonElement, string, T> read)
        where T : class
    {
        if (SqliteFile.Text(row, column) is not { } text)
        {
            return null;
        }

        using var document = JsonDocument.Parse(text);
        return read(document.RootElement, "a store's file");
    }

    // A suspension as every language keeps it: absent keys are left out, and `messages` is there when false alone.

    private static string? Json(KeptSuspension? kept)
    {
        if (kept is null)
        {
            return null;
        }

        var o = new JsonObject();
        if (kept.Reason is { } reason)
        {
            o["reason"] = reason;
        }

        if (kept.Language is { } language)
        {
            o["language"] = language;
        }

        if (kept.Until is { } until)
        {
            o["until"] = ServerTime.FormatRfc3339(until);
        }

        if (!kept.Messages)
        {
            o["messages"] = false;
        }

        return Json(o);
    }

    private static KeptSuspension? SuspensionOf(SqliteDataReader row, int column)
    {
        if (SqliteFile.Text(row, column) is not { } text)
        {
            return null;
        }

        using var document = JsonDocument.Parse(text);
        var root = document.RootElement;
        string? Member(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        return new KeptSuspension
        {
            Reason = Member("reason"),
            Language = Member("language"),
            Until = Member("until") is { } until ? ServerTime.ParseRfc3339(until) : null,
            Messages = !(root.TryGetProperty("messages", out var messages) && messages.ValueKind == JsonValueKind.False),
        };
    }

    private static AccountInfo UserOf(SqliteDataReader row) => new(row.GetString(0), Scopes(row, 1))
    {
        Frozen = row.GetString(2) == "frozen",
        Created = SqliteFile.Time(row, 3),
        RatingCap = Document(row, 4, RatingCap.FromJson),
        Suspension = row.GetString(2) == "frozen" ? SuspensionOf(row, 5) : null,
    };

    private static (string Hash, TokenRecord Record) DeviceOf(SqliteDataReader row) => (row.GetString(1), new TokenRecord
    {
        Id = row.GetString(0),
        Account = row.GetString(2),
        Device = row.GetString(3),
        Scopes = Scopes(row, 4),
        Created = SqliteFile.Time(row, 5),
        Key = row.IsDBNull(6) ? null : row.GetFieldValue<byte[]>(6),
        RatingCap = Document(row, 7, RatingCap.FromJson),
        Invitation = SqliteFile.Text(row, 8),
        Expires = SqliteFile.OptionalTime(row, 9),
        LastUsed = SqliteFile.OptionalTime(row, 10),
        Suspended = row.GetInt64(11) != 0,
        App = Document(row, 12, ClientApp.FromJson),
        Suspension = row.GetInt64(11) != 0 ? SuspensionOf(row, 13) : null,
    });

    private static AccountInvitation InvitationOf(SqliteDataReader row) => new()
    {
        Id = row.GetString(0),
        Code = row.GetString(1),
        User = row.GetString(2),
        Scopes = Scopes(row, 3),
        Expires = SqliteFile.Time(row, 4),
        Devices = row.GetInt32(5),
        Used = row.GetInt32(6),
        RatingCap = Document(row, 7, RatingCap.FromJson),
        Note = SqliteFile.Text(row, 8),
        Created = SqliteFile.Time(row, 9),
    };

    // The accounts.

    private AccountInfo? Account(string name) =>
        _file.All(UserOf, $"SELECT {User} FROM users WHERE name = $name", ("$name", name)).SingleOrDefault();

    /// <inheritdoc />
    public ValueTask<AccountInfo?> AccountAsync(string name, CancellationToken cancellationToken = default) => ValueTask.FromResult(Account(name));

    /// <summary>The accounts, by name.</summary>
    public ValueTask<IReadOnlyList<AccountInfo>> UsersAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<AccountInfo>>(_file.All(UserOf, $"SELECT {User} FROM users ORDER BY name"));

    /// <inheritdoc />
    public ValueTask CreateUserAsync(AccountInfo account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        var made = _file.Execute(
            $"INSERT INTO users ({User}) VALUES ($name, $scopes, $state, $created, $cap, $suspension) ON CONFLICT (name) DO NOTHING",
            ("$name", account.Name),
            ("$scopes", Json(account.Scopes)),
            ("$state", State(account.Frozen)),
            ("$created", ServerTime.FormatRfc3339(account.Created ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds())),
            ("$cap", Json(account.RatingCap?.ToJson())),
            ("$suspension", account.Frozen ? Json(account.Suspension) : null));
        return made > 0 ? ValueTask.CompletedTask : throw new AdminException(AdminFailure.Exists);
    }

    private static string State(bool frozen) => frozen ? "frozen" : "active";

    /// <summary>
    /// Freezes or thaws an account (when <paramref name="frozen"/> is given) and gives it <paramref name="scopes"/> (when given),
    /// which cut back those of its devices; <c>null</c> for an unknown name.
    /// </summary>
    public ValueTask<AccountInfo?> UpdateUserAsync(string name, bool? frozen = null, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Update(name, frozen, null, scopes));

    /// <summary>
    /// Freezes the account with <paramref name="suspension"/>, which replaces the one it had, and gives it
    /// <paramref name="scopes"/> (when given); <c>null</c> for an unknown name.
    /// </summary>
    public ValueTask<AccountInfo?> SuspendUserAsync(string name, KeptSuspension suspension, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(suspension);
        return ValueTask.FromResult(Update(name, true, suspension, scopes));
    }

    private AccountInfo? Update(string name, bool? frozen, KeptSuspension? suspension, IReadOnlyList<string>? scopes) =>
        _file.Write(() =>
        {
            if (frozen is { } state)
            {
                _file.Execute(
                    "UPDATE users SET state = $state, suspension = $suspension WHERE name = $name",
                    ("$state", State(state)),
                    ("$suspension", Json(suspension)),
                    ("$name", name));
            }

            if (scopes is not null)
            {
                _file.Execute("UPDATE users SET scopes = $scopes WHERE name = $name", ("$scopes", Json(scopes)), ("$name", name));
                foreach (var (id, held) in _file.All(row => (row.GetString(0), Scopes(row, 1)), "SELECT id, scopes FROM devices WHERE user = $name", ("$name", name)))
                {
                    _file.Execute("UPDATE devices SET scopes = $scopes WHERE id = $id", ("$scopes", Json([.. held.Where(scopes.Contains)])), ("$id", id));
                }
            }

            return Account(name);
        });

    /// <summary>
    /// Gives the account <paramref name="name"/> the most it may see of what is rated (SPEC.md § 5.6), or lifts that with
    /// <c>null</c>; <c>false</c> for an unknown name.
    /// </summary>
    public bool SetRatingCap(string name, RatingCap? cap) =>
        _file.Execute("UPDATE users SET rating_cap = $cap WHERE name = $name", ("$cap", Json(cap?.ToJson())), ("$name", name)) > 0;

    /// <summary>
    /// Deletes the account, its devices and its invitations; <c>false</c> for an unknown name.
    /// <see cref="LanternServer.DeleteAccountAsync"/> also erases what the other stores have of it.
    /// </summary>
    public ValueTask<bool> DeleteUserAsync(string name, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Execute("DELETE FROM users WHERE name = $name", ("$name", name)) > 0);

    // The devices.

    /// <summary>Keeps <paramref name="record"/> under <paramref name="hash"/>; its account must be in this file.</summary>
    public ValueTask InsertAsync(string hash, TokenRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        _file.Execute(
            $"""
            INSERT INTO devices ({Device})
            VALUES ($id, $hash, $user, $device, $scopes, $created, $key, $cap, $invitation, $expires, $last_used, $suspended, $app, $suspension)
            ON CONFLICT (token_hash) DO UPDATE SET id = excluded.id, user = excluded.user, device = excluded.device,
            scopes = excluded.scopes, created = excluded.created, key = excluded.key, rating_cap = excluded.rating_cap,
            invitation = excluded.invitation, expires = excluded.expires, last_used = excluded.last_used,
            suspended = excluded.suspended, app = excluded.app, suspension = excluded.suspension
            """,
            ("$id", record.Id),
            ("$hash", hash),
            ("$user", record.Account),
            ("$device", record.Device),
            ("$scopes", Json(record.Scopes)),
            ("$created", ServerTime.FormatRfc3339(record.Created)),
            ("$key", record.Key),
            ("$cap", Json(record.RatingCap?.ToJson())),
            ("$invitation", record.Invitation),
            ("$expires", SqliteFile.TimeText(record.Expires)),
            ("$last_used", SqliteFile.TimeText(record.LastUsed)),
            ("$suspended", record.Suspended ? 1 : 0),
            ("$app", Json(record.App?.ToJson())),
            ("$suspension", record.Suspended ? Json(record.Suspension) : null));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<TokenRecord?> FindAsync(string hash, CancellationToken cancellationToken = default) => ValueTask.FromResult<TokenRecord?>(
        _file.All(DeviceOf, $"SELECT {Device} FROM devices WHERE token_hash = $hash", ("$hash", hash)).SingleOrDefault().Record);

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<(string Hash, TokenRecord Record)>> ListAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<(string, TokenRecord)>>(_file.All(DeviceOf, $"SELECT {Device} FROM devices ORDER BY rowid"));

    /// <inheritdoc />
    public ValueTask<bool> RevokeAsync(string hash, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Execute("DELETE FROM devices WHERE token_hash = $hash", ("$hash", hash)) > 0);

    /// <inheritdoc />
    public ValueTask<TokenRecord?> UpdateAsync(string id, string? device = null, ClientApp? app = null, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Write(() =>
        {
            _file.Execute(
                "UPDATE devices SET device = COALESCE($device, device), app = COALESCE($app, app) WHERE id = $id",
                ("$device", device),
                ("$app", Json(app?.ToJson())),
                ("$id", id));
            return (TokenRecord?)_file.All(DeviceOf, $"SELECT {Device} FROM devices WHERE id = $id", ("$id", id)).SingleOrDefault().Record;
        }));

    /// <inheritdoc />
    public ValueTask UsedAsync(string id, long usedAt, CancellationToken cancellationToken = default)
    {
        _file.Execute("UPDATE devices SET last_used = $time WHERE id = $id", ("$time", ServerTime.FormatRfc3339(usedAt)), ("$id", id));
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Holds back the device <paramref name="id"/> (<see cref="TokenRecord.Id"/>), with no reason, or lifts that: its
    /// <see cref="TokenRecord.Suspended"/>. <c>false</c> for an unknown device.
    /// </summary>
    public bool SetSuspended(string id, bool suspended) => SetSuspended(id, suspended, null);

    /// <summary>
    /// The same, with why (SPEC.md § 5.11): <paramref name="suspension"/> replaces the one the device had, and lifting erases
    /// it (L-5.11-13).
    /// </summary>
    public bool SetSuspended(string id, bool suspended, KeptSuspension? suspension) => _file.Execute(
        "UPDATE devices SET suspended = $suspended, suspension = $suspension WHERE id = $id",
        ("$suspended", suspended ? 1 : 0),
        ("$suspension", suspended ? Json(suspension) : null),
        ("$id", id)) > 0;

    // The holds.

    /// <inheritdoc />
    public ValueTask HoldAsync(TokenRecord device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        if (device.Key is { } key)
        {
            _file.Execute(
                "INSERT OR REPLACE INTO holds (id, user, device, key, created, until) VALUES ($id, $user, $device, $key, $created, $until)",
                ("$id", device.Id),
                ("$user", device.Account),
                ("$device", device.Device),
                ("$key", key),
                ("$created", ServerTime.FormatRfc3339(DateTimeOffset.UtcNow.ToUnixTimeSeconds())),
                ("$until", SqliteFile.TimeText(device.Suspension?.Until)));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<DeviceHold>> HoldsAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<DeviceHold>>(_file.All(
            row => new DeviceHold(row.GetString(0), row.GetString(1), row.GetString(2), row.GetFieldValue<byte[]>(3), SqliteFile.Time(row, 4))
            {
                Until = SqliteFile.OptionalTime(row, 5),
            },
            "SELECT id, user, device, key, created, until FROM holds ORDER BY created, id"));

    /// <inheritdoc />
    public ValueTask<bool> ReleaseHoldAsync(string id, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Execute("DELETE FROM holds WHERE id = $id", ("$id", id)) > 0);

    /// <inheritdoc />
    public ValueTask<bool> KeySuspendedAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var sought = key.ToArray();
        return ValueTask.FromResult(
            _file.All(row => SqliteFile.OptionalTime(row, 0), "SELECT until FROM holds WHERE key = $key", ("$key", sought)).Any(until => !(until <= now))
            || _file.All(row => SuspensionOf(row, 0), "SELECT suspension FROM devices WHERE key = $key AND suspended <> 0", ("$key", sought))
                .Any(kept => kept?.Over(now) != true));
    }

    // The invitations.

    private List<AccountInvitation> Invitations() => _file.All(InvitationOf, $"SELECT {Invitation} FROM invitations ORDER BY rowid");

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AccountInvitation>> InvitationsAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<AccountInvitation>>(Invitations());

    /// <inheritdoc />
    public ValueTask CreateInvitationAsync(AccountInvitation invitation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        _file.Execute(
            $"INSERT INTO invitations ({Invitation}) VALUES ($id, $code, $user, $scopes, $expires, $devices, $used, $cap, $note, $created)",
            ("$id", invitation.Id),
            ("$code", invitation.Code),
            ("$user", invitation.User),
            ("$scopes", Json(invitation.Scopes)),
            ("$expires", ServerTime.FormatRfc3339(invitation.Expires)),
            ("$devices", invitation.Devices),
            ("$used", invitation.Used),
            ("$cap", Json(invitation.RatingCap?.ToJson())),
            ("$note", invitation.Note),
            ("$created", ServerTime.FormatRfc3339(invitation.Created)));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> RevokeInvitationAsync(string id, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(_file.Execute("DELETE FROM invitations WHERE id = $id", ("$id", id)) > 0);

    /// <inheritdoc />
    public ValueTask<AccountInvitation?> RedeemAsync(string code, long now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        var wanted = Encoding.UTF8.GetBytes(code);
        return ValueTask.FromResult(_file.Write(() =>
        {
            // Every code is compared, in time that tells nothing of which matched
            AccountInvitation? found = null;
            foreach (var invitation in Invitations())
            {
                if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(PairingText.Typed(invitation.Code)), wanted))
                {
                    found = invitation;
                }
            }

            if (found is null || !found.Redeemable(now))
            {
                return null;
            }

            _file.Execute("UPDATE invitations SET used = used + 1 WHERE id = $id", ("$id", found.Id));
            return found with { Used = found.Used + 1 };
        }));
    }
}
