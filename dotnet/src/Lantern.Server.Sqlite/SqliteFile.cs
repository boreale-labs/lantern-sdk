// SPDX-License-Identifier: MIT

using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Lantern.Server;

/// <summary>
/// One SQLite file of a store, over one connection: what this process does to it is done in turn. The layouts are those
/// of the Python, TypeScript, Rust and Go libraries, versioned by <c>user_version</c>.
/// <para>
/// The stores do not look at the cancellation token they are given: each call takes a moment, and what a device did is
/// kept even when it hung up before the answer.
/// </para>
/// </summary>
internal sealed class SqliteFile : IDisposable
{
    /// <summary>How long an opening or a write waits for another one, in seconds.</summary>
    private const int Patience = 5;

    /// <summary>
    /// Held while a file is made: on Unix, closing it would drop the locks that another opening of it in this process
    /// has just taken.
    /// </summary>
    private static readonly Lock Creating = new();

    private readonly Lock _lock = new();
    private readonly SqliteConnection _db;
    private readonly bool _erases;

    /// <summary>
    /// Opens the file, and makes the tables in one that has none. With <paramref name="erases"/>, what is erased leaves the file
    /// too: its pages are overwritten, and its log is emptied after each write; with <paramref name="overwrites"/> alone, its
    /// owner empties the log (<see cref="EmptyLog"/>) when that matters.
    /// </summary>
    internal SqliteFile(string path, string what, long schema, string tables, bool erases = false, bool overwrites = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        path = Path.GetFullPath(path); // which SQLite cannot take for a URI or for ":memory:"
        CreatePrivate(path);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWrite,
            ForeignKeys = true, // an announcement's accounts go with it
            Pooling = false,    // closed when the store is
            DefaultTimeout = Patience,
        }.ConnectionString);
        _erases = erases;
        try
        {
            _db.Open();

            // None of this writes: a file of a newer version is still as it was when it is refused. In WAL, NORMAL syncs
            // at checkpoints, not at each commit: a crash may lose the last commits but never corrupts the file.
            Execute(string.Create(CultureInfo.InvariantCulture, $"PRAGMA busy_timeout = {Patience * 1000}; PRAGMA synchronous = NORMAL"));
            if (erases || overwrites)
            {
                Execute("PRAGMA secure_delete = ON");
            }

            Version(what, schema);

            // SQLite refuses this one at once, whatever its busy timeout, when another connection turns the log on or makes
            // its tables at the same moment: Microsoft.Data.Sqlite tries it again, as any command, for DefaultTimeout
            Execute("PRAGMA journal_mode = WAL");
            Write(() =>
            {
                // Read again under the lock: another process may just have made the tables
                if (Version(what, schema) == 0)
                {
                    // SQLite keeps this text as it is given: the same bytes wherever the source was checked out
                    tables = tables.ReplaceLineEndings("\n");
                    Execute(string.Create(CultureInfo.InvariantCulture, $"{tables}\n;\nPRAGMA user_version = {schema}"));
                }

                return 0;
            });
        }
        catch
        {
            _db.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _db.Dispose();
        }
    }

    /// <summary>
    /// Makes the file when it is not there, readable by its owner alone (on Unix). A link in its place is refused:
    /// SQLite would open, or make, what it points to.
    /// </summary>
    private static void CreatePrivate(string path)
    {
        // Another process may open the file as soon as it is there: nothing of it is kept from it
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.ReadWrite | FileShare.Delete };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        lock (Creating)
        {
            var file = new FileInfo(path);
            try
            {
                if (!file.Exists && file.LinkTarget is null)
                {
                    new FileStream(path, options).Dispose(); // CreateNew follows no link
                    return;
                }
            }
            catch (IOException) when (File.Exists(path))
            {
                file.Refresh(); // made meanwhile
            }

            if (file.LinkTarget is not null)
            {
                throw new IOException(path + " is a link: a store is not opened there");
            }
        }
    }

    private long Version(string what, long schema)
    {
        var found = Scalar<long>("PRAGMA user_version");
        return found <= schema ? found : throw new StoreSchemaException(what, found, schema);
    }

    /// <summary>Everything <paramref name="change"/> does, or nothing: a write transaction taken at once.</summary>
    internal T Write<T>(Func<T> change)
    {
        lock (_lock)
        {
            using var transaction = _db.BeginTransaction(deferred: false);
            var result = change();
            transaction.Commit();
            transaction.Dispose();
            if (_erases)
            {
                EmptyLog();
            }

            return result;
        }
    }

    /// <summary>Has what was erased leave the log too; another connection that reads puts it off, no more.</summary>
    internal void EmptyLog() => Execute("PRAGMA wal_checkpoint(TRUNCATE)");

    /// <summary>What <paramref name="read"/> reads is of one moment, whatever other connections write; it waits for none of them.</summary>
    internal T Read<T>(Func<T> read)
    {
        lock (_lock)
        {
            using var transaction = _db.BeginTransaction(deferred: true);
            return read();
        }
    }

    /// <summary>One statement, or several, that give nothing; how many rows they changed.</summary>
    internal int Execute(string sql, params ReadOnlySpan<(string Name, object? Value)> values)
    {
        lock (_lock)
        {
            using var command = Command(sql, values);
            return command.ExecuteNonQuery();
        }
    }

    /// <summary>The first column of the first row, or <c>default</c> when there is no row.</summary>
    internal T? Scalar<T>(string sql, params ReadOnlySpan<(string Name, object? Value)> values)
    {
        lock (_lock)
        {
            using var command = Command(sql, values);
            return command.ExecuteScalar() is T value ? value : default;
        }
    }

    /// <summary>Every row of a query, as <paramref name="read"/> reads it.</summary>
    internal List<T> All<T>(Func<SqliteDataReader, T> read, string sql, params ReadOnlySpan<(string Name, object? Value)> values)
    {
        lock (_lock)
        {
            using var command = Command(sql, values);
            using var rows = command.ExecuteReader();
            var found = new List<T>();
            while (rows.Read())
            {
                found.Add(read(rows));
            }

            return found;
        }
    }

    private SqliteCommand Command(string sql, ReadOnlySpan<(string Name, object? Value)> values)
    {
        var command = _db.CreateCommand(); // in the transaction under way, if any
        command.CommandText = sql;
        foreach (var (name, value) in values)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return command;
    }

    /// <summary>An optional text of a row.</summary>
    internal static string? Text(SqliteDataReader row, int column) => row.IsDBNull(column) ? null : row.GetString(column);

    /// <summary>An optional time of a row.</summary>
    internal static long? OptionalTime(SqliteDataReader row, int column) => row.IsDBNull(column) ? null : Time(row, column);

    /// <summary>An optional time, as it is kept.</summary>
    internal static string? TimeText(long? time) => time is { } t ? ServerTime.FormatRfc3339(t) : null;

    /// <summary>A time of a row, kept in RFC 3339, which sorts as text.</summary>
    internal static long Time(SqliteDataReader row, int column)
    {
        var text = row.GetString(column);
        return ServerTime.ParseRfc3339(text) ?? throw new InvalidDataException("A store's file has a time that is none: " + text);
    }
}
