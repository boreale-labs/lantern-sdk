// SPDX-License-Identifier: MIT

using System.Globalization;

namespace Lantern.Server;

/// <summary>
/// What the files of <see cref="SqliteEvents"/> and <see cref="SqliteJournal"/> share: a table <c>events</c> whose rows have a
/// <c>position</c>, and a table <c>meta</c> that says the epoch, the last position given and the last one dropped.
/// </summary>
internal sealed class SqlitePositions : IDisposable
{
    internal const string Meta = "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);\n";

    /// <summary>Opens the file at <paramref name="path"/>, whose tables are <see cref="Meta"/> and <paramref name="events"/>.</summary>
    internal SqlitePositions(string path, string what, long schema, string events, bool overwrites = false)
    {
        File = new SqliteFile(path, what, schema, Meta + events, overwrites: overwrites);
        try
        {
            Epoch = File.Write(() =>
            {
                File.Execute("INSERT OR IGNORE INTO meta VALUES ('epoch', lower(hex(randomblob(4)))), ('seq', '0'), ('floor', '0')");
                return Value("epoch");
            });
        }
        catch
        {
            File.Dispose();
            throw;
        }
    }

    internal SqliteFile File { get; }

    /// <summary>The same for the life of the file.</summary>
    internal string Epoch { get; }

    /// <summary>The last position given, 0 before the first.</summary>
    internal int Last => Number("seq");

    /// <summary>The last position dropped, 0 before one is.</summary>
    internal int Floor => Number("floor");

    public void Dispose() => File.Dispose();

    /// <summary>Has <paramref name="insert"/> write the row of the next position, and keeps the last <paramref name="keep"/> alone.</summary>
    internal T Add<T>(Func<int, T> insert, int keep) => File.Write(() =>
    {
        var position = Last + 1;
        var added = insert(position);
        Set("seq", position);

        // Never back, when more are kept than before: those are gone
        var cut = Math.Max(position - keep, Floor);
        File.Execute("DELETE FROM events WHERE position <= $cut", ("$cut", cut));
        Set("floor", cut);
        return added;
    });

    private string Value(string key) =>
        File.Scalar<string>("SELECT value FROM meta WHERE key = $key", ("$key", key))
        ?? throw new InvalidDataException("A store's file lacks its " + key);

    private int Number(string key) => int.Parse(Value(key), NumberStyles.None, CultureInfo.InvariantCulture);

    private void Set(string key, int value) =>
        File.Execute("UPDATE meta SET value = $value WHERE key = $key", ("$key", key), ("$value", value.ToString(CultureInfo.InvariantCulture)));
}
