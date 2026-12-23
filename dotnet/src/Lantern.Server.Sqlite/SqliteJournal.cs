// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// An <see cref="IChangeLog"/> in a SQLite file, which survives a restart: a client's <c>since</c> token stays good, and gets
/// what changed meanwhile. For a library that is a database of its own, which records each of its changes here and reads them
/// back for its <see cref="IJournal"/>, or for a <see cref="MemoryLibrary"/>. Dispose it once the server no longer uses it. The
/// file is the one of the Python and TypeScript libraries.
/// </summary>
/// <remarks>
/// It knows what is recorded, nothing else: what left the library while the server was stopped is for the application to
/// record (<see cref="Record"/>), or clients keep it.
/// </remarks>
public sealed class SqliteJournal : IChangeLog, IDisposable
{
    private const string Table = """
        CREATE TABLE events (
            position INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            key TEXT NOT NULL,
            platform TEXT NOT NULL
        )
        """;

    private readonly SqlitePositions _positions;
    private readonly int _keep;

    /// <summary>
    /// Opens the file at <paramref name="path"/>, made when it is not there, readable by its owner alone (on Unix). The last
    /// <paramref name="keep"/> changes are kept.
    /// </summary>
    /// <exception cref="StoreSchemaException">A newer version wrote it: it is left as it is.</exception>
    /// <exception cref="IOException">A link is there: it is not followed.</exception>
    public SqliteJournal(string path, int keep = MemoryJournal.DefaultKeep)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        _keep = keep;
        _positions = new SqlitePositions(path, "journal", 1, Table);
    }

    /// <inheritdoc />
    public string Epoch => _positions.Epoch;

    /// <inheritdoc />
    public int Position => _positions.Last;

    /// <inheritdoc />
    public int Oldest => _positions.Floor;

    /// <summary>Closes the file.</summary>
    public void Dispose() => _positions.Dispose();

    /// <inheritdoc />
    public void Record(string kind, string key, string platform)
    {
        ArgumentNullException.ThrowIfNull(kind);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(platform);
        _positions.Add(
            position => _positions.File.Execute(
                "INSERT INTO events (position, kind, key, platform) VALUES ($position, $kind, $key, $platform)",
                ("$position", position),
                ("$kind", kind),
                ("$key", key),
                ("$platform", platform)),
            _keep);
    }

    /// <inheritdoc />
    public IReadOnlyList<LoggedChange> Since(int after, string? platform) =>
        _positions.File.All(
            row => new LoggedChange(row.GetString(0), row.GetString(1), row.GetString(2)),
            "SELECT kind, key, platform FROM events WHERE position > $after AND ($platform IS NULL OR platform = $platform) ORDER BY position",
            ("$after", after),
            ("$platform", platform));
}
