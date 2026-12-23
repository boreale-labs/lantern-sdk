// SPDX-License-Identifier: MIT

using Lantern.Server;

namespace Lantern.Tests;

/// <summary>A new folder, deleted with what it holds.</summary>
internal sealed class TempFolder : IDisposable
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("lantern-stores");

    public string Path => _folder.FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => _folder.Delete(recursive: true);
}

/// <summary>Empty stores of activity, messages and telemetry, in memory or in files: a test of what a store does runs over both.</summary>
internal sealed class Stores : IDisposable
{
    private readonly TempFolder _folder = new();

    public Stores(bool inFile)
    {
        Activity = inFile ? new SqliteActivity(_folder.File("activity.sqlite3")) : new MemoryActivity();
        Messages = inFile ? new SqliteMessages(_folder.File("messages.sqlite3")) : new MemoryMessages();
        Telemetry = inFile ? new SqliteTelemetry(_folder.File("telemetry.sqlite3")) : new MemoryTelemetry();
    }

    public IActivityStore Activity { get; }

    public IMessageStore Messages { get; }

    public ITelemetryStore Telemetry { get; }

    public void Dispose()
    {
        (Activity as IDisposable)?.Dispose();
        (Messages as IDisposable)?.Dispose();
        (Telemetry as IDisposable)?.Dispose();
        _folder.Dispose();
    }
}
