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

/// <summary>Empty stores of everything a server keeps, in memory or in files: a test of what a store does runs over both.</summary>
internal sealed class Stores : IDisposable
{
    private readonly TempFolder _folder = new();

    /// <param name="inFile">Whether they are in files.</param>
    /// <param name="clock">The time that the sync data goes by, in milliseconds.</param>
    public Stores(bool inFile, Func<long>? clock = null)
    {
        Activity = inFile ? new SqliteActivity(_folder.File("activity.sqlite3")) : new MemoryActivity();
        Messages = inFile ? new SqliteMessages(_folder.File("messages.sqlite3")) : new MemoryMessages();
        Telemetry = inFile ? new SqliteTelemetry(_folder.File("telemetry.sqlite3")) : new MemoryTelemetry();
        Offline = inFile ? new SqliteOffline(_folder.File("offline.sqlite3")) : new MemoryOffline();
        Requests = inFile ? new SqliteRequests(_folder.File("requests.sqlite3")) : new MemoryRequests();
        Sync = inFile ? new SqliteSync(_folder.File("sync.sqlite3"), clock: clock) : new MemorySyncStore(clock: clock);
        Events = inFile ? new SqliteEvents(_folder.File("events.sqlite3")) : new MemoryEvents();
        Journal = inFile ? new SqliteJournal(_folder.File("journal.sqlite3")) : new MemoryJournal();
        Saves = inFile ? new FileSaves(_folder.File("saves")) : new MemorySaves();
        Groups = inFile ? new SqliteGroups(_folder.File("groups.sqlite3")) : new MemoryGroups();
        AppBackups = inFile ? new FileAppBackups(_folder.File("app-backups")) : new MemoryAppBackups();
        if (inFile)
        {
            var all = new SqliteAccounts(_folder.File("accounts.sqlite3"));
            (Accounts, Admin, Tokens) = (all, all, all);
        }
        else
        {
            var accounts = new MemoryAccounts();
            (Accounts, Admin, Tokens) = (accounts, accounts, new MemoryTokens());
        }
    }

    public IActivityStore Activity { get; }

    public IMessageStore Messages { get; }

    public IOfflineStore Offline { get; }

    public ITelemetryStore Telemetry { get; }

    public IAccounts Accounts { get; }

    public IAccountAdmin Admin { get; }

    public ITokens Tokens { get; }

    public IRequestStore Requests { get; }

    public ISyncStore Sync { get; }

    public IEventStore Events { get; }

    public IChangeLog Journal { get; }

    public ISaveStore Saves { get; }

    public IAppBackupStore AppBackups { get; }

    public IGroupStore Groups { get; }

    public void Dispose()
    {
        foreach (var store in new object[] { Activity, Messages, Telemetry, Accounts, Requests, Sync, Events, Journal, Offline, Groups })
        {
            (store as IDisposable)?.Dispose();
        }

        _folder.Dispose();
    }
}
