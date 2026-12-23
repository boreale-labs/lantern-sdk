// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>A store's file written by a newer version, whose schema this one does not know: it is left as it is.</summary>
public sealed class StoreSchemaException : LanternException
{
    /// <summary>Makes the error for what the file keeps, its schema and the newest this version knows.</summary>
    public StoreSchemaException(string what, long found, long known)
        : base(FormattableString.Invariant($"This {what} file is of schema {found}, newer than the {known} this version knows: it is left as it is"))
    {
        What = what;
        Found = found;
        Known = known;
    }

    /// <summary>What the file keeps: <c>accounts</c>, <c>activity</c>, <c>messages</c>, <c>requests</c>, <c>sync</c> or <c>telemetry</c>.</summary>
    public string What { get; }

    /// <summary>The file's schema.</summary>
    public long Found { get; }

    /// <summary>The newest schema this version knows.</summary>
    public long Known { get; }
}
