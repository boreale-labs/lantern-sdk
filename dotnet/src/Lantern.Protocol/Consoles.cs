// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.IO.Compression;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What <see cref="Consoles.Check(App, string?, string?)"/> says of a package on the user's console.</summary>
public enum ConsoleCheck
{
    /// <summary>Nothing to say: the package names no console, or the client cannot tell its own.</summary>
    Unsaid,

    /// <summary>Made for this console.</summary>
    Listed,

    /// <summary>Made for another one: say so, then refuse it or leave the choice to the user.</summary>
    Other,
}

/// <summary>
/// The console a package is made for, where a platform has several (SPEC.md § 6.1 <c>consoles</c>, § 8.2
/// <c>console_packages</c>, Annex A.1: <c>switch1</c> and <c>switch2</c>). A client that knows its own console asks
/// before it downloads, and again once it holds the file, which has the last word (L-6.1-14, L-6.1-15). A package
/// that names no console is one whose console is not known: nothing is said, and it installs as before (L-6.1-12). A
/// name this library does not know is another console's (L-6.1-13).
/// </summary>
public static partial class Consoles
{
    /// <summary>How much of a program <see cref="ProgramConsole"/> needs: all of it is in its first 4 KiB (Annex A.1).</summary>
    public const int ProgramHead = 4096;

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,31}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ConsolePattern();

    /// <summary>
    /// The console a Switch program (<c>.nro</c>, <c>.ovl</c>) states, from its first <see cref="ProgramHead"/> bytes:
    /// <c>switch1</c>, <c>switch2</c>, or <c>null</c> when it states none, as most programs of the first Switch do
    /// (Annex A.1): never read <c>null</c> as <c>switch1</c>.
    /// </summary>
    public static string? ProgramConsole(ReadOnlySpan<byte> head)
    {
        head = head[..Math.Min(head.Length, ProgramHead)];
        if (head.Length < 0x80 || !head[0x10..0x14].SequenceEqual("NRO0"u8))
        {
            return null;
        }

        long mod = BinaryPrimitives.ReadUInt32LittleEndian(head[4..]);
        if (mod + 4 > head.Length || !head.Slice((int)mod, 4).SequenceEqual("MOD0"u8))
        {
            return null;
        }

        for (var i = 0; i < 8; i++)
        {
            var at = (int)mod + 0x1C + (12 * i);
            if (at + 12 > head.Length)
            {
                return null;
            }

            var record = head.Slice(at, 12);
            if (record[..4].SequenceEqual("OUN0"u8))
            {
                return BinaryPrimitives.ReadUInt32LittleEndian(record[4..]) switch
                {
                    1 => "switch1",
                    2 => "switch2",
                    _ => null,
                };
            }

            if (!record[..3].SequenceEqual("LNY"u8))
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>
    /// The console every program of a zip archive states; <c>null</c> when it holds none, when one states nothing, or
    /// when they differ (L-8.2-10). <paramref name="archive"/> stays open.
    /// </summary>
    /// <exception cref="InvalidDataException">It is not a zip archive.</exception>
    public static string? ArchiveConsole(Stream archive)
    {
        ArgumentNullException.ThrowIfNull(archive);
        using var zip = new ZipArchive(archive, ZipArchiveMode.Read, leaveOpen: true);
        string? found = null;
        var head = new byte[ProgramHead];
        foreach (var member in zip.Entries)
        {
            if (!member.FullName.EndsWith(".nro", StringComparison.OrdinalIgnoreCase)
                && !member.FullName.EndsWith(".ovl", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            using var program = member.Open();
            var read = program.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
            var stated = ProgramConsole(head.AsSpan(0, read));
            if (stated is null || (found is not null && found != stated))
            {
                return null;
            }

            found = stated;
        }

        return found;
    }

    /// <summary>
    /// What a server gives as a homebrew package's <c>consoles</c>: what its file states, and nothing else (L-6.1-10);
    /// <c>null</c> on a platform whose profile names no consoles (L-6.1-11).
    /// </summary>
    /// <exception cref="InvalidDataException">A <c>zip</c> that is not one.</exception>
    public static IReadOnlyList<string>? OfFile(string platform, string format, Stream file)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (Profiles.Get(platform) is not { Consoles.Count: > 0 } profile)
        {
            return null;
        }

        string? stated = null;
        if (format is "nro" or "ovl")
        {
            var head = new byte[ProgramHead];
            stated = ProgramConsole(head.AsSpan(0, file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false)));
        }
        else if (format == "zip")
        {
            stated = ArchiveConsole(file);
        }

        return stated is not null && profile.Consoles.Contains(stated) ? [stated] : null;
    }

    /// <summary>
    /// The consoles a package gives, or <c>null</c> when it gives none that a client can read (absent, empty, too
    /// many, or a name not of its form): not known, never the platform's first console (L-6.1-12).
    /// </summary>
    public static IReadOnlyList<string>? Known(IReadOnlyList<string>? consoles) =>
        consoles is { Count: > 0 and <= Limits.MaxConsoles } && consoles.All(c => ConsolePattern().IsMatch(c)) ? consoles : null;

    /// <summary>
    /// What a client on the console <paramref name="mine"/> says of an app's package. <paramref name="mine"/>
    /// <c>null</c>: it cannot tell its own console, and says nothing. <paramref name="stated"/>: what the file it
    /// received states (<see cref="ProgramConsole"/>), which holds over the field (L-6.1-15); <c>null</c> before the
    /// download, or when the file states nothing.
    /// </summary>
    public static ConsoleCheck Check(App app, string? mine, string? stated = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        return Check(app.Consoles, mine, stated);
    }

    /// <summary>What a client on the console <paramref name="mine"/> says of a homebrew's package: see <see cref="Check(App, string?, string?)"/>.</summary>
    public static ConsoleCheck Check(Package package, string? mine, string? stated = null)
    {
        ArgumentNullException.ThrowIfNull(package);
        return Check(package.Consoles, mine, stated);
    }

    private static ConsoleCheck Check(IReadOnlyList<string>? consoles, string? mine, string? stated)
    {
        var named = stated is null ? Known(consoles) : [stated];
        if (mine is null || named is null)
        {
            return ConsoleCheck.Unsaid;
        }

        return named.Contains(mine) ? ConsoleCheck.Listed : ConsoleCheck.Other;
    }

    /// <summary>
    /// The package of a homebrew that a client on the console <paramref name="mine"/> takes (L-8.2-13): of
    /// <c>package</c> and <c>console_packages</c>, the one that lists it, else <c>package</c>, which
    /// <see cref="Check(Package, string?, string?)"/> then speaks of.
    /// </summary>
    public static Package Pick(Homebrew entry, string? mine)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return new[] { entry.Package }.Concat(entry.ConsolePackages ?? []).FirstOrDefault(p => Check(p, mine) == ConsoleCheck.Listed)
            ?? entry.Package;
    }
}
