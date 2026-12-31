// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>Whether a client installs an app, and if not why.</summary>
public sealed record InstallDecision
{
    /// <summary>The client installs it.</summary>
    public static InstallDecision Install { get; } = new();

    /// <summary>Why the client cannot: the reasons are those of the reference client. Empty when it installs.</summary>
    public IReadOnlyList<string> Reasons { get; init; } = [];

    /// <summary>Whether the client installs the app.</summary>
    public bool Installs => Reasons.Count == 0;
}

/// <summary>A file a client writes for a <c>nup</c>: its path on the card and its size.</summary>
/// <param name="Path">Where the file goes on the card.</param>
/// <param name="Size">How many bytes it holds.</param>
public sealed record NupFile(string Path, long Size);

/// <summary>
/// Packages a device cannot use, and variants of one game (SPEC.md § 6.1, Annex A.1 and B.15): whether a client
/// installs an app, the update an installed app already includes, which variant it prefers by default, and the
/// <c>requires</c> of a Switch <c>.nsp</c> stored with the firmware's compression layer.
/// </summary>
public static class Variants
{
    /// <summary>What a Switch <c>.nsp</c> stored with the firmware's compression layer takes (Annex A.1).</summary>
    public static IReadOnlyList<string> SwitchLz4Requires { get; } = ["fs-compression", "sigpatch"];

    /// <summary>
    /// Whether an update that an installed app <c>includes</c>, at its version or above, is <paramref name="app"/>
    /// (L-6.1-5): only an app of type <c>update</c> is ever one.
    /// </summary>
    public static bool Included(App app, IEnumerable<App> installed)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(installed);
        return app.Type == "update"
            && installed.Any(other => (other.Includes ?? []).Any(i => i.AppId == app.AppId && i.VersionCode >= app.VersionCode));
    }

    /// <summary>
    /// Whether a client installs <paramref name="app"/> (SPEC.md § 6.1). <paramref name="formats"/>: the package
    /// formats the client knows; <paramref name="satisfies"/>: the <c>requires</c> tokens it knows and the device
    /// provides; <paramref name="installed"/>: the apps the device has installed. A format or a token the client
    /// does not know is refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is an update that an
    /// installed app includes (L-6.1-5).
    /// </summary>
    public static InstallDecision Decide(App app, IEnumerable<string> formats, IEnumerable<string> satisfies, IEnumerable<App> installed)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(formats);
        ArgumentNullException.ThrowIfNull(satisfies);
        var known = formats.ToHashSet();
        var provided = satisfies.ToHashSet();
        var reasons = new List<string>();
        if (!known.Contains(app.Format))
        {
            reasons.Add($"format '{app.Format}'");
        }

        foreach (var token in app.Requires ?? [])
        {
            if (!provided.Contains(token))
            {
                reasons.Add($"requires '{token}'");
            }
        }

        if (Included(app, installed))
        {
            reasons.Add("already included by an installed app");
        }

        return reasons.Count == 0 ? InstallDecision.Install : new InstallDecision { Reasons = reasons };
    }

    /// <summary>
    /// The variant a client installs by default among apps that share an <c>app_id</c> and a <c>version_code</c>
    /// (Annex B.15): on the device's <paramref name="console"/> (<c>switch2</c>; <c>null</c> when the client cannot
    /// tell), one whose <c>consoles</c> lists it, then one without <c>consoles</c>, then the others (which
    /// <see cref="Consoles.Check(App, string?, string?)"/> warns of); among those, the fewest <c>requires</c>, then the
    /// smallest <c>size</c>, then the smaller <c>id</c>, so that two clients agree. <c>null</c> for no variant.
    /// </summary>
    public static App? Prefer(IEnumerable<App> variants, string? console = null)
    {
        ArgumentNullException.ThrowIfNull(variants);
        App? best = null;
        foreach (var app in variants)
        {
            if (best is null || Before(app, best, console))
            {
                best = app;
            }
        }

        return best;
    }

    /// <summary>
    /// The <c>requires</c> of a package a toolkit finds by its file name (Annex A.1): a Switch <c>.nsp</c> whose
    /// name holds <c>[LZ4]</c> (any case) is stored with the firmware's compression layer and takes
    /// fs-compression and sigpatch; <c>null</c> for any other file.
    /// </summary>
    public static IReadOnlyList<string>? RequiresOfName(string platform, string fileName)
    {
        ArgumentNullException.ThrowIfNull(fileName);
        var name = fileName[(fileName.LastIndexOf('/') + 1)..].ToLowerInvariant();
        return platform == "switch" && name.EndsWith(".nsp", StringComparison.Ordinal) && name.Contains("[lz4]", StringComparison.Ordinal)
            ? [.. SwitchLz4Requires]
            : null;
    }

    /// <summary>A file on FAT32 holds 4 GiB - 1 bytes at most (Annex A.1, L-A.1-4).</summary>
    public const long NupPart = 4_294_967_295;

    /// <summary>The formats a client may place for a launcher (L-A.1-7).</summary>
    public static IReadOnlyList<string> LauncherFormats { get; } = ["nsp", "nsz", "xci", "xcz"];

    /// <summary>
    /// Where a client writes a <c>nup</c> and in which parts (Annex A.1): one file
    /// <c>/Games/&lt;name&gt; [&lt;app_id&gt;][v&lt;version_code&gt;].nup</c>, or on FAT32 (<paramref name="fat32"/>) a file over
    /// <see cref="NupPart"/> bytes in parts of at most that many bytes, <c>….nup.001</c>, <c>….nup.002</c> and so on, in
    /// order (L-A.1-2, L-A.1-4). With <paramref name="asFolder"/> the parts are <c>….nup/00</c>, <c>01</c> and so on, in a
    /// folder of that name, for a launcher that reads no <c>.001</c>. The name is <paramref name="title"/> without the
    /// characters the file systems forbid (<c>/ \ : " * ? &lt; &gt; |</c> and control characters), the spaces and dots at its
    /// ends trimmed, and cut so that every name stays under 255 bytes (<c>game</c> when nothing is left). The file is
    /// written as <c>&lt;path&gt;.part</c> first (the folder itself, in that form) and renamed once its SHA-256 is checked
    /// (L-A.1-3, not in this list).
    /// </summary>
    public static IReadOnlyList<NupFile> NupFiles(string title, string appId, long versionCode, long size, bool fat32, bool asFolder = false)
    {
        ArgumentNullException.ThrowIfNull(title);
        ArgumentNullException.ThrowIfNull(appId);
        var suffix = $" [{appId}][v{versionCode}].nup";
        var split = fat32 && size > NupPart;
        var extra = split ? (asFolder ? ".part" : ".001").Length : 0;
        var name = FileName(title, 255 - Encoding.UTF8.GetByteCount(suffix) - extra);
        return Placed($"/Games/{name}{suffix}", size, split, asFolder);
    }

    /// <summary>
    /// Whether a client may place <paramref name="app"/> in a launcher's folder instead of installing it (Annex A.1,
    /// L-A.1-7): only where it cannot install (<paramref name="canInstall"/> false), an <c>nsp</c>, <c>nsz</c>,
    /// <c>xci</c> or <c>xcz</c> of the first Switch with no <c>requires</c>.
    /// </summary>
    public static bool LauncherPlaceable(App app, bool canInstall)
    {
        ArgumentNullException.ThrowIfNull(app);
        return !canInstall
            && LauncherFormats.Contains(app.Format)
            && app.Requires is not { Count: > 0 }
            && app.AppId.StartsWith("01", StringComparison.Ordinal)
            && (app.Consoles is not { Count: > 0 } || app.Consoles.Contains("switch1"));
    }

    /// <summary>
    /// Where a client places a package for a launcher (Annex A.1, L-A.1-8 to L-A.1-11): one file
    /// <c>&lt;folder&gt;/&lt;name&gt; [&lt;app_id&gt;][v&lt;version_code&gt;].&lt;format&gt;</c>, or on FAT32 a file over
    /// <see cref="NupPart"/> bytes in parts, <c>….001</c>, <c>….002</c> and so on, or with
    /// <paramref name="asFolder"/> <c>00</c>, <c>01</c>… in a folder of that name, whichever the launcher reads.
    /// <paramref name="folder"/> is the one the user agreed to, <paramref name="title"/> the base game's, for its
    /// updates and add-ons too. What is written keeps <c>.part</c> until the SHA-256 of the whole file is checked,
    /// which these paths do not show.
    /// </summary>
    public static IReadOnlyList<NupFile> LauncherFiles(
        string folder, string title, string appId, long versionCode, string format, long size, bool fat32, bool asFolder = false)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(title);
        ArgumentNullException.ThrowIfNull(appId);
        ArgumentNullException.ThrowIfNull(format);
        var suffix = $" [{appId}][v{versionCode}].{format}";
        var split = fat32 && size > NupPart;
        var extra = ".part".Length + (split && !asFolder ? ".001".Length : 0);
        var name = FileName(title, 255 - Encoding.UTF8.GetByteCount(suffix) - extra);
        return Placed($"{folder.TrimEnd('/')}/{name}{suffix}", size, split, asFolder);
    }

    // title as a file name of budget bytes at most (L-A.1-2): "game" when nothing is left
    private static string FileName(string title, int budget)
    {
        var name = new List<Rune>(title.EnumerateRunes().Where(r => !IsForbiddenInName(r)));
        while (name.Count > 0 && (name[0].Value is ' ' or '.'))
        {
            name.RemoveAt(0);
        }

        while (name.Count > 0 && (name[^1].Value is ' ' or '.' || NameBytes(name) > budget))
        {
            name.RemoveAt(name.Count - 1);
        }

        return name.Count == 0 ? "game" : string.Concat(name.Select(r => r.ToString()));
    }

    // path, or when split its parts: path.001, .002…, or path/00, 01… (asFolder)
    private static List<NupFile> Placed(string path, long size, bool split, bool asFolder)
    {
        if (!split)
        {
            return [new NupFile(path, size)];
        }

        var parts = new List<NupFile>();
        var left = size;
        for (var n = 0; left > 0; n++)
        {
            var take = Math.Min(left, NupPart);
            parts.Add(new NupFile(asFolder ? $"{path}/{n:D2}" : $"{path}.{n + 1:D3}", take));
            left -= take;
        }

        return parts;
    }

    private static bool IsForbiddenInName(Rune r) =>
        r.Value is '/' or '\\' or ':' or '"' or '*' or '?' or '<' or '>' or '|' or < 0x20 or 0x7f;

    private static int NameBytes(List<Rune> name) => name.Sum(r => r.Utf8SequenceLength);

    /// <summary><c>requires</c> without duplicates, in order (§ 6.1).</summary>
    public static IReadOnlyList<string> UniqueTokens(IEnumerable<string> tokens)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        var seen = new HashSet<string>();
        return [.. tokens.Where(seen.Add)];
    }

    private static int ByConsole(App app, string? console) => Consoles.Check(app, console) switch
    {
        ConsoleCheck.Listed => 0,
        ConsoleCheck.Unsaid => 1,
        _ => 2,
    };

    private static bool Before(App a, App b, string? console)
    {
        var byConsole = ByConsole(a, console).CompareTo(ByConsole(b, console));
        if (byConsole != 0)
        {
            return byConsole < 0;
        }

        var byRequires = (a.Requires?.Count ?? 0).CompareTo(b.Requires?.Count ?? 0);
        if (byRequires != 0)
        {
            return byRequires < 0;
        }

        var bySize = a.Size.CompareTo(b.Size);
        return bySize != 0 ? bySize < 0 : CompareBytes(a.Id, b.Id) < 0;
    }

    // Ids are compared as UTF-8 bytes (code points), as the other languages do
    private static int CompareBytes(string a, string b) =>
        Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b));
}
