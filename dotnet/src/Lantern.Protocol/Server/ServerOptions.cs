// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace Lantern.Server;

/// <summary>What is told of a failure in the server: the request, and what failed.</summary>
public delegate void ErrorHook(ServerRequest request, Exception error);

/// <summary>What a <see cref="LanternServer"/> is made with.</summary>
public sealed record ServerOptions
{
    /// <summary>The server's <c>uid</c>, a random UUID of version 4 or 7 that never changes (SPEC.md § 4.2).</summary>
    public required string Uid { get; init; }

    /// <summary>The server's name.</summary>
    public required string Name { get; init; }

    /// <summary>The path every route lives under (<c>/api/lantern</c> by default).</summary>
    public string Base { get; init; } = "/api/lantern";

    /// <summary>The application's name, as the handshake says it; empty is left out.</summary>
    public string SoftwareName { get; init; } = string.Empty;

    /// <summary>Its version; empty is left out.</summary>
    public string SoftwareVersion { get; init; } = string.Empty;

    /// <summary>
    /// A message for people (SPEC.md § 4.2): a string, in <see cref="Language"/>, or one by language, of which a caller
    /// gets the best it accepts; <c>null</c> or empty is none.
    /// </summary>
    public ServerText? Motd { get; init; }

    /// <summary>What the server says of itself (SPEC.md § 4.2), its icon served without a token; <c>null</c> says nothing.</summary>
    public ServerAbout? About { get; init; }

    /// <summary>The language of <see cref="Motd"/> and of <see cref="ServerAbout.Text"/> when they are one string (<c>en</c> by default).</summary>
    public string Language { get; init; } = "en";

    /// <summary>The most items on a page, 1 to 1000 (500 by default).</summary>
    public int PageLimit { get; init; } = 500;

    /// <summary>What a request without <c>page_size</c> gets (100 by default).</summary>
    public int DefaultPageSize { get; init; } = 100;

    /// <summary>
    /// The secret that seals cursors, <c>since</c> tokens and the ids of events; random bytes by default, so one given before
    /// a restart is then refused as one the server never gave. Keep one, as secret as a password, for those that survive
    /// restarts, and with an <see cref="EventOptions.Store"/> or an <see cref="IChangeLog"/> that does.
    /// </summary>
    public byte[]? Secret { get; init; }

    /// <summary>How long a cursor is good, seconds (one hour by default).</summary>
    public int CursorLifetime { get; init; } = 3600;

    /// <summary>Fixes the handshake's list of platforms; by default, those of the library's apps.</summary>
    public IReadOnlyList<string>? Platforms { get; init; }

    /// <summary>The origins whose pages may read the server (<c>https://app.example.org</c>), or <c>*</c>; none until named (SPEC.md § 2.5).</summary>
    public IReadOnlyList<string> CorsOrigins { get; init; } = [];

    /// <summary>Sends <c>Strict-Transport-Security</c> on every answer, over TLS or not (behind a proxy that ends it); an answer over TLS always carries it.</summary>
    public bool Hsts { get; init; }

    /// <summary>Its <c>max-age</c> in seconds (31536000 by default, six months at least).</summary>
    public int HstsMaxAge { get; init; } = 31536000;

    /// <summary>
    /// How the server knows who calls and pairs devices (SPEC.md § 5); <c>null</c>, the default, serves the library
    /// to everyone and takes no token.
    /// </summary>
    public ServerAuth? Auth { get; init; }

    /// <summary>
    /// Save backups (SPEC.md § 9, and § 9.4 for encrypted ones): where they are kept and the limits. They belong to
    /// accounts, so <see cref="Auth"/> is needed.
    /// </summary>
    public SaveOptions? Saves { get; init; }

    /// <summary>
    /// The apps' own backups (SPEC.md § 9.5), which this server cannot read: it takes none in clear. <c>null</c> offers
    /// none, and so does their <see cref="AppBackupOptions.Mode"/> until the server's owner changes it. They belong to the
    /// accounts that hold the scope <c>app_backups</c>, so <see cref="Auth"/> is needed.
    /// </summary>
    public AppBackupOptions? AppBackups { get; init; }

    /// <summary>
    /// What the server's owner proposes or requires of <c>app_backups</c> and <c>saves</c> (SPEC.md § 5.12):
    /// <see cref="LanternServer.Services"/>, which changes it while the server runs. A required one is agreed to at pairing.
    /// </summary>
    public IReadOnlyDictionary<string, ServiceLevel>? Services { get; init; }

    /// <summary>
    /// What one account's devices leave each other, sealed (SPEC.md § 28): with it, accounts with the scope <c>groups</c> and a
    /// token bound to a key take part, where encrypted saves are offered. A service; <c>null</c>, the server has none.
    /// </summary>
    public GroupOptions? Groups { get; init; }

    /// <summary>Where the requests for games (SPEC.md § 11) are kept. They belong to accounts, so <see cref="Auth"/> is needed.</summary>
    public IRequestStore? Requests { get; init; }

    /// <summary>
    /// Where what the accounts' devices did (SPEC.md § 5.8) is kept, for each account to read and erase; <c>null</c>
    /// keeps nothing: the account's own list is empty, and the handshake says 0 days. It needs <see cref="Auth"/>.
    /// </summary>
    public IActivityStore? Activity { get; init; }

    /// <summary><c>limits.activity_days</c>: how long <see cref="Activity"/> keeps an item, 0 (nothing) to 90 days (30 by default).</summary>
    public int ActivityDays { get; init; } = 30;

    /// <summary>
    /// Messages (SPEC.md § 5.9) between the accounts with the scope <c>messages</c> and those with the scope
    /// <c>admin</c>: where they are kept; <c>null</c> offers none. They need <see cref="Auth"/>, and announcements its
    /// <see cref="ServerAuth.Admin"/>. <see cref="LanternServer.WriteMessageAsync"/> writes from an application's own pages.
    /// </summary>
    public IMessageStore? Messages { get; init; }

    /// <summary>The limits of <see cref="Messages"/>.</summary>
    public MessageLimits MessageLimits { get; init; } = new();

    /// <summary>
    /// What the administrators' messages may hold beyond a text (levels, displays, blocks, an image, buttons), and whether the
    /// accounts that agree may say which they saw (SPEC.md § 5.9): <c>new MessageParts()</c> for all of it; <c>null</c>, the
    /// default, for a text alone. They need <see cref="Messages"/>; <see cref="LanternServer.SetMessagePartsAsync"/> changes them.
    /// </summary>
    public MessageParts? MessageParts { get; init; }

    /// <summary>
    /// Telemetry (SPEC.md § 5.10): where what the accounts' consoles say of themselves is kept; <c>null</c> takes none. It is
    /// off until <see cref="TelemetrySettings"/> names a use, and needs <see cref="Auth"/>. Keep the store out of the server's
    /// own backups, which would bring back what a person erased (L-5.10-40).
    /// </summary>
    public ITelemetryStore? Telemetry { get; init; }

    /// <summary>What the server wants of <see cref="Telemetry"/>, does with it and keeps; <see cref="TelemetryRecords.SetSettingsAsync"/> changes it.</summary>
    public TelemetrySettings? TelemetrySettings { get; init; }

    /// <summary>
    /// What the sections of the rankings are called (SPEC.md § 6.5), by their kind (<see cref="TelemetryRules.Rankings"/>), in place
    /// of the English of this library: neither who nor how many (L-5.10-53).
    /// </summary>
    public IReadOnlyDictionary<string, ServerText> RankingTitles { get; init; } = new Dictionary<string, ServerText>();

    /// <summary>
    /// Events (SPEC.md § 18): the stream and the long poll, with these limits; <c>null</c>, the default, offers none.
    /// </summary>
    public EventOptions? Events { get; init; }

    /// <summary>Sync (SPEC.md § 20): where the accounts' collections are kept; <c>null</c> offers none. It belongs to accounts: it needs <see cref="Auth"/>.</summary>
    public ISyncStore? Sync { get; init; }

    /// <summary><c>limits.sync_items</c>: the items a collection holds at most (10000 by default, 1 to 100000).</summary>
    public int SyncItems { get; init; } = 10000;

    /// <summary>Grants (SPEC.md § 19.3), with these options; <c>null</c> offers none: the family <c>peers</c> needs them.</summary>
    public PeersOptions? Peers { get; init; }

    /// <summary>
    /// What the server signs for when it is away, which offers <c>offline</c> (SPEC.md § 27) to paired devices whose token is
    /// bound to a key. It needs <see cref="Auth"/>, and <see cref="Peers"/>, whose grant key signs: keep its
    /// <see cref="PeersOptions.Seed"/>, or a restart voids every permit. <see cref="LanternServer.OfflineSettings"/> changes the
    /// settings while the server runs.
    /// </summary>
    public OfflineOptions? Offline { get; init; }

    /// <summary>
    /// What the server says of the files it sends slower than it could (<c>Lantern-Pace</c>, SPEC.md § 6.7); <c>null</c> says
    /// nothing. It says, and slows nothing: holding the bytes back is the application's. Whose limit it is goes to a caller with
    /// a token alone (L-6.7-3); a function that fails is told to <see cref="OnError"/> and costs no file.
    /// </summary>
    public Pacer? Pace { get; init; }

    /// <summary>
    /// What the server's owner plans, starts and ends (SPEC.md § 4.4), <see cref="LanternServer.Maintenance"/> in any case. While
    /// it lasts, the handshake says so, the routes it closes answer 503 <c>maintenance</c>, and the files begun go on for a
    /// while; every stream hears when it begins, changes and ends. An application that adds routes of its own asks
    /// <see cref="LanternServer.CheckOpenAsync"/> first.
    /// </summary>
    public ServerMaintenance? Maintenance { get; init; }

    /// <summary>
    /// The application's line for the files of the library, which offers <c>queue</c> (SPEC.md § 25): asked before the bytes of an
    /// app or of a homebrew are sent, it says who waits. <see cref="LanternServer.TurnCame"/> tells a device that its turn has
    /// come, and <see cref="LanternServer.Queue"/> changes the line while the server runs. A server without one sends the files
    /// as they are asked.
    /// </summary>
    public IFileLine? Queue { get; init; }

    /// <summary>Told of what fails in the server (a library's error), before it answers 500.</summary>
    public ErrorHook? OnError { get; init; }

    /// <summary>The clock, in Unix seconds, for the cursors; the system's by default.</summary>
    public Func<long>? Clock { get; init; }

    /// <summary>Draws the cursors' secret when none is given.</summary>
    public Action<Span<byte>> Entropy { get; init; } = RandomNumberGenerator.Fill;
}

/// <summary>Who asks for a grant, and for which file (<see cref="SourceNamer"/>).</summary>
/// <param name="Sha256">The file's SHA-256, lower-case hex.</param>
/// <param name="Size">Its size.</param>
/// <param name="Platform">The platform the caller named, <c>null</c> when it named none.</param>
/// <param name="Address">The caller's network address, as the application gave it (<see cref="ServerRequest.Remote"/>).</param>
/// <param name="Account">The caller's account, <c>null</c> for an anonymous one.</param>
/// <param name="DeviceId">The caller's device, <c>null</c> for an anonymous one.</param>
public sealed record SourceQuery(string Sha256, long Size, string? Platform, string? Address, string? Account, string? DeviceId);

/// <summary>
/// Names the mirrors that hold a file, in the order to try them (SPEC.md § 19.7). Name only one that was checked to hold
/// these bytes (L-19.7-2), and <see cref="LanternServer.Spread"/> them, so that a thousand devices that ask at once do not
/// all go to the first.
/// </summary>
public delegate Task<IReadOnlyList<GrantSource>> SourceNamer(SourceQuery query, CancellationToken cancellationToken);

/// <summary>Who is about to get the bytes of which file (<see cref="Pacer"/>).</summary>
/// <param name="Sha256">The file's SHA-256, lower-case hex.</param>
/// <param name="Size">Its size.</param>
/// <param name="Address">The caller's network address, as the application gave it (<see cref="ServerRequest.Remote"/>).</param>
/// <param name="Account">The caller's account, <c>null</c> for an anonymous one.</param>
/// <param name="DeviceId">The caller's device, <c>null</c> for an anonymous one.</param>
public sealed record PaceQuery(string Sha256, long Size, string? Address, string? Account, string? DeviceId);

/// <summary>
/// Says what slows the bytes a caller is about to get, <c>null</c> for nothing: only what is true of them (L-6.7-2), so that a
/// limit that is not reached slows nobody. To have the client come back later instead, throw
/// <see cref="ServerProblemException.SlowDown"/>: it waits, and does not count it as a failure (Annex B.2). Slowing the bytes and
/// keeping some coming is better (L-6.7-5).
/// </summary>
public delegate Task<Pace?> Pacer(PaceQuery query, CancellationToken cancellationToken);

/// <summary>How a server signs grants (SPEC.md § 19.3): the key, how long a grant lives, and the mirrors it names.</summary>
public sealed record PeersOptions
{
    /// <summary>
    /// The 32-byte seed of the server's grant key, kept with its secrets: a new key (random) when <c>null</c>, its
    /// grants then void at a restart.
    /// </summary>
    public byte[]? Seed { get; init; }

    /// <summary>A grant's lifetime in seconds: 900 at most (600 by default).</summary>
    public int Lifetime { get; init; } = 600;

    /// <summary>
    /// The mirrors that hold a file (SPEC.md § 19.7), named in the answer to its grant; <c>null</c> names none. The server keeps
    /// those a client may use (L-19.7-1), 8 at most, and names one at a private address to a caller of a private network alone
    /// (L-19.7-4). They are a hint: the server goes on serving every file (L-19.7-3), and one that cannot be used, or this
    /// function failing, is told to <see cref="ServerOptions.OnError"/> and costs no grant.
    /// </summary>
    public SourceNamer? Sources { get; init; }
}
