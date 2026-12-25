// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>What the server's owner chose of the permits, which <see cref="LanternServer.OfflineSettings"/> changes while it runs.</summary>
public sealed record OfflineSettings
{
    /// <summary>Offers the family to nobody.</summary>
    public bool Off { get; init; }

    /// <summary>
    /// How many seconds a permit is good, an hour to 30 days (a week by default): the longest that a right withdrawn can last at
    /// a holder cut off from the server, which an owner is told where they set it (L-27.7-1).
    /// </summary>
    public int Lifetime { get; init; } = OfflineRules.DefaultLifetime;

    /// <summary>Whether consoles give files on a permit too (§ 27.5); not by default.</summary>
    public bool Peers { get; init; }

    internal void Check()
    {
        if (Lifetime is < OfflineRules.MinLifetime or > OfflineRules.MaxLifetime)
        {
            throw new DocumentException("offline.lifetime", "3600 to 2592000 seconds (SPEC.md § 27)");
        }
    }
}

/// <summary>Who asks for a permit (<see cref="OfflineMirrorNamer"/>).</summary>
/// <param name="Platform">The platform the caller named, <c>null</c> when it named none.</param>
/// <param name="Address">The caller's network address, as the application gave it (<see cref="ServerRequest.Remote"/>).</param>
/// <param name="Account">The caller's account.</param>
/// <param name="DeviceId">The caller's device.</param>
public sealed record OfflineQuery(string? Platform, string? Address, string Account, string DeviceId);

/// <summary>
/// Names the mirrors that take permits (SPEC.md § 27.1), each with a <see cref="Holder"/>. When it fails,
/// <see cref="ServerOptions.OnError"/> is told, and the permit goes without any.
/// </summary>
public delegate Task<IReadOnlyList<OfflineMirror>> OfflineMirrorNamer(OfflineQuery query, CancellationToken cancellationToken);

/// <summary>
/// Permits, with which a client goes on with a mirror or a console nearby while the server is away (SPEC.md § 27): give it to
/// <see cref="ServerOptions.Offline"/>.
/// </summary>
public sealed record OfflineOptions
{
    /// <summary>
    /// Where the server keeps what it signed. One that forgot it would never withdraw it (L-27.3-2): a real server keeps it in a
    /// file, with <c>SqliteOffline</c> of <c>Boreale.Lantern.Server.Sqlite</c>.
    /// </summary>
    public required IOfflineStore Store { get; init; }

    /// <summary>What the server's owner chose.</summary>
    public OfflineSettings Settings { get; init; } = new();

    /// <summary>Names the mirrors that take permits; none by default.</summary>
    public OfflineMirrorNamer? Mirrors { get; init; }

    /// <summary>
    /// The SHA-256 of the files that the library lacks for a moment, on a disk that was unplugged: they are not withdrawn for
    /// that. It throws <see cref="ServerProblemException.Unavailable"/> while what the library holds is not known, during a scan.
    /// </summary>
    public Func<CancellationToken, Task<IReadOnlyCollection<string>>>? Away { get; init; }
}

/// <summary>A permit still good, as the server follows it: whose, and the list it stands for.</summary>
/// <param name="Id">What the store calls it, from 1, higher for each one added; <see cref="IOfflineState.Add"/> gives it.</param>
/// <param name="Device">The device's id.</param>
/// <param name="Platform">The platform it asked for; <c>null</c> for all.</param>
/// <param name="Key">The <c>keyid</c> of its key.</param>
/// <param name="Iat">When the permit was made.</param>
/// <param name="Exp">The latest end of the permits this one stands for.</param>
/// <param name="Root">The root of its list.</param>
public sealed record StoredPermit(long Id, string Device, string? Platform, string Key, long Iat, long Exp, string Root);

/// <summary>The card of a console that shares.</summary>
/// <param name="Peer">Its peer's <c>uid</c>.</param>
/// <param name="Device">The device it was given to.</param>
/// <param name="Exp">When it ends.</param>
public sealed record StoredCard(string Peer, string Device, long Exp);

/// <summary>What an <see cref="IOfflineStore"/> keeps, inside one change of it.</summary>
public interface IOfflineState
{
    /// <summary>All the permits, the oldest first.</summary>
    IReadOnlyList<StoredPermit> Permits();

    /// <summary>The list of this root, in ascending order; empty when no permit has it.</summary>
    IReadOnlyList<string> Files(string root);

    /// <summary>Follows a permit, whose list is <paramref name="files"/>, in ascending order; its <c>Id</c> is the store's to give, never one it gave before.</summary>
    void Add(StoredPermit permit, IReadOnlyList<string> files);

    /// <summary>Follows it no more; its list goes with the last permit that has it.</summary>
    void DropPermit(StoredPermit permit);

    /// <summary>When what was withdrawn last changed, 0 at first.</summary>
    long WithdrawnAt();

    /// <summary>What was withdrawn.</summary>
    Withdrawn Withdrawn();

    /// <summary>Adds these entries, or puts them later, never earlier, and says that the list changed at their <c>Iat</c>.</summary>
    void Withdraw(Withdrawn entries);

    /// <summary>Drops the entries of before <paramref name="before"/>, and says that the list changed at <paramref name="iat"/> if there were any.</summary>
    void ForgetWithdrawn(long iat, long before);

    /// <summary>The cards, by their peers.</summary>
    IReadOnlyList<StoredCard> Cards();

    /// <summary>Keeps a card, in place of the one of the same peer.</summary>
    void KeepCard(StoredCard card);

    /// <summary>Drops the card of this peer.</summary>
    void DropCard(string peer);

    /// <summary>The value of the account <paramref name="user"/> in a permit: <paramref name="fresh"/> the first time, and that one after (L-27.1-4).</summary>
    string Account(string user, string fresh);

    /// <summary>Forgets that value.</summary>
    void ForgetAccount(string user);
}

/// <summary>Where a server keeps what it signed (SPEC.md § 27).</summary>
public interface IOfflineStore
{
    /// <summary>
    /// Runs <paramref name="work"/> on what is kept, once: one change at a time, for all the processes of the server, whole or
    /// not at all (when it throws, nothing is kept), and once made, it outlives a power cut.
    /// </summary>
    ValueTask ChangeAsync(Action<IOfflineState> work, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="IOfflineStore"/> in memory, for tests and demos: a server that restarts with it forgets the permits it signed, and never withdraws them.</summary>
public sealed class MemoryOffline : IOfflineStore
{
    private readonly Lock _gate = new();
    private State _state = new();

    /// <inheritdoc />
    public ValueTask ChangeAsync(Action<IOfflineState> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        lock (_gate)
        {
            var next = new State(_state);
            work(next);
            _state = next;
        }

        return ValueTask.CompletedTask;
    }

    private sealed class State : IOfflineState
    {
        private readonly List<StoredPermit> _permits = [];
        private readonly Dictionary<string, IReadOnlyList<string>> _lists = [];
        private readonly Dictionary<string, long> _keys = [];
        private readonly Dictionary<string, long> _files = [];
        private readonly SortedDictionary<string, StoredCard> _cards = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _accounts = [];
        private long _next;
        private long _changed;

        internal State()
        {
        }

        internal State(State other)
        {
            (_permits, _lists, _keys, _files) = ([.. other._permits], new(other._lists), new(other._keys), new(other._files));
            (_cards, _accounts) = (new(other._cards, StringComparer.Ordinal), new(other._accounts));
            (_next, _changed) = (other._next, other._changed);
        }

        public IReadOnlyList<StoredPermit> Permits() => [.. _permits];

        public IReadOnlyList<string> Files(string root) => _lists.GetValueOrDefault(root) ?? [];

        public void Add(StoredPermit permit, IReadOnlyList<string> files)
        {
            _lists.TryAdd(permit.Root, files);
            _permits.Add(permit with { Id = ++_next });
        }

        public void DropPermit(StoredPermit permit)
        {
            _permits.RemoveAll(p => p.Id == permit.Id);
            if (!_permits.Exists(p => p.Root == permit.Root))
            {
                _lists.Remove(permit.Root);
            }
        }

        public long WithdrawnAt() => _changed;

        public Withdrawn Withdrawn() => new(_changed, new Dictionary<string, long>(_keys), new Dictionary<string, long>(_files));

        public void Withdraw(Withdrawn entries)
        {
            Later(_keys, entries.Keys);
            Later(_files, entries.Files);
            _changed = entries.Iat;
        }

        public void ForgetWithdrawn(long iat, long before)
        {
            var count = 0;
            foreach (var entries in new[] { _keys, _files })
            {
                foreach (var (name, _) in entries.Where(e => e.Value < before).ToList())
                {
                    entries.Remove(name);
                    count++;
                }
            }

            if (count > 0)
            {
                _changed = iat;
            }
        }

        public IReadOnlyList<StoredCard> Cards() => [.. _cards.Values];

        public void KeepCard(StoredCard card) => _cards[card.Peer] = card;

        public void DropCard(string peer) => _cards.Remove(peer);

        public string Account(string user, string fresh) => _accounts.TryAdd(user, fresh) ? fresh : _accounts[user];

        public void ForgetAccount(string user) => _accounts.Remove(user);

        private static void Later(Dictionary<string, long> entries, IReadOnlyDictionary<string, long> more)
        {
            foreach (var (name, at) in more)
            {
                entries[name] = Math.Max(entries.GetValueOrDefault(name), at);
            }
        }
    }
}
