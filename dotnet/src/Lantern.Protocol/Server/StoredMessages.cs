// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>What a server takes of messages (SPEC.md § 5.9, L-5.9-18), which the handshake says to who may write.</summary>
public sealed record MessageLimits
{
    /// <summary>The bytes of UTF-8 of a body (<c>limits.message_size</c>), 512 to 4096.</summary>
    public int Size { get; init; } = 2048;

    /// <summary>What an account may write in a minute, all its devices together (<c>limits.messages_per_minute</c>).</summary>
    public int PerMinute { get; init; } = 10;

    /// <summary>What it may write in a day (<c>limits.messages_per_day</c>).</summary>
    public int PerDay { get; init; } = 100;

    /// <summary>The messages kept per conversation, and as many announcements (<c>limits.messages_kept</c>).</summary>
    public int Kept { get; init; } = 500;

    /// <summary>The days a message is kept (<c>limits.message_days</c>), 1 to 365.</summary>
    public int Days { get; init; } = 90;

    /// <summary>What is wrong with them, as (name, rule), or <c>null</c>.</summary>
    internal (string Name, string Rule)? Problem =>
        Size is < 512 or > 4096 ? ("message_limits.size", "512 to 4096 bytes (SPEC.md § 5.9)")
        : PerMinute < 1 ? ("message_limits.per_minute", "1 or more")
        : PerDay < 1 ? ("message_limits.per_day", "1 or more")
        : Kept < 1 ? ("message_limits.kept", "1 or more")
        : Days is < 1 or > 365 ? ("message_limits.days", "1 to 365 days (SPEC.md § 5.9)")
        : null;
}

/// <summary>What a message is about.</summary>
/// <param name="Kind"><c>title</c> or <c>homebrew</c>.</param>
/// <param name="Platform">Its platform.</param>
/// <param name="Id">Its title id, or its homebrew's id.</param>
public sealed record StoredSubject(string Kind, string Platform, string Id);

/// <summary>A message (SPEC.md § 5.9), as kept.</summary>
/// <param name="Id">Its id (<c>m_…</c>).</param>
/// <param name="From">Who speaks: <c>account</c> or <c>server</c>.</param>
/// <param name="By">The account that wrote it: for the server's own, the administrator's, never shown.</param>
/// <param name="User">The account whose conversation it is in; <c>null</c> for an announcement.</param>
/// <param name="ClientId">The <c>client_id</c> its writer drew.</param>
/// <param name="Created">When, Unix seconds.</param>
/// <param name="Body">Its text.</param>
public sealed record StoredMessage(string Id, string From, string By, string? User, string ClientId, long Created, string Body)
{
    /// <summary>The language of <see cref="Body"/>.</summary>
    public string? Language { get; init; }

    /// <summary>The message it answers.</summary>
    public string? ReplyTo { get; init; }

    /// <summary>What it is about.</summary>
    public StoredSubject? Subject { get; init; }

    /// <summary>The level of a server's message: <c>info</c> or <c>important</c>.</summary>
    public string? Level { get; init; }

    /// <summary>When a server's message is over, Unix seconds.</summary>
    public long? Expires { get; init; }

    /// <summary>The name an administrator signs with.</summary>
    public string? Author { get; init; }

    /// <summary>The name of the device that sent it, which the server takes from its token (L-5.9-4).</summary>
    public string? Device { get; init; }

    /// <summary>Its order, which the store gives.</summary>
    public long Seq { get; init; }

    /// <summary>Whether both say the same thing to the same account: what a <c>client_id</c> sent again must do (L-5.9-9).</summary>
    public bool SameContent(StoredMessage other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return User == other.User && Body == other.Body && Language == other.Language && ReplyTo == other.ReplyTo
            && Subject == other.Subject && Level == other.Level && Expires == other.Expires && Author == other.Author;
    }
}

/// <summary>
/// What the server keeps of messages (SPEC.md § 5.9); <see cref="MemoryMessages"/> keeps them in memory. The server
/// calls it one call at a time, and does the protocol's work: the text's form, the limits, the events, erasing.
/// </summary>
public interface IMessageStore
{
    /// <summary>
    /// Keeps a message as the newest, and gives it with its <see cref="StoredMessage.Seq"/>; <paramref name="accounts"/>: the
    /// accounts an announcement reaches, those that exist now (L-5.9-17). When the same <see cref="StoredMessage.From"/>
    /// and <see cref="StoredMessage.By"/> already have one with this <c>client_id</c>, gives that one and keeps nothing.
    /// </summary>
    ValueTask<StoredMessage> AddAsync(StoredMessage message, IReadOnlyCollection<string> accounts, CancellationToken cancellationToken = default);

    /// <summary>The message a sender wrote with this <c>client_id</c>, or <c>null</c>.</summary>
    ValueTask<StoredMessage?> FindAsync(string from, string by, string clientId, CancellationToken cancellationToken = default);

    /// <summary>What an account sees, the oldest first: its conversation without what it removed, and the announcements that reached it.</summary>
    ValueTask<IReadOnlyList<StoredMessage>> ViewAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>
    /// What the administrators see, the oldest first: everything (<c>null</c>), or one account's conversation without the
    /// announcements, with what the account removed from its own view.
    /// </summary>
    ValueTask<IReadOnlyList<StoredMessage>> EveryAsync(string? user, CancellationToken cancellationToken = default);

    /// <summary>The <see cref="StoredMessage.Seq"/> up to which an account has read; 0 at first.</summary>
    ValueTask<long> ReadUpToAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>Read up to <paramref name="seq"/>; <c>false</c>, and nothing changed, when the account had read as far (L-5.9-14).</summary>
    ValueTask<bool> MarkReadAsync(string user, long seq, CancellationToken cancellationToken = default);

    /// <summary>Removes a message from the account's view alone (L-5.9-15).</summary>
    ValueTask HideAsync(string user, string id, CancellationToken cancellationToken = default);

    /// <summary>Erases the oldest beyond <paramref name="kept"/> of an account's conversation, or of the announcements (<c>null</c>).</summary>
    ValueTask TrimAsync(string? user, int kept, CancellationToken cancellationToken = default);

    /// <summary>Erases what was created at <paramref name="until"/> or before, and what expired at <paramref name="now"/> or before (L-5.9-19).</summary>
    ValueTask PurgeAsync(long until, long now, CancellationToken cancellationToken = default);

    /// <summary>
    /// Erases an account's conversation, what it read, and its place among an announcement's accounts, so that one made
    /// later with its name does not see it (SPEC.md § 5.7).
    /// </summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="IMessageStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryMessages : IMessageStore
{
    private readonly Lock _lock = new();
    private readonly List<StoredMessage> _messages = []; // the oldest first
    private readonly Dictionary<string, HashSet<string>> _to = new(StringComparer.Ordinal); // an announcement's accounts, by its id
    private readonly HashSet<string> _hidden = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _read = new(StringComparer.Ordinal);
    private long _seq;

    /// <inheritdoc />
    public ValueTask<StoredMessage> AddAsync(StoredMessage message, IReadOnlyCollection<string> accounts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        lock (_lock)
        {
            if (Find(message.From, message.By, message.ClientId) is { } old)
            {
                return ValueTask.FromResult(old);
            }

            var kept = message with { Seq = ++_seq };
            _messages.Add(kept);
            if (kept.User is null)
            {
                _to[kept.Id] = new HashSet<string>(accounts, StringComparer.Ordinal);
            }

            return ValueTask.FromResult(kept);
        }
    }

    private StoredMessage? Find(string from, string by, string clientId) =>
        _messages.Find(m => m.From == from && m.By == by && m.ClientId == clientId);

    /// <inheritdoc />
    public ValueTask<StoredMessage?> FindAsync(string from, string by, string clientId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(Find(from, by, clientId));
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredMessage>> ViewAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredMessage>>(
                [.. _messages.Where(m => m.User is null ? _to[m.Id].Contains(user) : m.User == user && !_hidden.Contains(m.Id))]);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredMessage>> EveryAsync(string? user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredMessage>>([.. _messages.Where(m => user is null || m.User == user)]);
        }
    }

    /// <inheritdoc />
    public ValueTask<long> ReadUpToAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_read.GetValueOrDefault(user));
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> MarkReadAsync(string user, long seq, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (seq <= _read.GetValueOrDefault(user))
            {
                return ValueTask.FromResult(false);
            }

            _read[user] = seq;
            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask HideAsync(string user, string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_to.TryGetValue(id, out var accounts))
            {
                accounts.Remove(user);
            }
            else if (_messages.Exists(m => m.Id == id && m.User == user))
            {
                _hidden.Add(id);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask TrimAsync(string? user, int kept, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var same = _messages.Where(m => m.User == user).Select(m => m.Id).ToList();
            Drop(same.Take(Math.Max(same.Count - kept, 0)));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask PurgeAsync(long until, long now, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            Drop(_messages.Where(m => m.Created <= until || m.Expires <= now).Select(m => m.Id));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            Drop(_messages.Where(m => m.User == user).Select(m => m.Id));
            _read.Remove(user);
            foreach (var accounts in _to.Values)
            {
                accounts.Remove(user);
            }
        }

        return ValueTask.CompletedTask;
    }

    private void Drop(IEnumerable<string> ids)
    {
        var gone = ids.ToHashSet(StringComparer.Ordinal);
        if (gone.Count == 0)
        {
            return;
        }

        _messages.RemoveAll(m => gone.Contains(m.Id));
        _hidden.ExceptWith(gone);
        foreach (var id in gone)
        {
            _to.Remove(id);
        }
    }
}
