// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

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

    /// <summary>The level of a server's message, one of <see cref="RichMessages.Levels"/>.</summary>
    public string? Level { get; init; }

    /// <summary>When a server's message is over, Unix seconds.</summary>
    public long? Expires { get; init; }

    /// <summary>The name an administrator signs with.</summary>
    public string? Author { get; init; }

    /// <summary>The name of the device that sent it, which the server takes from its token (L-5.9-4).</summary>
    public string? Device { get; init; }

    /// <summary>The most a server's message is shown, one of <see cref="RichMessages.Displays"/>.</summary>
    public string? Display { get; init; }

    /// <summary>The same text in blocks: <see cref="Body"/> is their plain text.</summary>
    public IReadOnlyList<MessageBlock>? Rich { get; init; }

    /// <summary>The SHA-256 of its image, one that the store keeps.</summary>
    public string? Image { get; init; }

    /// <summary>Its buttons.</summary>
    public IReadOnlyList<MessageAction>? Actions { get; init; }

    /// <summary>Its order, which the store gives.</summary>
    public long Seq { get; init; }

    /// <summary>Whether both say the same thing to the same account: what a <c>client_id</c> sent again must do (L-5.9-9).</summary>
    public bool SameContent(StoredMessage other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return User == other.User && Body == other.Body && Language == other.Language && ReplyTo == other.ReplyTo
            && Subject == other.Subject && Level == other.Level && Expires == other.Expires && Author == other.Author
            && Display == other.Display && Image == other.Image
            && Same(Rich, other.Rich, b => b.ToJson()) && Same(Actions, other.Actions, a => a.ToJson());
    }

    private static bool Same<T>(IReadOnlyList<T>? one, IReadOnlyList<T>? other, Func<T, JsonObject> json) =>
        one is null || other is null ? one is null && other is null
            : one.Count == other.Count && one.Zip(other).All(p => JsonNode.DeepEquals(json(p.First), json(p.Second)));
}

/// <summary>What is kept of a message's image, its bytes apart.</summary>
/// <param name="Sha256">Its SHA-256, by which a message names it.</param>
/// <param name="Type"><c>image/png</c> or <c>image/jpeg</c>.</param>
/// <param name="Width">Its width, in pixels.</param>
/// <param name="Height">Its height, in pixels.</param>
/// <param name="Size">Its bytes.</param>
public sealed record StoredImage(string Sha256, string Type, long Width, long Height, long Size);

/// <summary>An account a message of the server was written to. Times are Unix seconds, to the minute.</summary>
/// <param name="User">The account.</param>
/// <param name="Views">Whether it says which messages it saw: without it, never show it as one that has not seen (L-5.9-59).</param>
public sealed record StoredRecipient(string User, bool Views)
{
    /// <summary>When it first saw the message, as it says.</summary>
    public long? Seen { get; init; }

    /// <summary>The id of the choice it picked last.</summary>
    public string? Choice { get; init; }

    /// <summary>When it picked it.</summary>
    public long? Answered { get; init; }
}

/// <summary>A console that a message was chosen for by its telemetry (L-5.9-48).</summary>
/// <param name="Console">The console of its entry (SPEC.md § 5.10).</param>
/// <param name="Homebrew">The app of its entry.</param>
/// <param name="Device">The name of the device that sent it.</param>
public sealed record StoredTarget(string Console, string Homebrew, string Device);

/// <summary>A message names an image that its store does not have (<see cref="IMessageStore.AddAsync"/>).</summary>
public sealed class NoSuchImageException : Exception
{
    /// <summary>It does not have it.</summary>
    public NoSuchImageException()
        : base("no such image")
    {
    }

    /// <summary>It does not have it, as <paramref name="message"/> says.</summary>
    public NoSuchImageException(string message)
        : base(message)
    {
    }

    /// <summary>It does not have it, as <paramref name="message"/> says, because of <paramref name="innerException"/>.</summary>
    public NoSuchImageException(string message, Exception innerException)
        : base(message, innerException)
    {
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
    /// <paramref name="targets"/>: the consoles it was chosen for by their telemetry, <c>null</c> for a message that was not.
    /// </summary>
    /// <exception cref="NoSuchImageException">Its <see cref="StoredMessage.Image"/> is not one the store has: nothing is kept.</exception>
    ValueTask<StoredMessage> AddAsync(
        StoredMessage message, IReadOnlyCollection<string> accounts, IReadOnlyList<StoredTarget>? targets = null, CancellationToken cancellationToken = default);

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

    /// <summary>Removes a message from the account's view alone (L-5.9-15): <see cref="RecipientsAsync"/> still gives the account.</summary>
    ValueTask HideAsync(string user, string id, CancellationToken cancellationToken = default);

    /// <summary>Erases the oldest beyond <paramref name="kept"/> of an account's conversation, or of the announcements (<c>null</c>).</summary>
    ValueTask TrimAsync(string? user, int kept, CancellationToken cancellationToken = default);

    /// <summary>Erases what was created at <paramref name="until"/> or before, and what expired at <paramref name="now"/> or before (L-5.9-19).</summary>
    ValueTask PurgeAsync(long until, long now, CancellationToken cancellationToken = default);

    /// <summary>
    /// Erases an account's conversation, what it read, saw and answered, whether it shares its views, and its place among an
    /// announcement's accounts, so that one made later with its name does not see it (SPEC.md § 5.7).
    /// </summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);

    // What a message holds beyond its text. Answers and views go with their message.

    /// <summary>
    /// Keeps the account's answer to a message, in place of the one before (L-5.9-46); <c>false</c>, and nothing changed,
    /// when it is the same choice or there is no such message.
    /// </summary>
    ValueTask<bool> AnswerAsync(string user, string id, string choice, long time, CancellationToken cancellationToken = default);

    /// <summary>The account's choices, by the id of the message.</summary>
    ValueTask<IReadOnlyDictionary<string, string>> AnswersAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>The account agrees to say which messages it saw, or stops: every view of it is then erased (L-5.9-58).</summary>
    ValueTask ShareViewsAsync(string user, bool share, CancellationToken cancellationToken = default);

    /// <summary>Whether it agreed; <c>false</c> at first (L-5.9-53).</summary>
    ValueTask<bool> SharesViewsAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>Erases every view, and every agreement to give them (L-5.9-58).</summary>
    ValueTask StopViewsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Keeps when the account first saw these messages, all of its view; nothing for one that does not share its views
    /// (L-5.9-57).
    /// </summary>
    ValueTask SawAsync(string user, IReadOnlyCollection<string> ids, long time, CancellationToken cancellationToken = default);

    /// <summary>The accounts a message was written to, by name, those that removed it included.</summary>
    ValueTask<IReadOnlyList<StoredRecipient>> RecipientsAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>
    /// The consoles that the messages chosen by telemetry were chosen for, by the id of the message: those of an account's
    /// conversation, or every one (<c>null</c>). A message whose consoles all stopped is there, with none.
    /// </summary>
    ValueTask<IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>>> TargetsAsync(string? user, CancellationToken cancellationToken = default);

    /// <summary>
    /// Takes a console, by its entry, out of the targets of its account's messages, which stay (L-5.9-51); <c>null</c> takes
    /// every console out of everyone's.
    /// </summary>
    ValueTask UntargetAsync(TelemetryKey? key, CancellationToken cancellationToken = default);

    /// <summary>Keeps an image that a message may name; one already kept has just come again (L-5.9-36).</summary>
    ValueTask KeepImageAsync(StoredImage image, ReadOnlyMemory<byte> data, long time, CancellationToken cancellationToken = default);

    /// <summary>What is kept of an image, or <c>null</c>.</summary>
    ValueTask<StoredImage?> ImageAsync(string sha256, CancellationToken cancellationToken = default);

    /// <summary>Its bytes, or <c>null</c>.</summary>
    ValueTask<byte[]?> ImageDataAsync(string sha256, CancellationToken cancellationToken = default);

    /// <summary>Erases the images whose last message is gone, and those that came before <paramref name="before"/> and that no message ever named.</summary>
    ValueTask SweepImagesAsync(long before, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="IMessageStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryMessages : IMessageStore
{
    private readonly Lock _lock = new();
    private readonly List<StoredMessage> _messages = []; // the oldest first
    private readonly Dictionary<string, HashSet<string>> _to = new(StringComparer.Ordinal); // an announcement's accounts, by its id
    private readonly HashSet<string> _hidden = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _read = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _removed = new(StringComparer.Ordinal); // the accounts that removed an announcement, by its id
    private readonly Dictionary<(string Id, string User), (string Choice, long Time)> _answers = [];
    private readonly Dictionary<(string Id, string User), long> _seen = [];
    private readonly HashSet<string> _views = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<StoredTarget>> _targets = new(StringComparer.Ordinal); // of the messages chosen by telemetry, by their id
    private readonly Dictionary<string, Kept> _images = new(StringComparer.Ordinal);
    private long _seq;

    /// <summary>An image, when it came last, and whether a message named it.</summary>
    private sealed record Kept(StoredImage Image, byte[] Data, long Came, bool Used);

    /// <inheritdoc />
    public ValueTask<StoredMessage> AddAsync(
        StoredMessage message, IReadOnlyCollection<string> accounts, IReadOnlyList<StoredTarget>? targets = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        lock (_lock)
        {
            if (Find(message.From, message.By, message.ClientId) is { } old)
            {
                return ValueTask.FromResult(old);
            }

            if (message.Image is { } sha256)
            {
                _images[sha256] = _images.TryGetValue(sha256, out var image) ? image with { Used = true } : throw new NoSuchImageException();
            }

            var kept = message with { Seq = ++_seq };
            _messages.Add(kept);
            if (kept.User is null)
            {
                _to[kept.Id] = new HashSet<string>(accounts, StringComparer.Ordinal);
            }

            if (targets is not null)
            {
                _targets[kept.Id] = [.. targets];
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
                if (accounts.Remove(user))
                {
                    _removed.TryAdd(id, new HashSet<string>(StringComparer.Ordinal));
                    _removed[id].Add(user);
                }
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
            _views.Remove(user);
            foreach (var accounts in _to.Values.Concat(_removed.Values))
            {
                accounts.Remove(user);
            }

            Without(_answers, k => k.User == user);
            Without(_seen, k => k.User == user);
        }

        return ValueTask.CompletedTask;
    }

    private static void Without<T>(Dictionary<(string Id, string User), T> of, Func<(string Id, string User), bool> gone)
    {
        foreach (var key in of.Keys.Where(gone).ToList())
        {
            of.Remove(key);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> AnswerAsync(string user, string id, string choice, long time, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (!_messages.Exists(m => m.Id == id) || (_answers.TryGetValue((id, user), out var before) && before.Choice == choice))
            {
                return ValueTask.FromResult(false);
            }

            _answers[(id, user)] = (choice, time);
            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, string>> AnswersAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyDictionary<string, string>>(
                _answers.Where(a => a.Key.User == user).ToDictionary(a => a.Key.Id, a => a.Value.Choice, StringComparer.Ordinal));
        }
    }

    /// <inheritdoc />
    public ValueTask ShareViewsAsync(string user, bool share, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (share)
            {
                _views.Add(user);
            }
            else
            {
                _views.Remove(user);
                Without(_seen, k => k.User == user);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> SharesViewsAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_views.Contains(user));
        }
    }

    /// <inheritdoc />
    public ValueTask StopViewsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _views.Clear();
            _seen.Clear();
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask SawAsync(string user, IReadOnlyCollection<string> ids, long time, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_views.Contains(user))
            {
                foreach (var m in _messages.Where(m => ids.Contains(m.Id)))
                {
                    _seen.TryAdd((m.Id, user), time);
                }
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredRecipient>> RecipientsAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            IEnumerable<string> users = _messages.Find(m => m.Id == id) is not { } found ? []
                : found.User is { } one ? [one]
                : _to[id].Concat(_removed.GetValueOrDefault(id) ?? []);
            var recipients = new List<StoredRecipient>();
            foreach (var user in users.Order(StringComparer.Ordinal))
            {
                var answered = _answers.TryGetValue((id, user), out var answer);
                recipients.Add(new StoredRecipient(user, _views.Contains(user))
                {
                    Seen = _seen.TryGetValue((id, user), out var seen) ? seen : null,
                    Choice = answered ? answer.Choice : null,
                    Answered = answered ? answer.Time : null,
                });
            }

            return ValueTask.FromResult<IReadOnlyList<StoredRecipient>>(recipients);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>>> TargetsAsync(string? user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>>>(_messages
                .Where(m => _targets.ContainsKey(m.Id) && (user is null || m.User == user))
                .ToDictionary(m => m.Id, m => (IReadOnlyList<StoredTarget>)[.. _targets[m.Id]], StringComparer.Ordinal));
        }
    }

    /// <inheritdoc />
    public ValueTask UntargetAsync(TelemetryKey? key, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var m in _messages.Where(m => key is null || m.User == key.User))
            {
                _targets.GetValueOrDefault(m.Id)?.RemoveAll(t => key is null || (t.Console == key.Console && t.Homebrew == key.Homebrew));
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask KeepImageAsync(StoredImage image, ReadOnlyMemory<byte> data, long time, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(image);
        lock (_lock)
        {
            _images[image.Sha256] = _images.TryGetValue(image.Sha256, out var kept) ? kept with { Came = time } : new Kept(image, data.ToArray(), time, false);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<StoredImage?> ImageAsync(string sha256, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_images.GetValueOrDefault(sha256)?.Image);
        }
    }

    /// <inheritdoc />
    public ValueTask<byte[]?> ImageDataAsync(string sha256, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult((byte[]?)_images.GetValueOrDefault(sha256)?.Data.Clone());
        }
    }

    /// <inheritdoc />
    public ValueTask SweepImagesAsync(long before, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var (sha256, kept) in _images.ToList())
            {
                if ((kept.Used || kept.Came < before) && !_messages.Exists(m => m.Image == sha256))
                {
                    _images.Remove(sha256);
                }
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
            _removed.Remove(id);
            _targets.Remove(id);
        }

        Without(_answers, k => gone.Contains(k.Id));
        Without(_seen, k => gone.Contains(k.Id));
    }
}
