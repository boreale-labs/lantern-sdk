// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>Messages between an account and the administrators (SPEC.md § 5.9).</summary>
public sealed partial class LanternServer
{
    /// <summary>A body above <c>limits.message_size</c> answers 413, not § 13's 400: its size is read here, not by the reader of documents.</summary>
    private static readonly Dictionary<string, int> MessageCaps = new(Limits.StringCaps) { ["body"] = BodyLimit };

    /// <summary>The parts of an administrator's message that this toolkit does not take yet, so does not announce, and what no
    /// administrator writes (L-5.9-49): refused, never dropped in silence (L-5.9-26).</summary>
    private static readonly string[] Untaken = ["display", "rich", "image", "actions", "targeted", "targets"];

    private readonly IMessageStore? _messages;
    private readonly MessageLimits _messageLimits;
    private readonly Limiter _messageMinute;
    private readonly Limiter _messageDay;
    private readonly Serial _messagesLock = new();

    [GeneratedRegex("^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*\\z", RegexOptions.CultureInvariant)]
    private static partial Regex LanguageTagPattern();

    private IMessageStore MessagesOf() => _messages ?? throw NotOffered;

    private static string? TextOf(JsonElement document, string name)
    {
        if (!document.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return value.ValueKind == JsonValueKind.String ? value.GetString() : throw ServerProblemException.BadRequest(name + " is a text.");
    }

    /// <summary>
    /// The subject a message is given: its form alone is checked, never whether the library has it (L-5.9-12).
    /// <c>null</c> for a kind of a later version, left out while the message goes; 400 for one not of its form.
    /// </summary>
    private static StoredSubject? SubjectOf(JsonElement document)
    {
        if (!document.TryGetProperty("subject", out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            string? Member(string name) => value.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var kind = Member("kind");
            if (Member("platform") is { } platform && Vocabulary.IsPlatform(platform))
            {
                if (kind == "title" && Member("title_id") is { } titleId && Profiles.TitleIdOk(platform, titleId))
                {
                    return new StoredSubject(kind, platform, titleId);
                }

                if (kind == "homebrew" && Member("homebrew") is { } homebrew && Vocabulary.IsHomebrewId(homebrew))
                {
                    return new StoredSubject(kind, platform, homebrew);
                }
            }

            if (kind is not (null or "title" or "homebrew") && Vocabulary.WordPattern().IsMatch(kind))
            {
                return null;
            }
        }

        throw ServerProblemException.BadRequest("subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.");
    }

    // What is kept. The methods named …Held run under the messages' lock.

    private async Task PurgeMessagesHeldAsync(IMessageStore store, CancellationToken ct, bool now = false)
    {
        if (now || PurgeDue("messages"))
        {
            await store.PurgeAsync(Now() - (_messageLimits.Days * 86400L), Now(), ct).ConfigureAwait(false);
        }
    }

    /// <summary>Those not yet to be erased (L-5.9-19): none is shown past its time, whenever it is erased.</summary>
    private List<StoredMessage> Live(IReadOnlyList<StoredMessage> found)
    {
        var now = Now();
        var until = now - (_messageLimits.Days * 86400L);
        return [.. found.Where(m => m.Created > until && (m.Expires is not { } expires || expires > now))];
    }

    private async Task<List<StoredMessage>> ViewHeldAsync(IMessageStore store, string user, CancellationToken ct)
    {
        await PurgeMessagesHeldAsync(store, ct).ConfigureAwait(false);
        return Live(await store.ViewAsync(user, ct).ConfigureAwait(false));
    }

    private async Task<List<StoredMessage>> EveryHeldAsync(IMessageStore store, string? user, CancellationToken ct)
    {
        await PurgeMessagesHeldAsync(store, ct).ConfigureAwait(false);
        return Live(await store.EveryAsync(user, ct).ConfigureAwait(false));
    }

    private async Task<(int Seen, int Unread)> CountsHeldAsync(IMessageStore store, string user, CancellationToken ct)
    {
        var seen = await ViewHeldAsync(store, user, ct).ConfigureAwait(false);
        var read = await store.ReadUpToAsync(user, ct).ConfigureAwait(false);
        return (seen.Count, seen.Count(m => m.From == "server" && m.Seq > read));
    }

    /// <summary>Erases an account's messages (SPEC.md § 5.7, L-5.7-7).</summary>
    private async Task ForgetMessagesAsync(string name, CancellationToken ct)
    {
        if (_messages is { } store)
        {
            await _messagesLock.RunAsync(async () =>
            {
                await store.ForgetAsync(name, ct).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// What the administrators see, the oldest first: every conversation and the announcements, or one account's
    /// conversation. For an application's own pages. Nothing without <see cref="ServerOptions.Messages"/>.
    /// </summary>
    public async Task<IReadOnlyList<StoredMessage>> EveryMessageAsync(string? user = null, CancellationToken cancellationToken = default) =>
        _messages is { } store
            ? await _messagesLock.RunAsync(() => EveryHeldAsync(store, user, cancellationToken)).ConfigureAwait(false)
            : [];

    /// <summary>The messages an account sees, and those of the server it has not read.</summary>
    public async Task<(int Seen, int Unread)> MessageCountsAsync(string user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return _messages is { } store
            ? await _messagesLock.RunAsync(() => CountsHeldAsync(store, user, cancellationToken)).ConfigureAwait(false)
            : (0, 0);
    }

    // What is written.

    /// <summary>
    /// A message as its writer gives it, what the administrators alone may say left out; 400 or 413 when its text is not
    /// one (L-5.9-6).
    /// </summary>
    private StoredMessage Draft(JsonElement document, string from, string by, string? user)
    {
        var clientId = TextOf(document, "client_id");
        var body = TextOf(document, "body");
        var language = TextOf(document, "language");
        if (clientId is null || !MessageRules.ClientIdOk(clientId))
        {
            throw ServerProblemException.BadRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.");
        }

        if (body is null || !MessageRules.BodyOk(body))
        {
            throw ServerProblemException.BadRequest("body is a plain text, not blank, its only control character the line feed.");
        }

        if (Encoding.UTF8.GetByteCount(body) > _messageLimits.Size)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"A message is {_messageLimits.Size} bytes of UTF-8 at most."));
        }

        if (language is not null && !LanguageTagPattern().IsMatch(language))
        {
            throw ServerProblemException.BadRequest("language is a language tag, such as fr or pt-BR.");
        }

        return new StoredMessage("m_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 9)), from, by, user, clientId, Now(), body)
        {
            Language = language,
            ReplyTo = TextOf(document, "reply_to"),
            Subject = SubjectOf(document),
        };
    }

    /// <summary>
    /// The message kept, and whether it is new. The same <c>client_id</c> again gives the one already kept, and counts for
    /// nothing (L-5.9-9); with another content, 409 (L-5.9-10).
    /// </summary>
    private Task<(StoredMessage Kept, bool Made)> KeepMessageAsync(StoredMessage draft, IReadOnlyCollection<string> to, CancellationToken ct)
    {
        var store = MessagesOf();
        (StoredMessage, bool) Replayed(StoredMessage old) => old.SameContent(draft)
            ? (old, false)
            : throw Conflict("This client_id is another message's (SPEC.md § 5.9).");

        return _messagesLock.RunAsync(async () =>
        {
            await PurgeMessagesHeldAsync(store, ct, now: true).ConfigureAwait(false);
            if (await store.FindAsync(draft.From, draft.By, draft.ClientId, ct).ConfigureAwait(false) is { } old)
            {
                return Replayed(old);
            }

            if (draft.ReplyTo is { } answered)
            {
                var conversation = draft.From == "account"
                    ? await ViewHeldAsync(store, draft.By, ct).ConfigureAwait(false)
                    : await EveryHeldAsync(store, draft.User, ct).ConfigureAwait(false);
                if (!conversation.Exists(m => m.Id == answered))
                {
                    throw ServerProblemException.BadRequest("reply_to is a message of this conversation (SPEC.md § 5.9).");
                }
            }

            if (draft.From == "account")
            {
                // All its devices together (L-5.9-13)
                var now = Now();
                var wait = Math.Max(_messageMinute.Wait(draft.By, now), _messageDay.Wait(draft.By, now));
                if (wait > 0)
                {
                    throw ServerProblemException.SlowDown(
                        wait, Text.Format($"At most {_messageLimits.PerMinute} messages a minute and {_messageLimits.PerDay} a day."));
                }

                _messageMinute.Record(draft.By, now);
                _messageDay.Record(draft.By, now);
            }

            var kept = await store.AddAsync(draft, to, ct).ConfigureAwait(false);
            if (kept.Id != draft.Id)
            {
                return Replayed(kept); // another process kept it meanwhile
            }

            await store.TrimAsync(draft.User, _messageLimits.Kept, ct).ConfigureAwait(false);
            return (kept, true);
        });
    }

    /// <summary>
    /// Writes as the administrators do, for an application's own pages: to one account, or to everyone
    /// (<see cref="AdminMessageCreate.User"/> or <see cref="AdminMessageCreate.Everyone"/>). <paramref name="by"/> is the
    /// administrator's account when there is one: it is never shown; <see cref="AdminMessageCreate.Author"/> is the name
    /// they sign with. The account's devices and the administrators' get the event (SPEC.md § 18.2).
    /// </summary>
    /// <exception cref="ServerProblemException">What the route would answer.</exception>
    public async Task<StoredMessage> WriteMessageAsync(AdminMessageCreate message, string by = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(by);
        MessagesOf();
        return (await WriteAsServerAsync(JsonSerializer.SerializeToElement(message.ToJson()), by, cancellationToken).ConfigureAwait(false)).Kept;
    }

    private async Task<(StoredMessage Kept, bool Made)> WriteAsServerAsync(JsonElement document, string by, CancellationToken ct)
    {
        var gate = PairingGate();
        foreach (var key in Untaken)
        {
            if (document.TryGetProperty(key, out var part) && part.ValueKind != JsonValueKind.Null)
            {
                throw ServerProblemException.BadRequest(Text.Format($"This server takes no {key} in a message (SPEC.md § 5.9)."));
            }
        }

        var user = TextOf(document, "user");
        var told = document.TryGetProperty("everyone", out var value) && value.ValueKind != JsonValueKind.Null;
        var everyone = told && value.ValueKind == JsonValueKind.True;
        if (told != everyone || (user is null) != everyone)
        {
            throw ServerProblemException.BadRequest("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).");
        }

        if (user is not null && await gate.Auth.Accounts.AccountAsync(user, ct).ConfigureAwait(false) is null)
        {
            throw ServerProblemException.BadRequest(Text.Format($"No account named {Text.Clip(user, 64)}."));
        }

        var level = TextOf(document, "level") ?? "info";
        if (level is not ("info" or "important"))
        {
            throw ServerProblemException.BadRequest("level is info or important.");
        }

        var author = TextOf(document, "author")?.Trim();
        if (author is not null && !ServerAbout.LineOk(author, Limits.MaxName))
        {
            throw ServerProblemException.BadRequest("author is the name to sign with, 512 bytes at most, without control characters.");
        }

        long? expires = null;
        if (TextOf(document, "expires") is { } until)
        {
            expires = ServerTime.ParseRfc3339(until);
            if (expires is null || expires <= Now())
            {
                throw ServerProblemException.BadRequest("expires is an RFC 3339 time in the future.");
            }
        }

        var draft = Draft(document, "server", by, user) with { Level = level, Expires = expires, Author = author };
        if (user is null && draft.ReplyTo is not null)
        {
            throw ServerProblemException.BadRequest("An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9).");
        }

        IReadOnlyList<string> to = user is not null
            ? [user]
            : [.. (gate.Auth.Admin is { } admin ? await admin.UsersAsync(ct).ConfigureAwait(false) : throw Conflict("This server cannot list its accounts: write to one.")).Select(u => u.Name)];
        var (kept, made) = await KeepMessageAsync(draft, user is null ? to : [], ct).ConfigureAwait(false);
        if (made)
        {
            await MessageEventAsync(to, kept, ct).ConfigureAwait(false);
        }

        return (kept, made);
    }

    /// <summary>
    /// The event <c>message</c> (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each account's
    /// own count, which <see cref="MessageEventFor"/> gives to it alone. Never the text.
    /// </summary>
    private async Task MessageEventAsync(IReadOnlyList<string> users, StoredMessage? message, CancellationToken ct)
    {
        if (_hub is null)
        {
            return;
        }

        var data = new JsonObject { ["schema"] = Documents.Schema };
        if (message is not null)
        {
            data["id"] = message.Id;
            data["from"] = message.From;
        }

        var store = MessagesOf();
        data["unread"] = await _messagesLock.RunAsync(async () =>
        {
            var counts = new JsonObject();
            foreach (var user in users)
            {
                counts[user] = (await CountsHeldAsync(store, user, ct).ConfigureAwait(false)).Unread;
            }

            return counts;
        }).ConfigureAwait(false);
        Record("message", data, new EventAudience { User = message?.User });
    }

    /// <summary>
    /// The event <c>message</c> for this caller (SPEC.md § 18.2): to an account it is about, with its own count; to an
    /// admin, with whose conversation it is, when a message was written. <c>null</c> for anyone else.
    /// </summary>
    private static JsonObject? MessageEventFor(Caller caller, HubEvent e)
    {
        var unread = caller.Name is { } name && caller.Scopes.Contains("messages") ? (e.Data["unread"] as JsonObject)?[name] : null;
        var admin = e.Data.ContainsKey("id") && caller.Scopes.Contains("admin");
        if (unread is null && !admin)
        {
            return null;
        }

        var data = new JsonObject();
        foreach (var (key, value) in e.Data.Where(d => d.Key != "unread"))
        {
            data[key] = value?.DeepClone();
        }

        if (admin && e.Audience.User is { } user)
        {
            data["user"] = user;
        }

        if (unread is not null)
        {
            data["unread"] = unread.DeepClone();
        }

        return data;
    }

    // What is read.

    /// <summary>
    /// A subject as this caller sees it: with its name when the library has it and the caller may read it (L-5.9-12);
    /// <c>null</c> when a rating cap would hide it, or would if the library had it (L-5.9-20).
    /// </summary>
    private async Task<MessageSubject?> SubjectForAsync(Caller caller, StoredSubject subject, CancellationToken ct)
    {
        string? name;
        bool hidden;
        var title = subject.Kind == "title";
        if (title)
        {
            name = await TitleNameAsync(subject.Platform, subject.Id, ct).ConfigureAwait(false);
            hidden = caller.RatingCap is not null && (await HiderAsync(caller, ct).ConfigureAwait(false)).Hides(subject.Platform, subject.Id);
        }
        else
        {
            var entry = await HomebrewNamedAsync(subject.Platform, subject.Id, ct).ConfigureAwait(false);
            name = entry?.Name;
            hidden = Ratings.HiddenByCap(entry?.Ratings ?? [], caller.RatingCap);
        }

        if (caller.RatingCap is not null && (hidden || name is null))
        {
            return null;
        }

        return new MessageSubject
        {
            Kind = subject.Kind,
            Platform = subject.Platform,
            TitleId = title ? subject.Id : null,
            Homebrew = title ? null : subject.Id,
            Name = caller.Scopes.Contains("library") ? name : null,
        };
    }

    /// <summary>
    /// A message as its account sees it, or, without <paramref name="read"/>, as the administrators do: with whose
    /// conversation it is, and without what the account read.
    /// </summary>
    private async Task<Message> MessageForAsync(Caller caller, StoredMessage m, long? read, CancellationToken ct, long? schema = null) => new()
    {
        Schema = schema,
        Id = m.Id,
        From = m.From,
        Announcement = m.User is null ? true : null,
        Author = m.Author,
        Body = m.Body,
        Language = m.Language,
        Created = ServerTime.FormatRfc3339(m.Created),
        Level = m.From == "server" ? m.Level ?? "info" : null,
        Expires = m.Expires is { } expires ? ServerTime.FormatRfc3339(expires) : null,
        ReplyTo = m.ReplyTo,
        Subject = m.Subject is { } subject ? await SubjectForAsync(caller, subject, ct).ConfigureAwait(false) : null,
        IsRead = m.From == "server" && read is { } upTo ? m.Seq <= upTo : null,
        Device = m.Device,
        User = read is null ? m.User : null,
    };

    private async Task<(List<Message> Items, Page<StoredMessage> Page)> MessagePageAsync(
        Dictionary<string, string> q, Caller caller, List<StoredMessage> found, long? read, string scope, CancellationToken ct)
    {
        var page = AdminPage(q, found, m => [-m.Seq], scope); // the newest first
        var items = new List<Message>();
        foreach (var m in page.Items)
        {
            items.Add(await MessageForAsync(caller, m, read, ct).ConfigureAwait(false));
        }

        return (items, page);
    }

    /// <summary><c>GET</c> and <c>POST &lt;base&gt;/v1/messages</c>: the account's conversation, and what it writes in it.</summary>
    private async Task<ServerReply> MessagesRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        var q = Query(request);
        if (request.Method != "POST")
        {
            var (found, read) = await _messagesLock.RunAsync(async () =>
                (await ViewHeldAsync(store, user, ct).ConfigureAwait(false), await store.ReadUpToAsync(user, ct).ConfigureAwait(false))).ConfigureAwait(false);
            var (items, page) = await MessagePageAsync(q, caller, found, read, Listings.ScopeOf(new JsonArray("messages", user)), ct).ConfigureAwait(false);
            return JsonReply(request, 200, new Messages
            {
                Schema = Documents.Schema,
                Items = items,
                Total = page.Total,
                Next = page.Next,
                Unread = found.Count(m => m.From == "server" && m.Seq > read),
            }.ToJson());
        }

        // level, expires, author, announcement and device are not the account's to give (L-5.9-4, L-5.9-11)
        var draft = Draft(DocumentOf(request, caps: MessageCaps), "account", user, user) with { Device = caller.Device };
        var (kept, made) = await KeepMessageAsync(draft, [], ct).ConfigureAwait(false);
        if (made)
        {
            await MessageEventAsync([user], kept, ct).ConfigureAwait(false);
        }

        return JsonReply(request, made ? 201 : 200, (await MessageForAsync(caller, kept, 0, ct, Documents.Schema).ConfigureAwait(false)).ToJson());
    }

    private async Task<StoredMessage> InViewHeldAsync(IMessageStore store, string user, string id, CancellationToken ct) =>
        (await ViewHeldAsync(store, user, ct).ConfigureAwait(false)).Find(m => m.Id == id) ?? throw ServerProblemException.NotFound("No such message.");

    /// <summary><c>POST &lt;base&gt;/v1/messages/read</c>: read up to a message, never back (L-5.9-14).</summary>
    private async Task<ServerReply> MessagesReadAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        Query(request);
        var raw = DocumentOf(request);
        var upTo = Model("up_to is the id of the last message read.", () => MessageRead.FromJson(raw)).UpTo
            ?? throw ServerProblemException.BadRequest("up_to is the id of the last message read.");
        var changed = await _messagesLock.RunAsync(async () => await store.MarkReadAsync(
            user, (await InViewHeldAsync(store, user, upTo, ct).ConfigureAwait(false)).Seq, ct).ConfigureAwait(false)).ConfigureAwait(false);
        if (changed)
        {
            await MessageEventAsync([user], null, ct).ConfigureAwait(false);
        }

        return NoContent(request);
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/messages/{id}</c>: from the account's own view alone (L-5.9-15).</summary>
    private async Task<ServerReply> MessageDeleteAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        Query(request);
        await _messagesLock.RunAsync(async () =>
        {
            await store.HideAsync(user, (await InViewHeldAsync(store, user, id, ct).ConfigureAwait(false)).Id, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
        await MessageEventAsync([user], null, ct).ConfigureAwait(false);
        return NoContent(request);
    }

    /// <summary><c>GET</c> and <c>POST &lt;base&gt;/v1/admin/messages</c>: every conversation, or one's (<c>?user=</c>), and an answer.</summary>
    private async Task<ServerReply> AdminMessagesAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        if (request.Method != "POST")
        {
            var user = q.GetValueOrDefault("user");
            var found = (await EveryMessageAsync(user, ct).ConfigureAwait(false)).ToList();
            var (items, page) = await MessagePageAsync(q, caller, found, null, Listings.ScopeOf(new JsonArray("admin-messages", user)), ct).ConfigureAwait(false);
            return JsonReply(request, 200, new AdminMessages { Schema = Documents.Schema, Items = items, Total = page.Total, Next = page.Next }.ToJson());
        }

        var (kept, made) = await WriteAsServerAsync(DocumentOf(request, caps: MessageCaps), Owner(caller), ct).ConfigureAwait(false);
        return JsonReply(request, made ? 201 : 200, (await MessageForAsync(caller, kept, null, ct, Documents.Schema).ConfigureAwait(false)).ToJson());
    }
}
