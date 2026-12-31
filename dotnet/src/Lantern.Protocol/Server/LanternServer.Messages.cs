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

    /// <summary>The scope of a message's image: that of an account's messages, or the administrators' (L-5.9-37).</summary>
    private const string MessagesOrAdmin = "@messages";

    private readonly IMessageStore? _messages;
    private readonly MessageLimits _messageLimits;
    private readonly Limiter _messageMinute;
    private readonly Limiter _messageDay;
    private readonly Serial _messagesLock = new();
    private readonly Underway _underway = new();
    private volatile MessageParts _messageParts;

    /// <summary>Whether the store may hold views although none are taken: those of before, to erase at the first use (L-5.9-58).</summary>
    private bool _viewsLeft = true;

    /// <summary>Whether the store may hold consoles although no telemetry is taken: those of before, to take out at the first use (L-5.9-51).</summary>
    private bool _targetsLeft = true;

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
        if (_viewsLeft && !MessageParts.Views)
        {
            await store.StopViewsAsync(ct).ConfigureAwait(false);
            _viewsLeft = false;
        }

        if (_targetsLeft && _telemetry is null)
        {
            await store.UntargetAsync(null, ct).ConfigureAwait(false);
            _targetsLeft = false;
        }

        if (now || PurgeDue("messages"))
        {
            await store.PurgeAsync(Now() - (_messageLimits.Days * 86400L), Now(), ct).ConfigureAwait(false);
            await SweepImagesHeldAsync(store, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Erases the images whose last message is gone, and those no message named within a day (L-5.9-36).</summary>
    private ValueTask SweepImagesHeldAsync(IMessageStore store, CancellationToken ct) => store.SweepImagesAsync(Now() - 86400, ct);

    /// <summary>What the administrators' messages may hold beyond a text (SPEC.md § 5.9), and whether views are taken.</summary>
    public MessageParts MessageParts => _messageParts;

    /// <summary>
    /// Changes <see cref="MessageParts"/> while the server runs: a part turned off leaves every message, those written
    /// before included (L-5.9-25), and turning <see cref="MessageParts.Views"/> off erases every view and every agreement to
    /// give them (L-5.9-58).
    /// </summary>
    /// <exception cref="DocumentException">They are not what SPEC.md allows.</exception>
    /// <exception cref="ServerProblemException">404 without <see cref="ServerOptions.Messages"/>.</exception>
    public async Task SetMessagePartsAsync(MessageParts parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        var store = MessagesOf();
        if (parts.Problem is { } problem)
        {
            throw new DocumentException(problem.Name, problem.Rule);
        }

        await _messagesLock.RunAsync(async () =>
        {
            var stale = _viewsLeft && !MessageParts.Views;
            if (!parts.Views)
            {
                _messageParts = parts; // none is taken from now on, whatever the store does
            }

            if (stale || !parts.Views)
            {
                await store.StopViewsAsync(cancellationToken).ConfigureAwait(false);
            }

            _viewsLeft = parts.Views;
            _messageParts = parts;
            return 0;
        }).ConfigureAwait(false);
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

    /// <summary>An account's counts, those of the level <c>quiet</c> when the server has it, and whether it shares its views when it may.</summary>
    private sealed record MessageTotals(int Seen, int Unread, int? UnreadQuiet, bool? Views);

    /// <summary>The messages of the server not read, and those of them that are <c>quiet</c>: <c>null</c> on a server without that level.</summary>
    private (int Unread, int? Quiet) UnreadOf(List<StoredMessage> seen, long read)
    {
        var unread = seen.FindAll(m => m.From == "server" && m.Seq > read);
        return (unread.Count, MessageParts.Quiet ? unread.Count(m => m.Level == "quiet") : null);
    }

    private async Task<MessageTotals> TotalsHeldAsync(IMessageStore store, string user, CancellationToken ct)
    {
        var seen = await ViewHeldAsync(store, user, ct).ConfigureAwait(false);
        var (unread, quiet) = UnreadOf(seen, await store.ReadUpToAsync(user, ct).ConfigureAwait(false));
        return new MessageTotals(seen.Count, unread, quiet, MessageParts.Views ? await store.SharesViewsAsync(user, ct).ConfigureAwait(false) : null);
    }

    private Task<MessageTotals> MessageTotalsAsync(string user, CancellationToken ct)
    {
        var store = MessagesOf();
        return _messagesLock.RunAsync(() => TotalsHeldAsync(store, user, ct));
    }

    /// <summary>Erases an account's messages (SPEC.md § 5.7, L-5.7-7).</summary>
    private async Task ForgetMessagesAsync(string name, CancellationToken ct)
    {
        if (_messages is { } store)
        {
            await _messagesLock.RunAsync(async () =>
            {
                await store.ForgetAsync(name, ct).ConfigureAwait(false);
                await SweepImagesHeldAsync(store, ct).ConfigureAwait(false);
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

    /// <summary>The messages an account sees, and those of the server it has not read, the <c>quiet</c> ones included.</summary>
    public async Task<(int Seen, int Unread)> MessageCountsAsync(string user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return _messages is not null && await MessageTotalsAsync(user, cancellationToken).ConfigureAwait(false) is { } totals
            ? (totals.Seen, totals.Unread)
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
    /// nothing (L-5.9-9); with another content, 409 (L-5.9-10). <paramref name="targets"/>: as <see cref="IMessageStore.AddAsync"/>.
    /// </summary>
    private Task<(StoredMessage Kept, bool Made)> KeepMessageAsync(
        StoredMessage draft, IReadOnlyCollection<string> to, IReadOnlyList<StoredTarget>? targets, CancellationToken ct)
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

            StoredMessage kept;
            try
            {
                kept = await store.AddAsync(draft, to, targets, ct).ConfigureAwait(false);
            }
            catch (NoSuchImageException)
            {
                throw ServerProblemException.BadRequest("image names an image sent before: send its bytes first (SPEC.md § 5.9).");
            }

            if (kept.Id != draft.Id)
            {
                return Replayed(kept); // another process kept it meanwhile
            }

            await store.TrimAsync(draft.User, _messageLimits.Kept, ct).ConfigureAwait(false);
            await SweepImagesHeldAsync(store, ct).ConfigureAwait(false);
            return (kept, true);
        });
    }

    /// <summary>
    /// Writes as the administrators do, for an application's own pages: to one account, or to everyone
    /// (<see cref="AdminMessageCreate.User"/> or <see cref="AdminMessageCreate.Everyone"/>). <paramref name="by"/> is the
    /// administrator's account when there is one: it is never shown; <see cref="AdminMessageCreate.Author"/> is the name
    /// they sign with. <see cref="AdminMessageCreate.Display"/>, <see cref="AdminMessageCreate.Rich"/>,
    /// <see cref="AdminMessageCreate.Image"/> (what <see cref="KeepMessageImageAsync"/> gave) and
    /// <see cref="AdminMessageCreate.Actions"/> are of what <see cref="MessageParts"/> offers. The account's devices and the
    /// administrators' get the event (SPEC.md § 18.2).
    /// </summary>
    /// <exception cref="ServerProblemException">What the route would answer.</exception>
    public async Task<StoredMessage> WriteMessageAsync(AdminMessageCreate message, string by = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(by);
        MessagesOf();
        using var work = _underway.Begin();
        return (await WriteAsServerAsync(JsonSerializer.SerializeToElement(message.ToJson()), by, cancellationToken).ConfigureAwait(false)).Kept;
    }

    private async Task<(StoredMessage Kept, bool Made)> WriteAsServerAsync(JsonElement document, string by, CancellationToken ct)
    {
        var (kept, made, to) = await KeepAsServerAsync(document, by, null, ct).ConfigureAwait(false);
        if (made)
        {
            await MessageEventAsync(to, kept, ct).ConfigureAwait(false);
        }

        return (kept, made);
    }

    /// <summary>
    /// <see cref="WriteAsServerAsync"/> without the event, with the accounts to tell; <paramref name="targets"/>: as
    /// <see cref="IMessageStore.AddAsync"/>.
    /// </summary>
    private async Task<(StoredMessage Kept, bool Made, IReadOnlyList<string> To)> KeepAsServerAsync(
        JsonElement document, string by, IReadOnlyList<StoredTarget>? targets, CancellationToken ct)
    {
        var gate = PairingGate();
        if (document.TryGetProperty("targeted", out _) || document.TryGetProperty("targets", out _))
        {
            throw ServerProblemException.BadRequest("A message says that telemetry chose it when this server chose by it (SPEC.md § 5.9)."); // L-5.9-49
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
        var offered = MessageParts;
        if (!offered.Levels.Contains(level))
        {
            throw ServerProblemException.BadRequest("level is one of " + string.Join(", ", offered.Levels) + ".");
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

        try
        {
            var parts = PartReader.Read(document, offered, draft.Body, level, expires is not null);
            draft = draft with { Display = parts.Display, Rich = parts.Rich, Image = parts.Image, Actions = parts.Actions };
        }
        catch (FormatException error)
        {
            throw ServerProblemException.BadRequest(error.Message + " (SPEC.md § 5.9)"); // L-5.9-26
        }

        IReadOnlyList<string> to = user is not null
            ? [user]
            : [.. (gate.Auth.Admin is { } admin ? await admin.UsersAsync(ct).ConfigureAwait(false) : throw Conflict("This server cannot list its accounts: write to one.")).Select(u => u.Name)];
        var (kept, made) = await KeepMessageAsync(draft, user is null ? to : [], targets, ct).ConfigureAwait(false);
        return (kept, made, to);
    }

    /// <summary>
    /// The event <c>message</c> (SPEC.md § 18.2): of a new one, or of what is read, answered or removed alone; with each account's
    /// own counts, which <see cref="MessageEventFor"/> gives to it alone. Never the text.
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
            if (message.From == "server")
            {
                data["level"] = LevelOf(message);
            }
        }

        var store = MessagesOf();
        var totals = await _messagesLock.RunAsync(async () =>
        {
            var counts = new List<(string User, MessageTotals Of)>();
            foreach (var user in users)
            {
                counts.Add((user, await TotalsHeldAsync(store, user, ct).ConfigureAwait(false)));
            }

            return counts;
        }).ConfigureAwait(false);
        data["unread"] = new JsonObject(totals.Select(t => KeyValuePair.Create(t.User, (JsonNode?)t.Of.Unread)));
        data["unread_quiet"] = new JsonObject(
            totals.Where(t => t.Of.UnreadQuiet is not null).Select(t => KeyValuePair.Create(t.User, (JsonNode?)t.Of.UnreadQuiet)));
        Record("message", data, new EventAudience { User = message?.User });
    }

    /// <summary>
    /// The event <c>message</c> for this caller (SPEC.md § 18.2): to an account it is about, with its own counts; to an
    /// admin, with whose conversation it is, when a message was written. <c>null</c> for anyone else.
    /// </summary>
    private static JsonObject? MessageEventFor(Caller caller, StoredEvent e)
    {
        var unread = caller.Name is { } name && caller.Scopes.Contains("messages") ? (e.Data["unread"] as JsonObject)?[name] : null;
        var admin = e.Data.ContainsKey("id") && caller.Scopes.Contains("admin");
        if (unread is null && !admin)
        {
            return null;
        }

        var data = new JsonObject();
        foreach (var (key, value) in e.Data.Where(d => d.Key is not ("unread" or "unread_quiet")))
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
            if ((e.Data["unread_quiet"] as JsonObject)?[caller.Name!] is { } quiet)
            {
                data["unread_quiet"] = quiet.DeepClone();
            }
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
            // A suspended access reads its messages as one without the scope library (L-5.11-10)
            Name = caller.Scopes.Contains("library") && caller.State != CallerState.Frozen ? name : null,
        };
    }

    /// <summary>The level given of a message of the server: <c>info</c> for one that is not announced (L-5.9-25).</summary>
    private string LevelOf(StoredMessage m) => m.Level is { } level && MessageParts.Levels.Contains(level) ? level : "info";

    /// <summary>
    /// A button as this caller sees it, with the name of what it opens and, when it asks, what the account
    /// <paramref name="chosen"/>; <c>null</c> when a rating cap hides what it opens (L-5.9-20).
    /// </summary>
    private async Task<MessageAction?> ActionForAsync(Caller caller, MessageAction action, string? chosen, CancellationToken ct)
    {
        var button = MessageButton.Read(action);
        if (button.Platform is { } platform && (button.Homebrew ?? button.TitleId) is { } id)
        {
            var kind = button.Homebrew is null ? "title" : "homebrew";
            if (await SubjectForAsync(caller, new StoredSubject(kind, platform, id), ct).ConfigureAwait(false) is not { } subject)
            {
                return null;
            }

            button = button with { Name = subject.Name };
        }

        return (button.Kind == "answer" ? button with { Chosen = chosen } : button).ToAction();
    }

    private async Task<IReadOnlyList<MessageAction>?> ActionsForAsync(Caller caller, StoredMessage m, string? chosen, CancellationToken ct)
    {
        var offered = MessageParts.Actions;
        var actions = new List<MessageAction>();
        foreach (var action in (m.Actions ?? []).Where(a =>
            offered.Contains(a.Kind) && (caller.State != CallerState.Frozen || a.Kind is "answer" or "link"))) // L-5.11-10
        {
            if (await ActionForAsync(caller, action, chosen, ct).ConfigureAwait(false) is { } shown)
            {
                actions.Add(shown);
            }
        }

        return actions.Count > 0 ? actions : null;
    }

    private async Task<MessageImage?> ImageForAsync(StoredMessage m, CancellationToken ct) =>
        m.Image is { } sha256 && MessageParts.Image > 0 && await MessagesOf().ImageAsync(sha256, ct).ConfigureAwait(false) is { } image
            ? new MessageImage
            {
                Url = Base + "/v1/messages/images/" + image.Sha256,
                Sha256 = image.Sha256,
                Type = image.Type,
                Width = image.Width,
                Height = image.Height,
                Size = image.Size,
            }
            : null;

    /// <summary>
    /// A message as its account sees it, or, without <paramref name="read"/>, as the administrators do: with whose
    /// conversation it is, and without what the account read. Of what it holds beyond its text, what this server announces
    /// now (L-5.9-25). <paramref name="chosen"/>: the account's own answer; <paramref name="targets"/>: the consoles of a message
    /// chosen by telemetry.
    /// </summary>
    private async Task<Message> MessageForAsync(Caller caller, StoredMessage m, long? read, CancellationToken ct, long? schema = null, string? chosen = null, IReadOnlyList<StoredTarget>? targets = null) => new()
    {
        Schema = schema,
        Id = m.Id,
        From = m.From,
        Announcement = m.User is null ? true : null,
        Author = m.Author,
        Body = m.Body,
        Language = m.Language,
        Created = ServerTime.FormatRfc3339(m.Created),
        Level = m.From == "server" ? LevelOf(m) : null,
        Expires = m.Expires is { } expires ? ServerTime.FormatRfc3339(expires) : null,
        ReplyTo = m.ReplyTo,
        Subject = m.Subject is { } subject ? await SubjectForAsync(caller, subject, ct).ConfigureAwait(false) : null,
        IsRead = m.From == "server" && read is { } upTo ? m.Seq <= upTo : null,
        Device = m.Device,
        User = read is null ? m.User : null,
        Display = m.Display is { } display && MessageParts.Displays.Contains(display) ? display : null,
        Rich = m.Rich is { } rich && rich.Count <= MessageParts.Rich ? rich : null,
        Image = await ImageForAsync(m, ct).ConfigureAwait(false),
        Actions = await ActionsForAsync(caller, m, chosen, ct).ConfigureAwait(false),
        Targeted = targets is null ? null : true,
        Targets = TargetsFor(targets),
    };

    private async Task<(List<Message> Items, Page<StoredMessage> Page)> MessagePageAsync(
        Dictionary<string, string> q, Caller caller, List<StoredMessage> found, long? read, string scope,
        IReadOnlyDictionary<string, IReadOnlyList<StoredTarget>> targets, CancellationToken ct, IReadOnlyDictionary<string, string>? chosen = null)
    {
        var page = AdminPage(q, found, m => [-m.Seq], scope); // the newest first
        var items = new List<Message>();
        foreach (var m in page.Items)
        {
            items.Add(await MessageForAsync(
                caller, m, read, ct, chosen: chosen?.GetValueOrDefault(m.Id), targets: targets.GetValueOrDefault(m.Id)).ConfigureAwait(false));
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
            await SettleTargetsAsync(user, ct).ConfigureAwait(false);
            var (found, read, answers, targets) = await _messagesLock.RunAsync(async () => (
                await ViewHeldAsync(store, user, ct).ConfigureAwait(false),
                await store.ReadUpToAsync(user, ct).ConfigureAwait(false),
                await store.AnswersAsync(user, ct).ConfigureAwait(false),
                await store.TargetsAsync(user, ct).ConfigureAwait(false))).ConfigureAwait(false);
            var (items, page) = await MessagePageAsync(q, caller, found, read, Listings.ScopeOf(new JsonArray("messages", user)), targets, ct, answers).ConfigureAwait(false);
            var (unread, quiet) = UnreadOf(found, read);
            return JsonReply(request, 200, new Messages
            {
                Schema = Documents.Schema,
                Items = items,
                Total = page.Total,
                Next = page.Next,
                Unread = unread,
                UnreadQuiet = quiet,
            }.ToJson());
        }

        // level, expires, author, announcement, device and the parts beyond a text are not the account's to give (L-5.9-4, L-5.9-11)
        var draft = Draft(DocumentOf(request, caps: MessageCaps), "account", user, user) with { Device = caller.Device };
        var (kept, made) = await KeepMessageAsync(draft, [], null, ct).ConfigureAwait(false);
        if (made)
        {
            await MessageEventAsync([user], kept, ct).ConfigureAwait(false);
        }

        return JsonReply(request, made ? 201 : 200, (await MessageForAsync(caller, kept, 0, ct, Documents.Schema).ConfigureAwait(false)).ToJson());
    }

    private async Task<StoredMessage> InViewHeldAsync(IMessageStore store, string user, string id, CancellationToken ct) =>
        (await ViewHeldAsync(store, user, ct).ConfigureAwait(false)).Find(m => m.Id == id) ?? throw ServerProblemException.NotFound("No such message.");

    /// <summary>The time an answer or a view came, to the minute.</summary>
    private long ThisMinute() => Now() / 60 * 60;

    /// <summary><c>POST &lt;base&gt;/v1/messages/read</c>: read up to a message, never back (L-5.9-14), and which were seen (L-5.9-57).</summary>
    private async Task<ServerReply> MessagesReadAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        Query(request);
        var raw = DocumentOf(request);
        var body = Model("up_to is the id of the last message read, seen the ids of those seen.", () => MessageRead.FromJson(raw));
        if (body.UpTo is null && body.Seen is null)
        {
            throw ServerProblemException.BadRequest("Give up_to, the id of the last message read, seen, the ids of those seen, or both.");
        }

        if (body.Seen is { Count: < 1 or > RichMessages.SeenAtOnce })
        {
            throw ServerProblemException.BadRequest(Text.Format($"seen lists 1 to {RichMessages.SeenAtOnce} ids of messages."));
        }

        var changed = await _messagesLock.RunAsync(async () =>
        {
            var moved = body.UpTo is { } upTo
                && await store.MarkReadAsync(user, (await InViewHeldAsync(store, user, upTo, ct).ConfigureAwait(false)).Seq, ct).ConfigureAwait(false);

            // An id that is not of a message of the server in the view is ignored: it may have gone since
            if (body.Seen is { } seen && MessageParts.Views && await store.SharesViewsAsync(user, ct).ConfigureAwait(false))
            {
                var mine = (await ViewHeldAsync(store, user, ct).ConfigureAwait(false)).Where(m => m.From == "server" && seen.Contains(m.Id));
                await store.SawAsync(user, [.. mine.Select(m => m.Id)], ThisMinute(), ct).ConfigureAwait(false);
            }

            return moved;
        }).ConfigureAwait(false);
        if (changed)
        {
            await MessageEventAsync([user], null, ct).ConfigureAwait(false);
        }

        return NoContent(request);
    }

    /// <summary><c>PUT &lt;base&gt;/v1/messages/{id}/answer</c>: the account's answer, the last one for all its devices (L-5.9-46).</summary>
    private async Task<ServerReply> MessageAnswerAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        Query(request);
        var raw = DocumentOf(request);
        var choice = Model("An answer is {schema, choice}, the id of one of the message's choices.", () => MessageAnswer.FromJson(raw)).Choice;
        var changed = await _messagesLock.RunAsync(async () =>
        {
            var m = await InViewHeldAsync(store, user, id, ct).ConfigureAwait(false);
            if (m.Actions?.FirstOrDefault(a => a.Kind == "answer") is not { } asked || !MessageParts.Actions.Contains("answer"))
            {
                throw ServerProblemException.BadRequest("This message asks for no answer.");
            }

            return MessageButton.Read(asked).Choices.Any(c => c.Id == choice)
                ? await store.AnswerAsync(user, m.Id, choice, ThisMinute(), ct).ConfigureAwait(false)
                : throw ServerProblemException.BadRequest("choice is the id of one of the message's choices.");
        }).ConfigureAwait(false);
        if (changed)
        {
            await MessageEventAsync([user], null, ct).ConfigureAwait(false); // `chosen` changed for its other devices
        }

        return NoContent(request);
    }

    /// <summary>
    /// <c>GET &lt;base&gt;/v1/messages/images/{sha256}</c>: a message's image, for an account whose view holds a message with
    /// it, and for an admin (L-5.9-37). Reading it is no view, and nothing is kept of it (L-5.9-39).
    /// </summary>
    private async Task<ServerReply> MessageImageRouteAsync(ServerRequest request, Caller caller, string sha256, CancellationToken ct)
    {
        var store = MessagesOf();
        Query(request);
        var found = await _messagesLock.RunAsync(async () =>
        {
            var seen = (caller.Scopes.Contains("admin") && caller.State != CallerState.Frozen)
                || (await ViewHeldAsync(store, Owner(caller), ct).ConfigureAwait(false)).Exists(m => m.Image == sha256);
            return seen && await store.ImageAsync(sha256, ct).ConfigureAwait(false) is { } image
                && await store.ImageDataAsync(sha256, ct).ConfigureAwait(false) is { } data
                    ? LibraryFile.FromBytes(data, image.Type)
                    : null;
        }).ConfigureAwait(false) ?? throw ServerProblemException.NotFound("No such image.");
        ServerReply reply;
        if (ETagMatches(request.Headers["If-None-Match"] ?? string.Empty, found.ETag))
        {
            var headers = new Headers();
            SetCaching(headers, request);
            reply = new ServerReply(304, headers.Set("ETag", found.ETag));
        }
        else
        {
            reply = ServeFile(request, found);
        }

        reply.Headers.Set("Cache-Control", "private, max-age=31536000, immutable");
        return reply;
    }

    /// <summary>
    /// <c>PATCH &lt;base&gt;/v1/account</c>: whether the account says which messages it saw (SPEC.md § 5.9), which it alone
    /// sets (L-5.9-53). It answers as <c>GET</c>.
    /// </summary>
    private async Task<ServerReply> AccountUpdateAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = MessagesOf();
        var user = Owner(caller);
        Query(request);
        var raw = DocumentOf(request);
        var views = Model("A change is {schema, views}, true or false.", () => AccountUpdate.FromJson(raw)).Views;
        await _messagesLock.RunAsync(async () =>
        {
            if (views && !MessageParts.Views)
            {
                throw new ServerProblemException(403, "forbidden", "This server does not keep which messages were seen.");
            }

            await store.ShareViewsAsync(user, views, ct).ConfigureAwait(false);
            return 0;
        }).ConfigureAwait(false);
        return await AccountRouteAsync(request, caller, ct).ConfigureAwait(false);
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
            var store = MessagesOf();
            await SettleTargetsAsync(null, ct).ConfigureAwait(false);
            var (found, targets) = await _messagesLock.RunAsync(async () => (
                await EveryHeldAsync(store, user, ct).ConfigureAwait(false),
                await store.TargetsAsync(user, ct).ConfigureAwait(false))).ConfigureAwait(false);
            var (items, page) = await MessagePageAsync(
                q, caller, found, null, Listings.ScopeOf(new JsonArray("admin-messages", user)), targets, ct).ConfigureAwait(false);
            return JsonReply(request, 200, new AdminMessages { Schema = Documents.Schema, Items = items, Total = page.Total, Next = page.Next }.ToJson());
        }

        var (kept, made) = await WriteAsServerAsync(DocumentOf(request, caps: MessageCaps), Owner(caller), ct).ConfigureAwait(false);
        return JsonReply(request, made ? 201 : 200, (await MessageForAsync(caller, kept, null, ct, Documents.Schema).ConfigureAwait(false)).ToJson());
    }

    /// <summary>
    /// Keeps an image for the messages to come, for a day at least, and gives its SHA-256, by which a message names it
    /// (L-5.9-36).
    /// </summary>
    /// <exception cref="ServerProblemException">413 above <see cref="MessageParts.Image"/> bytes, 400 for what is not a PNG or a JPEG, whole, not animated, of 64x64 to 1280x720 pixels, 404 when no image is offered.</exception>
    public async Task<string> KeepMessageImageAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var most = MessageParts.Image;
        if (_messages is not { } store || most == 0)
        {
            throw ServerProblemException.NotFound("This server takes no image in a message.");
        }

        if (data.Length > most)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"An image is {most} bytes at most here."));
        }

        StoredImage image;
        try
        {
            image = PartReader.Image(data.Span);
        }
        catch (FormatException error)
        {
            throw ServerProblemException.BadRequest("Not an image a message may hold: " + error.Message + ".");
        }

        return await _messagesLock.RunAsync(async () =>
        {
            await store.KeepImageAsync(image, data, Now(), cancellationToken).ConfigureAwait(false);
            return image.Sha256;
        }).ConfigureAwait(false);
    }

    /// <summary>
    /// Whom a message of the server was written to, of the accounts there still are, by name: their answers, and what those
    /// that agreed say they saw. For an application's own pages: never show as "not seen" an account that does not share its
    /// views (L-5.9-59).
    /// </summary>
    /// <exception cref="ServerProblemException">404 for another message.</exception>
    public async Task<IReadOnlyList<StoredRecipient>> MessageRecipientsAsync(string id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        var store = MessagesOf();
        var found = await _messagesLock.RunAsync(async () =>
            (await EveryHeldAsync(store, null, cancellationToken).ConfigureAwait(false)).Exists(m => m.Id == id && m.From == "server")
                ? await store.RecipientsAsync(id, cancellationToken).ConfigureAwait(false)
                : throw ServerProblemException.NotFound("No such message of the server.")).ConfigureAwait(false);
        var accounts = PairingGate().Auth.Accounts;
        var recipients = new List<StoredRecipient>();
        foreach (var recipient in found)
        {
            if (await accounts.AccountAsync(recipient.User, cancellationToken).ConfigureAwait(false) is not null)
            {
                recipients.Add(recipient);
            }
        }

        return recipients;
    }

    /// <summary><c>PUT &lt;base&gt;/v1/admin/messages/images/{sha256}</c>: an image for the messages to come.</summary>
    private async Task<ServerReply> AdminMessageImageAsync(ServerRequest request, string sha256, CancellationToken ct)
    {
        Query(request);
        if (!Vocabulary.IsLowerSha256(sha256))
        {
            throw ServerProblemException.NotFound("Not a SHA-256.");
        }

        if (request.Body.Length <= MessageParts.Image && Digests.Sha256Hex(request.Body.Span) != sha256)
        {
            throw ServerProblemException.BadRequest("These bytes have another SHA-256.");
        }

        await KeepMessageImageAsync(request.Body, ct).ConfigureAwait(false);
        return NoContent(request);
    }

    /// <summary><c>GET &lt;base&gt;/v1/admin/messages/{id}/recipients</c>: whom a message of the server went to.</summary>
    private async Task<ServerReply> AdminMessageRecipientsAsync(ServerRequest request, string id, CancellationToken ct)
    {
        var q = Query(request);
        var found = await MessageRecipientsAsync(id, ct).ConfigureAwait(false);
        var page = AdminPage(q, found, r => [r.User], Listings.ScopeOf(new JsonArray("admin-message-recipients", id)));
        var views = MessageParts.Views;
        return JsonReply(request, 200, new AdminMessageRecipients
        {
            Schema = Documents.Schema,
            Items =
            [
                .. page.Items.Select(r => new MessageRecipient
                {
                    User = r.User,
                    Views = views ? r.Views : null, // and never "not seen" for who does not share them (L-5.9-59)
                    Seen = views && r is { Views: true, Seen: { } seen } ? ServerTime.FormatRfc3339(seen) : null,
                    Answer = r is { Choice: { } choice, Answered: { } answered }
                        ? new MessageRecipientAnswer { Choice = choice, Time = ServerTime.FormatRfc3339(answered) }
                        : null,
                }),
            ],
            Total = page.Total,
            Next = page.Next,
        }.ToJson());
    }
}
