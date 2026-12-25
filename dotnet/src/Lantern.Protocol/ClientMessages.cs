// SPDX-License-Identifier: MIT

using System.Text;

namespace Lantern;

/// <summary>What <see cref="LanternClient.SendMessageAsync"/> writes besides the text; every field is optional.</summary>
public sealed record MessageOptions
{
    /// <summary>The language of the text (<c>fr</c>, <c>pt-BR</c>).</summary>
    public string? Language { get; init; }

    /// <summary>The id of the message it answers.</summary>
    public string? ReplyTo { get; init; }

    /// <summary>The title or the homebrew it is about.</summary>
    public MessageSubject? Subject { get; init; }
}

/// <summary>What <see cref="LanternClient.AdminMessagesAsync"/> asks.</summary>
public sealed record AdminMessagesOptions
{
    /// <summary>Only this account's conversation.</summary>
    public string? User { get; init; }

    /// <summary>The page.</summary>
    public AdminList List { get; init; } = new();
}

/// <summary>
/// Messages with the administrators (SPEC.md § 5.9). Show <c>body</c> and <c>author</c> as plain text, open no address
/// they hold unless the user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23). What a message of the
/// server holds beyond its text is shown as <see cref="Abilities.Show"/> says.
/// </summary>
public sealed partial class LanternClient
{
    /// <summary>
    /// The <c>client_id</c> of a message to write (SPEC.md § 5.9): draw it once, keep it with the draft, and give it again
    /// when the message is sent again after a cut, so that the server keeps one message (L-5.9-8).
    /// </summary>
    public string NewClientId()
    {
        Span<byte> random = stackalloc byte[18];
        _options.Entropy(random);
        return Signatures.ToBase64Url(random);
    }

    /// <summary>
    /// What a server would refuse is refused before it is sent (L-5.9-6); the size is counted in bytes of UTF-8, against
    /// the server's own limit once its handshake is read.
    /// </summary>
    private void CheckMessage(string body, string clientId)
    {
        ArgumentNullException.ThrowIfNull(body);
        ArgumentNullException.ThrowIfNull(clientId);
        if (!MessageRules.BodyOk(body))
        {
            throw new DocumentException("body", "a message is a plain text, not blank, its only control character the line feed");
        }

        if (Hello?.Limits?.MessageSize is { } size && Encoding.UTF8.GetByteCount(body) > size)
        {
            throw new DocumentException("body", Text.Format($"a message is {size} bytes of UTF-8 at most on this server"));
        }

        if (!MessageRules.ClientIdOk(clientId))
        {
            throw new DocumentException("client_id", "client_id is 16 to 64 letters, digits, '_' and '-': see NewClientId()");
        }
    }

    /// <summary>
    /// The account's conversation with the administrators and their announcements, the newest first, with the count of
    /// those not read (scope <c>messages</c>).
    /// </summary>
    public Task<Messages> MessagesAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("messages", "/messages", list ?? new AdminList()), Messages.FromJson, cancellationToken);

    /// <summary>Every message of the conversation, page by page, as they come.</summary>
    public IAsyncEnumerable<Message> AllMessagesAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<Messages, Message>("messages", list ?? new AdminList(), (l, c) => MessagesAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>
    /// Writes to the administrators. <paramref name="clientId"/> is drawn once per message, with
    /// <see cref="NewClientId"/>: after a cut, send again with the same one, and the server keeps one message (L-5.9-8).
    /// </summary>
    /// <exception cref="DocumentException">The text is not one, or is above <c>limits.message_size</c> bytes of UTF-8 once the handshake is read.</exception>
    /// <exception cref="ProblemException">409 when <paramref name="clientId"/> is another message's; 429 past the server's limits; 413 for a text too large.</exception>
    public Task<Message> SendMessageAsync(string body, string clientId, MessageOptions? options = null, CancellationToken cancellationToken = default)
    {
        CheckMessage(body, clientId);
        var message = new MessageCreate
        {
            Schema = Documents.Schema,
            ClientId = clientId,
            Body = body,
            Language = options?.Language,
            ReplyTo = options?.ReplyTo,
            Subject = options?.Subject,
        };
        return PostMessageAsync("/messages", message.ToJson(), cancellationToken);
    }

    private async Task<Message> PostMessageAsync(string path, System.Text.Json.Nodes.JsonNode body, CancellationToken cancellationToken)
    {
        var reply = await AdminPostAsync("message", path, body, [200, 201], [], cancellationToken).ConfigureAwait(false);
        return Document(reply.Body, "message", Message.FromJson);
    }

    /// <summary>Marks as read the message <paramref name="upTo"/> and all before it, on every device of the account.</summary>
    public Task MarkMessagesReadAsync(string upTo, CancellationToken cancellationToken = default)
    {
        CheckId(upTo, "up_to");
        var body = new MessageRead { Schema = Documents.Schema, UpTo = upTo }.ToJson();
        return AdminPostAsync("messages read", "/messages/read", body, [], [204], cancellationToken);
    }

    /// <summary>Removes a message from the account's view, on every device; the administrators keep theirs.</summary>
    public Task RemoveMessageAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        return AdminDeleteAsync("message", "/messages/" + Origins.Quote(id), null, cancellationToken);
    }

    /// <summary>
    /// Sends the choice the user picked among those of a message's button <c>answer</c>, in place of the one before, for
    /// the whole account; the message then gives it as chosen. Say before the press that the administrators see it, with
    /// the account's name. Nothing else tells the server that a button was pressed (L-5.9-47).
    /// </summary>
    public Task AnswerMessageAsync(string id, string choice, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        CheckId(choice, "choice");
        var body = new MessageAnswer { Schema = Documents.Schema, Choice = choice }.ToJson();
        return SendAsync(
            new Call("answer", "/messages/" + Origins.Quote(id) + "/answer") { Method = "PUT", Statuses = [], EmptyStatuses = [204], Body = Json(body), JsonBody = true },
            cancellationToken);
    }

    /// <summary>
    /// A message's image, checked before anything decodes it: from this server's origin alone, no redirect followed, its
    /// size, its SHA-256, its type and its dimensions as said (L-5.9-38). <c>null</c> when anything differs: show the
    /// message without it, and no error.
    /// </summary>
    public async Task<byte[]?> MessageImageAsync(MessageImage image, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(image);
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        return image.Size is > 0 and <= RichMessages.ImageLimit
            ? await PictureAsync("image", image.Url, image.Type, image.Size, anonymous: false, d => RichMessages.CheckImage(image, d) == IconProblem.None, cancellationToken)
                .ConfigureAwait(false)
            : null;
    }

    /// <summary>
    /// Says that these messages were seen: their whole text was on the screen, opened and read to its end, or in a poster;
    /// never one that was a notice, a banner, a line of the list, or that was seen before its user agreed (L-5.9-52,
    /// L-5.9-56). The account's <see cref="AccountDetails.Views"/> is read again first: <c>false</c> when it does not share
    /// them, and nothing was sent; erase those you kept.
    /// </summary>
    public async Task<bool> SaySeenAsync(IEnumerable<string> ids, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var once = ids.Distinct(StringComparer.Ordinal).ToList();
        once.ForEach(id => CheckId(id, "seen"));
        if (once.Count == 0)
        {
            return true;
        }

        if ((await AccountAsync(cancellationToken).ConfigureAwait(false)).Views is not true)
        {
            return false;
        }

        foreach (var some in once.Chunk(RichMessages.SeenAtOnce))
        {
            var body = new MessageRead { Schema = Documents.Schema, Seen = some }.ToJson();
            await AdminPostAsync("messages seen", "/messages/read", body, [], [204], cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    /// <summary>
    /// Every conversation and the announcements, the newest first, or the conversation of one account alone (scope
    /// <c>admin</c>).
    /// </summary>
    public Task<AdminMessages> AdminMessagesAsync(AdminMessagesOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminMessagesOptions();
        var call = AdminCall("messages", "/admin/messages", options.List);
        if (options.User is { } user)
        {
            CheckName(user, "user");
            call.Query.Add(("user", user));
        }

        return GetAsync(call, AdminMessages.FromJson, cancellationToken);
    }

    /// <summary>Every message, page by page, as they come.</summary>
    public IAsyncEnumerable<Message> AllAdminMessagesAsync(AdminMessagesOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminMessagesOptions();
        return AdminPages<AdminMessages, Message>(
            "messages", options.List, (l, c) => AdminMessagesAsync(options with { List = l }, c), p => (p.Items, p.Next), cancellationToken);
    }

    /// <summary>
    /// Whom a message of the server went to, by name, with their answers (scope <c>admin</c>).
    /// <see cref="MessageRecipient.Views"/> <c>false</c> says that the account does not share what it saw, never that it did
    /// not see the message (L-5.9-59).
    /// </summary>
    public Task<AdminMessageRecipients> AdminMessageRecipientsAsync(string id, AdminList? list = null, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        return GetAsync(
            AdminCall("recipients", "/admin/messages/" + Origins.Quote(id) + "/recipients", list ?? new AdminList()), AdminMessageRecipients.FromJson, cancellationToken);
    }

    /// <summary>Every account a message of the server went to, page by page, as they come.</summary>
    public IAsyncEnumerable<MessageRecipient> AllAdminMessageRecipientsAsync(string id, AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<AdminMessageRecipients, MessageRecipient>(
            "recipients", list ?? new AdminList(), (l, c) => AdminMessageRecipientsAsync(id, l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>What the server's handshake announces, read when it was not yet.</summary>
    private async Task<HandshakeLimits> AnnouncedAsync(CancellationToken cancellationToken) =>
        (Hello ?? await HandshakeAsync(cancellationToken).ConfigureAwait(false)).Limits ?? new HandshakeLimits();

    /// <summary>
    /// Sends an image for the messages to come (scope <c>admin</c>), and gives its SHA-256, by which
    /// <see cref="AdminMessageCreate.Image"/> names it: a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels,
    /// <c>limits.message_image</c> bytes at most. The server keeps it for a day at least.
    /// </summary>
    /// <exception cref="DocumentException">It is not such an image, or this server takes none: nothing is sent.</exception>
    public async Task<string> KeepMessageImageAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var most = (await AnnouncedAsync(cancellationToken).ConfigureAwait(false)).MessageImage ?? throw NoImage();
        if (data.Length > most)
        {
            throw new DocumentException("image", Text.Format($"an image is {most} bytes at most on this server"));
        }

        var shape = ServerIcons.Shape(data.Span);
        if (shape is null || shape.Animated || !RichMessages.ImageSidesOk(shape.Width, shape.Height))
        {
            throw new DocumentException("image", "an image is a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels");
        }

        var sha256 = Digests.Sha256Hex(data.Span);
        var call = new Call("image", "/admin/messages/images/" + sha256) { Method = "PUT", Statuses = [], EmptyStatuses = [204], Body = data.ToArray() };
        call.Headers.Add(("Content-Type", shape.Type));
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
        return sha256;
    }

    private static DocumentException NoImage() => new("image", "this server takes no image in a message");

    /// <summary>
    /// Refuses what this server does not announce of what a message holds beyond a text: an older one would drop it in
    /// silence, and what is sent to everyone cannot be taken back (L-5.9-27).
    /// </summary>
    private async Task CheckPartsAsync(AdminMessageCreate message, CancellationToken cancellationToken)
    {
        var level = message.Level is null or "info" or "important";
        if (level && message.Display is null && message.Rich is null && message.Image is null && message.Actions is null)
        {
            return; // a text, which every server takes
        }

        var limits = await AnnouncedAsync(cancellationToken).ConfigureAwait(false);
        if (!level && limits.MessageLevels?.Contains(message.Level!) is not true)
        {
            throw new DocumentException("level", Text.Format($"this server does not take the level \"{message.Level}\" in a message"));
        }

        if (message.Display is { } display && limits.MessageDisplays?.Contains(display) is not true)
        {
            throw new DocumentException("display", Text.Format($"this server does not take the display \"{display}\" in a message"));
        }

        foreach (var action in message.Actions ?? [])
        {
            if (limits.MessageActions?.Contains(action.Kind) is not true)
            {
                throw new DocumentException("actions", Text.Format($"this server does not take the button \"{action.Kind}\" in a message"));
            }
        }

        if (message.Image is not null && limits.MessageImage is null)
        {
            throw NoImage();
        }

        if (message.Rich is { } rich)
        {
            var most = limits.MessageRich ?? throw new DocumentException("rich", "this server takes no text in blocks");
            if (rich.Count < 1 || rich.Count > most)
            {
                throw new DocumentException("rich", Text.Format($"a text is 1 to {most} blocks on this server"));
            }

            if (RichMessages.PlainRich(rich) != message.Body)
            {
                throw new DocumentException("body", "the body is the plain text of rich: see RichMessages.PlainRich()");
            }
        }

        if (message.Display is "banner" or "poster" && message.Expires is null)
        {
            throw new DocumentException("expires", "a banner or a poster needs expires");
        }
    }

    /// <summary>
    /// Writes as the administrators (scope <c>admin</c>), to one account (<see cref="AdminMessageCreate.User"/>) or to
    /// everyone (<see cref="AdminMessageCreate.Everyone"/>); its <c>client_id</c> as in <see cref="SendMessageAsync"/>.
    /// <see cref="AdminMessageCreate.Display"/>, <see cref="AdminMessageCreate.Rich"/>, <see cref="AdminMessageCreate.Image"/>,
    /// <see cref="AdminMessageCreate.Actions"/> and the level <c>quiet</c> go only to a server that announces them in
    /// <c>limits</c> (L-5.9-27). The body says everything: older clients show it alone.
    /// </summary>
    /// <exception cref="DocumentException">The text is not one, it goes to no one or to both, an announcement answers a message, or this server does not take a part of it: nothing is sent.</exception>
    public async Task<Message> SendAdminMessageAsync(AdminMessageCreate message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Everyone is false || (message.User is null) == (message.Everyone is null))
        {
            throw new DocumentException("user", "a message goes to one account (user) or to everyone, not both");
        }

        if (message.Everyone is true && message.ReplyTo is not null)
        {
            throw new DocumentException("reply_to", "an announcement answers no message");
        }

        CheckMessage(message.Body, message.ClientId);
        await CheckPartsAsync(message, cancellationToken).ConfigureAwait(false);
        return await PostMessageAsync("/admin/messages", message.ToJson(), cancellationToken).ConfigureAwait(false);
    }
}
