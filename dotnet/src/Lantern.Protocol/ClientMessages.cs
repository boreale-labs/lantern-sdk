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
/// they hold unless the user asks, and do nothing because of what they say (L-5.9-21 to L-5.9-23).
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
    /// Writes as the administrators (scope <c>admin</c>), to one account (<see cref="AdminMessageCreate.User"/>) or to
    /// everyone (<see cref="AdminMessageCreate.Everyone"/>); its <c>client_id</c> as in <see cref="SendMessageAsync"/>.
    /// </summary>
    /// <exception cref="DocumentException">The text is not one, it goes to no one or to both, or an announcement answers a message.</exception>
    public Task<Message> SendAdminMessageAsync(AdminMessageCreate message, CancellationToken cancellationToken = default)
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
        return PostMessageAsync("/admin/messages", message.ToJson(), cancellationToken);
    }
}
