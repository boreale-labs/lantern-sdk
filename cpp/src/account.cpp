// One's own account (SPEC.md § 5.8), its messages (§ 5.9), and the server's
// icon (§ 4.2).
#include <algorithm>
#include <array>

#include <lantern/client.hpp>
#include <lantern/encoding.hpp>
#include <lantern/icon.hpp>
#include <lantern/messages.hpp>
#include <lantern/rich_messages.hpp>

#include "client_internal.hpp"
#include "text_internal.hpp"

namespace lantern
{

using detail::add_query;
using detail::append_segment;
using detail::bytes_of;

namespace
{

constexpr std::size_t client_id_bytes = 18;
constexpr std::size_t id_limit        = 128;

void add_page(String& url, const PageQuery& page)
{
    bool first = true;
    add_query(url, first, "page_size", page.page_size);
    add_query(url, first, "cursor", page.cursor);
}

// A 401 about the signature (a wrong clock) says nothing of the token.
bool is_dead_token(const Error& error) noexcept
{
    return error.status() == 401 && error.code() != Code::signature_required
        && error.code() != Code::signature_invalid && error.code() != Code::signature_expired
        && error.code() != Code::signature_replayed;
}

Result<void> check_id(std::string_view id)
{
    if (id.empty() || id.size() > id_limit)
        return fail(Category::usage, "a message's id is 1 to 128 characters");
    return {};
}

// Refuses what a server of these limits does not announce: an older one would drop it in silence, and what is
// sent to everyone cannot be taken back (L-5.9-27).
Result<void> check_parts(
    const AdminMessageCreate& message, const HandshakeLimits& limits, const Allocator& allocator)
{
    if (!message.level.empty())
    {
        const bool known = limits.message_levels.empty()
            ? message.level == "info" || message.level == "important"
            : std::ranges::contains(limits.message_levels, message.level);
        if (!known)
            return fail(Category::usage, "this server does not take that level in a message");
    }
    if (!message.display.empty() && !std::ranges::contains(limits.message_displays, message.display))
        return fail(Category::usage, "this server does not take that display in a message");
    for (const MessageAction& action : message.actions)
    {
        if (!std::ranges::contains(limits.message_actions, action.kind))
            return fail(Category::usage, "this server does not take a button of that kind");
    }
    if (message.image && limits.message_image.value_or(0) == 0)
        return fail(Category::usage, "this server takes no image in a message");
    if (!message.rich.empty())
    {
        if (message.rich.size() > limits.message_rich.value_or(0))
            return fail(Category::usage, "this server takes no text in blocks, or not that many of them");
        if (plain_rich(message.rich, allocator) != message.body)
            return fail(Category::usage, "body is the plain text of rich: set_rich() writes both");
    }
    if ((message.display == "banner" || message.display == "poster") && message.expires.empty())
        return fail(Category::usage, "a banner or a poster needs expires (SPEC.md 5.9)");
    return {};
}

} // namespace

std::optional<Vector<std::byte>> Client::server_icon()
{
    if (!handshake_ || !handshake_->about || !handshake_->about->icon)
        return std::nullopt;
    const ServerIcon& icon = *handshake_->about->icon;
    if (icon.size == 0 || icon.size > icon_limit)
        return std::nullopt;
    const auto url = resolve_url(origin(), icon.url, allocator_);
    if (!url)
        return std::nullopt;
    const auto parts = split_url(*url);
    if (!parts || !same_origin(*parts, origin()))
        return std::nullopt;
    Call call;
    call.url          = *url;
    call.anonymous    = true;
    call.accept       = icon.type;
    call.max_body     = static_cast<std::size_t>(icon.size);
    const auto answer = fetch(call);
    if (!answer || answer->status != 200)
        return std::nullopt;
    const auto data = bytes_of(answer->body);
    if (icon_problem(icon, data) != IconProblem::none)
        return std::nullopt;
    return Vector<std::byte>(data.begin(), data.end(), allocator_);
}

Read<AccountDetails> Client::account()
{
    if (auto ok = ready(Family::account); !ok)
        return std::unexpected(ok.error());
    const auto url = api_url("/account");
    return read<AccountDetails>(Method::get, *url, read_account_details);
}

Read<AccountDetails> Client::share_views(bool share)
{
    if (auto ok = ready(Family::messages); !ok)
        return std::unexpected(ok.error());
    AccountUpdate change(allocator_);
    change.views = share;
    String body(allocator_);
    write_account_update(change, body);
    const auto url = api_url("/account");
    return read<AccountDetails>(Method::patch, *url, read_account_details, body);
}

Read<AccountDevices> Client::account_devices(const PageQuery& page)
{
    if (auto ok = ready(Family::account); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/account/devices");
    add_page(*url, page);
    return read<AccountDevices>(Method::get, *url, read_account_devices);
}

Read<AccountDevice> Client::update_current_device(const AccountDeviceUpdate& change)
{
    if (auto ok = ready(Family::account); !ok)
        return std::unexpected(ok.error());
    if (change.device.empty() && !change.app)
        return fail(Category::usage, "give the device's new name, the app, or both (SPEC.md 5.8)");
    if (!change.device.empty() && !detail::is_name_text(change.device))
        return fail(Category::usage, "a device's name is 1 to 512 bytes without control characters");
    if (change.app && (!detail::is_name_text(change.app->name) || !detail::is_name_text(change.app->version)))
        return fail(
            Category::usage, "an app's name and version are 1 to 512 bytes without control characters");
    const auto url = api_url("/account/devices/current");
    String body(allocator_);
    write_account_device_update(change, body);
    return read<AccountDevice>(Method::patch, *url, read_account_device, body);
}

Result<bool> Client::sign_out(CredentialStore* store)
{
    bool gone = false;
    if (handshake_)
    {
        // The user asks: what waits for the end of a maintenance is looked at again (§ 4.4)
        if (maintenance_->holds("account"))
        {
            const auto looked = handshake(); // what it could not say, the request below does
            static_cast<void>(looked);
        }
        const auto url = api_url("/account/devices/current");
        Call call;
        call.method     = Method::delete_;
        call.url        = *url;
        const auto done = expect(call);
        gone            = done || is_dead_token(done.error());
    }
    if (store != nullptr || !handshake_)
    {
        if (!handshake_)
        {
            clear_bearer_token();
            return fail(
                Category::usage, "no handshake yet: the server was not asked to sign this device out");
        }
        if (auto forgotten = forget(*store); !forgotten)
            return std::unexpected(forgotten.error());
    }
    clear_bearer_token();
    return gone;
}

Read<AccountActivity> Client::account_activity(const PageQuery& page)
{
    if (auto ok = ready(Family::account); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/account/activity");
    add_page(*url, page);
    return read<AccountActivity>(Method::get, *url, read_account_activity);
}

Result<void> Client::erase_activity()
{
    if (auto ok = ready(Family::account); !ok)
        return ok;
    const auto url = api_url("/account/activity");
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

Read<Messages> Client::messages(const PageQuery& page)
{
    if (auto ok = ready(Family::messages); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/messages");
    add_page(*url, page);
    return read<Messages>(Method::get, *url, read_messages);
}

Result<String> Client::new_client_id() const
{
    if (random_ == nullptr)
        return fail(Category::usage, "a client_id needs a RandomSource (ClientConfig::random)");
    std::array<std::uint8_t, client_id_bytes> raw {};
    if (auto filled = random_->fill(raw); !filled)
        return std::unexpected(filled.error());
    String id(allocator_);
    base64url_encode(raw, id);
    return id;
}

// What a server would refuse is refused before it is sent (L-5.9-6); the size is counted in bytes of UTF-8,
// against the server's own limit.
Result<void> Client::check_message(std::string_view body, std::string_view client_id) const
{
    if (!is_message_text(body))
        return fail(Category::usage,
            "a message is a plain text, not blank, its only control character the line feed (SPEC.md 5.9)");
    const auto size = handshake_ && handshake_->limits ? handshake_->limits->message_size : std::nullopt;
    if (size && body.size() > *size)
        return fail(Category::usage, "a message above the server's limits.message_size (SPEC.md 5.9)");
    if (!is_client_id(client_id))
        return fail(Category::usage,
            "client_id is 16 to 64 letters, digits, '_' and '-': see new_client_id() (SPEC.md 5.9)");
    return {};
}

Read<Message> Client::send_message(const MessageCreate& message)
{
    if (auto ok = ready(Family::messages); !ok)
        return std::unexpected(ok.error());
    if (auto ok = check_message(message.body, message.client_id); !ok)
        return std::unexpected(ok.error());
    const auto url = api_url("/messages");
    String body(allocator_);
    write_message_create(message, body);
    return read<Message>(Method::post, *url, read_message, body);
}

Result<void> Client::mark_messages_read(std::string_view up_to)
{
    if (auto ok = ready(Family::messages); !ok)
        return ok;
    if (auto ok = check_id(up_to); !ok)
        return ok;
    MessageRead document(allocator_);
    document.up_to.assign(up_to);
    String body(allocator_);
    write_message_read(document, body);
    const auto url = api_url("/messages/read");
    Call call;
    call.method = Method::post;
    call.url    = *url;
    call.body   = bytes_of(body);
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

Result<void> Client::remove_message(std::string_view id)
{
    if (auto ok = ready(Family::messages); !ok)
        return ok;
    if (auto ok = check_id(id); !ok)
        return ok;
    auto url = api_url("/messages/");
    if (auto added = append_segment(*url, id); !added)
        return added;
    Call call;
    call.method = Method::delete_;
    call.url    = *url;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

Result<void> Client::answer_message(std::string_view id, std::string_view choice)
{
    if (auto ok = ready(Family::messages); !ok)
        return ok;
    if (auto ok = check_id(id); !ok)
        return ok;
    if (choice.empty())
        return fail(Category::usage, "choice is the id of one of the message's choices");
    MessageAnswer document(allocator_);
    document.choice.assign(choice);
    String body(allocator_);
    write_message_answer(document, body);
    auto url = api_url("/messages/");
    if (auto added = append_segment(*url, id); !added)
        return added;
    url->append("/answer");
    Call call;
    call.method = Method::put;
    call.url    = *url;
    call.body   = bytes_of(body);
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return {};
}

std::optional<Vector<std::byte>> Client::message_image(const MessageImage& image)
{
    if (!handshake_ || image.size == 0 || image.size > message_image_limit)
        return std::nullopt;
    const auto url = resolve_url(origin(), image.url, allocator_);
    if (!url)
        return std::nullopt;
    const auto parts = split_url(*url);
    if (!parts || !same_origin(*parts, origin()))
        return std::nullopt;
    Call call;
    call.url          = *url;
    call.accept       = image.type;
    call.max_body     = static_cast<std::size_t>(image.size);
    const auto answer = fetch(call);
    if (!answer || answer->status != 200)
        return std::nullopt;
    const auto data = bytes_of(answer->body);
    if (message_image_problem(image, data) != IconProblem::none)
        return std::nullopt;
    return Vector<std::byte>(data.begin(), data.end(), allocator_);
}

Result<bool> Client::say_seen(std::span<const std::string_view> ids)
{
    if (auto ok = ready(Family::messages); !ok)
        return std::unexpected(ok.error());
    Vector<std::string_view> seen(allocator_);
    for (const std::string_view id : ids)
    {
        if (auto ok = check_id(id); !ok)
            return std::unexpected(ok.error());
        if (!std::ranges::contains(seen, id))
            seen.push_back(id);
    }
    if (seen.empty())
        return true;
    const auto mine = account();
    if (!mine)
        return std::unexpected(mine.error());
    if (!*mine || !(*mine)->views.value_or(false))
        return false;
    const auto url = api_url("/messages/read");
    for (std::size_t from = 0; from < seen.size(); from += message_seen_limit)
    {
        MessageRead document(allocator_);
        document.seen.emplace(allocator_);
        for (std::size_t i = from; i < std::min(from + message_seen_limit, seen.size()); ++i)
            document.seen->emplace_back(seen[i]);
        String body(allocator_);
        write_message_read(document, body);
        Call call;
        call.method = Method::post;
        call.url    = *url;
        call.body   = bytes_of(body);
        if (auto done = expect(call); !done)
            return std::unexpected(done.error());
    }
    return true;
}

Read<AdminMessages> Client::admin_messages(std::string_view user, const PageQuery& page)
{
    if (auto ok = ready(Family::admin); !ok)
        return std::unexpected(ok.error());
    auto url   = api_url("/admin/messages");
    bool first = true;
    add_query(*url, first, "user", user);
    add_query(*url, first, "page_size", page.page_size);
    add_query(*url, first, "cursor", page.cursor);
    return read<AdminMessages>(Method::get, *url, read_admin_messages);
}

Read<Message> Client::send_admin_message(const AdminMessageCreate& message)
{
    if (auto ok = ready(Family::admin); !ok)
        return std::unexpected(ok.error());
    const bool everyone = message.everyone.value_or(false);
    if (message.user.empty() != everyone)
        return fail(
            Category::usage, "a message goes to one account (user) or to everyone, not both (SPEC.md 5.9)");
    if (everyone && !message.reply_to.empty())
        return fail(Category::usage, "an announcement answers no message (SPEC.md 5.9)");
    if (auto ok = check_message(message.body, message.client_id); !ok)
        return std::unexpected(ok.error());
    const HandshakeLimits none(allocator_);
    const HandshakeLimits& limits = handshake_ && handshake_->limits ? *handshake_->limits : none;
    if (auto ok = check_parts(message, limits, allocator_); !ok)
        return std::unexpected(ok.error());
    AdminMessageCreate document(message, allocator_);
    if (!everyone)
        document.everyone.reset(); // true, or left out
    const auto url = api_url("/admin/messages");
    String body(allocator_);
    write_admin_message_create(document, body);
    return read<Message>(Method::post, *url, read_message, body);
}

Result<Digest> Client::keep_message_image(std::span<const std::byte> data)
{
    if (auto ok = ready(Family::admin); !ok)
        return std::unexpected(ok.error());
    const auto announced
        = handshake_ && handshake_->limits ? handshake_->limits->message_image : std::nullopt;
    const std::uint64_t most = announced.value_or(0);
    if (most == 0)
        return fail(Category::usage, "this server takes no image in a message");
    if (data.size() > most)
        return fail(Category::usage, "that image is larger than this server takes");
    const auto shape = image_shape(data);
    if (!shape)
        return fail(Category::usage, "an image is a PNG or a JPEG");
    const Digest digest = Sha256::of(data);
    const auto hex      = to_hex(digest);
    auto url            = api_url("/admin/messages/images/");
    url->append(hex.data(), hex.size());
    Call call;
    call.method       = Method::put;
    call.url          = *url;
    call.body         = data;
    call.content_type = shape->type;
    if (auto done = expect(call); !done)
        return std::unexpected(done.error());
    return digest;
}

Read<AdminMessageRecipients> Client::admin_message_recipients(std::string_view id, const PageQuery& page)
{
    if (auto ok = ready(Family::admin); !ok)
        return std::unexpected(ok.error());
    if (auto ok = check_id(id); !ok)
        return std::unexpected(ok.error());
    auto url = api_url("/admin/messages/");
    if (auto added = append_segment(*url, id); !added)
        return std::unexpected(added.error());
    url->append("/recipients");
    add_page(*url, page);
    return read<AdminMessageRecipients>(Method::get, *url, read_admin_message_recipients);
}

} // namespace lantern
