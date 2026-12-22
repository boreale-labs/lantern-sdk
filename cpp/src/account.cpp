// One's own account (SPEC.md § 5.8), its messages (§ 5.9), and the server's
// icon (§ 4.2).
#include <algorithm>
#include <array>

#include <lantern/client.hpp>
#include <lantern/encoding.hpp>
#include <lantern/icon.hpp>
#include <lantern/messages.hpp>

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
    if (up_to.empty() || up_to.size() > id_limit)
        return fail(Category::usage, "a message's id is 1 to 128 characters");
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
    if (id.empty() || id.size() > id_limit)
        return fail(Category::usage, "a message's id is 1 to 128 characters");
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
    AdminMessageCreate document(message, allocator_);
    if (!everyone)
        document.everyone.reset(); // true, or left out
    const auto url = api_url("/admin/messages");
    String body(allocator_);
    write_admin_message_create(document, body);
    return read<Message>(Method::post, *url, read_message, body);
}

} // namespace lantern
