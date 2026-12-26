// A server's companions (SPEC.md § 26): the rules, then the client's calls.
#include <lantern/companions.hpp>

#include <algorithm>
#include <charconv>

#include <lantern/client.hpp>
#include <lantern/tls.hpp>

#include "client_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::string_view scheme = "https://";

bool is_port(std::string_view text) noexcept
{
    std::uint32_t port    = 0;
    const char* const end = text.data() + text.size();
    const auto read       = std::from_chars(text.data(), end, port);
    return !text.empty() && text.front() != '0' && read.ec == std::errc {} && read.ptr == end
        && port <= 65535;
}

bool lower_or_digit(char c) noexcept
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool trusted(const std::optional<Digest>& spki, const std::optional<Digest>& presented, bool vouched) noexcept
{
    return spki ? presented == spki : vouched;
}

} // namespace

bool is_companion_url(std::string_view url) noexcept
{
    if (!url.starts_with(scheme))
        return false;
    std::string_view rest = url.substr(scheme.size());
    std::string_view host;
    if (rest.starts_with('['))
    {
        const auto end = rest.find(']');
        if (end == std::string_view::npos)
            return false;
        host = rest.substr(1, end - 1);
        rest = rest.substr(end + 1);
        if (host.size() < 2 || host.size() > 45
            || !std::ranges::all_of(
                host, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':'; }))
            return false;
    }
    else
    {
        const auto end = std::min(rest.find(':'), rest.size());
        host           = rest.substr(0, end);
        rest           = rest.substr(end);
        if (host.empty() || host.size() > 253 || !lower_or_digit(host.front())
            || !std::ranges::all_of(host, [](char c) { return lower_or_digit(c) || c == '.' || c == '-'; }))
            return false;
    }
    return rest.empty() || (rest.front() == ':' && is_port(rest.substr(1)));
}

bool may_offer(const Companion& companion, const KnownServers& here) noexcept
{
    const std::string_view uid = companion.uid;
    return !here.by_companion && !std::ranges::contains(here.known, uid)
        && !std::ranges::contains(here.refused, uid);
}

bool may_redeem(const Companion& companion, std::string_view uid, const std::optional<Digest>& presented,
    bool vouched) noexcept
{
    return uid == companion.uid && trusted(companion.spki, presented, vouched);
}

MovedServer at_new_address(const std::optional<Digest>& pinned, std::string_view uid, std::string_view said,
    const std::optional<Digest>& presented, bool vouched) noexcept
{
    if (uid != said || !trusted(pinned, presented, vouched))
        return MovedServer::stop;
    return pinned ? MovedServer::use : MovedServer::ask;
}

Read<Companions> Client::companions()
{
    if (auto ok = ready(Family::companions); !ok)
        return std::unexpected(ok.error());
    return read<Companions>(Method::get, *api_url("/companions"), read_companions);
}

Read<CompanionInvitation> Client::companion_invitation(std::string_view uid)
{
    if (auto ok = ready(Family::companions); !ok)
        return std::unexpected(ok.error());
    if (!is_valid_server_uid(uid))
        return fail(Category::usage, "uid is a companion's, as the list gives it (SPEC.md 26.1)");
    auto url = api_url("/companions/");
    url->append(uid);
    url->append("/invitation");
    auto made = read<CompanionInvitation>(Method::post, *url, read_companion_invitation);
    if (made && *made && ((*made)->uid != uid || !is_invitation_code((*made)->code)))
        return fail(Category::invalid_response,
            "an invitation of another server, or whose code is not one (SPEC.md 26.2)");
    return made;
}

} // namespace lantern
