// Grants for peers (SPEC.md § 19.3): the server signs, with its grant key, that
// the caller may read one file, and a peer checks it without asking anyone.
#include <lantern/consoles.hpp>
#include <lantern/ed25519.hpp>
#include <lantern/mirrors.hpp>
#include <lantern/peers.hpp>
#include <lantern/sha256.hpp>
#include <lantern/sources.hpp>
#include <lantern/url.hpp>

#include "server_internal.hpp"

namespace lantern::detail
{

namespace
{

// The size of the file `sha256` names, among the apps and the homebrew packages the caller may read.
std::expected<std::optional<std::uint64_t>, ProblemError> readable_size(const ServerState& state,
    const ServerRequest& request, const CapFilter& cap, const Digest& sha256,
    std::optional<std::string_view> platform)
{
    AppsFilter filter;
    filter.platform = platform.value_or(std::string_view {});
    auto apps       = state.library->apps(filter, state.allocator);
    if (!apps)
        return std::unexpected(internal_error(state));
    for (const App& app : *apps)
    {
        if (same_digest(app.sha256, sha256) && !cap.hides_title(app.platform, app.title_id))
            return std::optional<std::uint64_t>(app.size);
    }
    if (!state.library->offers_homebrew())
        return std::optional<std::uint64_t> {};
    auto entries = state.library->homebrew(
        request.header("Accept-Language").value_or(std::string_view {}), state.allocator);
    if (!entries)
        return std::unexpected(internal_error(state));
    for (const Homebrew& entry : *entries)
    {
        if ((platform && entry.platform != *platform) || cap.hides(entry.ratings))
            continue;
        for (const Package* package : packages_of(entry, state.allocator))
        {
            if (same_digest(package->sha256, sha256))
                return std::optional<std::uint64_t>(package->size);
        }
    }
    return std::optional<std::uint64_t> {};
}

bool on_private_network(std::string_view host) noexcept
{
    return is_private_host(host) || is_loopback_host(host);
}

// The sources to name (§ 19.7): those the app gives that a client can use (L-19.7-1), one at a private
// address for a caller of a private network alone (L-19.7-4), which a proxy's address does not say, 8 at
// most. A mirror is a hint: the app's failure to name them costs no grant.
Vector<GrantSource> sources_of(const ServerState& state, const SourceQuery& query, bool shared)
{
    Vector<GrantSource> out(state.allocator);
    auto named = state.sources->sources(query, state.allocator);
    if (!named)
        return out;
    const bool near = !shared && on_private_network(query.address);
    for (GrantSource& source : *named)
    {
        if (out.size() == sources_limit)
            break;
        if (!source_usable(source))
        {
            state.sources->left_out(source);
            continue;
        }
        const auto url = split_url(source.url);
        if (url && (near || !on_private_network(url->host)))
            out.push_back(std::move(source));
    }
    return out;
}

void write_sources(json::Writer& w, std::span<const GrantSource> sources)
{
    w.key("sources");
    w.begin_array();
    for (const GrantSource& source : sources)
    {
        w.begin_object();
        w.key("url");
        w.string(source.url);
        if (source.spki)
        {
            const auto spki = to_hex(*source.spki);
            w.key("spki");
            w.string(std::string_view(spki.data(), spki.size()));
        }
        if (!source.load.empty())
        {
            w.key("load");
            w.string(source.load);
        }
        w.end_object();
    }
    w.end_array();
}

} // namespace

Answer grant_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view hex)
{
    const std::optional<Digest> sha256 = digest_from_hex(hex);
    if (!sha256)
        return std::unexpected(not_found(state, "A file is named by its SHA-256, lower-case hex."));
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const auto cap = CapFilter::of(state, caller);
    if (!cap)
        return std::unexpected(cap.error());
    const auto size = readable_size(state, request, *cap, *sha256, *platform);
    if (!size)
        return std::unexpected(size.error());
    // A file the server would not serve this caller is one it does not have (L-19.3-1)
    const std::optional<std::uint64_t> found = *size;
    if (!found)
        return std::unexpected(not_found(state, "No such file for this caller."));
    const std::int64_t exp = state.clock->unix_seconds() + state.grant_lifetime;
    const auto grant       = make_grant(state.grant_seed, state.uid, *sha256, *found, exp, state.allocator);
    if (!grant)
        return std::unexpected(internal_error(state));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("sha256");
    w.string(hex);
    w.key("size");
    w.number(*found);
    w.key("grant");
    w.string(*grant);
    w.key("expires");
    w.string(utc_text(exp, state.allocator));
    if (state.sources != nullptr)
    {
        const String address = plain_address(request.remote, state.allocator);
        SourceQuery query;
        query.sha256       = *sha256;
        query.size         = *found;
        query.platform     = platform->value_or(std::string_view {});
        query.address      = address;
        query.account      = caller.name;
        query.device_id    = caller.device_id;
        const auto sources = sources_of(state, query, request.remote_shared);
        if (!sources.empty())
            write_sources(w, sources);
    }
    w.end_object();
    ServerResponse response = json_response(state, request, std::move(out), 200, false);
    response.headers.set("Cache-Control", "no-store");
    return response;
}

} // namespace lantern::detail
