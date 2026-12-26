// Fields a client reads without letting a malformed one refuse the document.
#include <algorithm>

#include <lantern/client.hpp>
#include <lantern/companions.hpp>
#include <lantern/json.hpp>
#include <lantern/pickups.hpp>
#include <lantern/profiles.hpp>
#include <lantern/sources.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// SPEC.md § 6.1, vectors/min-system.json: a `min_system` whose `version` is not a string or whose
// `exact` is not a boolean (or that is not an object) is ignored, and the app is read without it:
// the client then installs as it would without the field. Only a document that is not JSON at all
// fails, as everywhere.
bool bind_lenient(BindContext& c, std::optional<AppMinSystem>& out)
{
    String text(c.allocator());
    if (!c.raw(text, "App.min_system"))
        return false;
    out.reset();
    const auto parsed = json::parse(text, {}, c.allocator().resource());
    if (!parsed || !parsed->root().is_object())
        return true;
    const json::Value* version = parsed->root().find("version");
    const json::Value* exact   = parsed->root().find("exact");
    if (version == nullptr || !version->is_string() || version->text().size() > 4096 || exact == nullptr
        || exact->kind() != json::Kind::boolean)
        return true;
    out.emplace(c.allocator());
    out->version.assign(version->text());
    out->exact = exact->boolean();
    return true;
}

// SPEC.md § 19.7, vectors/sources.json: of a grant's `sources`, those a client may try, in their order
// (L-19.7-5). The others are left out, and the grant kept: an address that is not a mirror's (§ 19.2),
// an `spki` that is not 64 digits of lower-case hex or goes with plain HTTP, never read as if there
// were none. A `load` this library does not know is dropped, its source kept.
bool bind_lenient(BindContext& c, Vector<GrantSource>& out)
{
    String text(c.allocator());
    if (!c.raw(text, "Grant.sources"))
        return false;
    out.clear();
    const auto parsed = json::parse(text, {}, c.allocator().resource());
    if (!parsed || !parsed->root().is_array())
        return true;
    std::size_t seen = 0;
    for (const json::Value& item : parsed->root().items())
    {
        if (++seen > sources_limit)
            break;
        const json::Value* url = item.is_object() ? item.find("url") : nullptr;
        if (url == nullptr || !url->is_string())
            continue;
        GrantSource source(c.allocator());
        source.url.assign(url->text());
        if (const json::Value* spki = item.find("spki"); spki != nullptr)
        {
            source.spki = spki->is_string() ? digest_from_hex(spki->text()) : std::nullopt;
            if (!source.spki)
                continue;
        }
        if (!source_usable(source))
            continue;
        const json::Value* load = item.find("load");
        if (load != nullptr && load->is_string()
            && (load->text() == "low" || load->text() == "medium" || load->text() == "high"))
            source.load.assign(load->text());
        out.push_back(std::move(source));
    }
    return true;
}

// SPEC.md § 23.3, L-23.3-7: of a list of pickups, those that name a game this library can read. Each is read
// alone, so that one that is not leaves the others; what is wrong in one that names a game is an error, as
// everywhere.
bool bind_lenient(BindContext& c, Vector<Pickup>& out)
{
    constexpr std::string_view where = "pickups";
    constexpr std::size_t most       = 1000;
    if (!c.begin_array(where))
        return false;
    const DecodeOptions options { c.limits(), c.allocator().resource() };
    std::size_t seen = 0;
    while (c.next_item(where))
    {
        if (++seen > most)
            return c.fail(Category::limit, where, "more items than the limit");
        String text(c.allocator());
        if (!c.raw(text, where))
            return false;
        const auto parsed = json::parse(text, options.limits, options.memory);
        if (!parsed)
            return c.fail(parsed.error().category(), where, "not JSON");
        const json::Value* platform = parsed->root().is_object() ? parsed->root().find("platform") : nullptr;
        const json::Value* title_id = parsed->root().is_object() ? parsed->root().find("title_id") : nullptr;
        if (platform == nullptr || !platform->is_string() || title_id == nullptr || !title_id->is_string()
            || !is_served_platform(platform->text()) || !is_title_id(platform->text(), title_id->text()))
            continue;
        Vector<char> scratch(text.size() + 1, c.allocator());
        BindContext one(text, options, scratch);
        if (!c.grow(out))
            return false;
        out.emplace_back();
        if (!bind(one, out.back()))
            return c.fail(one.error().category(), where, "a pickup that is not of its form");
    }
    return !c.failed();
}

// SPEC.md § 26.3, L-26.3-1, vectors/companions.json: of a server's companions, those a client can use, in
// their order. One without a uid, a name or an address is left out, and one whose `spki` is wrong, never read
// as if there were none; an address of another form is left out alone. A uid given twice counts once, the
// first time.
bool bind_lenient(BindContext& c, Vector<Companion>& out)
{
    String text(c.allocator());
    if (!c.raw(text, "Companions.items"))
        return false;
    out.clear();
    const auto parsed = json::parse(text, {}, c.allocator().resource());
    if (!parsed || !parsed->root().is_array())
        return true;
    std::size_t seen = 0;
    for (const json::Value& item : parsed->root().items())
    {
        if (++seen > companions_limit)
            break;
        if (!item.is_object())
            continue;
        const json::Value* uid  = item.find("uid");
        const json::Value* name = item.find("name");
        const json::Value* urls = item.find("urls");
        if (uid == nullptr || !uid->is_string() || !is_valid_server_uid(uid->text()) || name == nullptr
            || !name->is_string() || name->text().find_first_not_of(" \t\r\n") == std::string_view::npos
            || urls == nullptr || !urls->is_array()
            || std::ranges::contains(
                out, uid->text(), [](const Companion& one) { return std::string_view(one.uid); }))
            continue;
        Companion companion(c.allocator());
        std::size_t given = 0;
        for (const json::Value& url : urls->items())
        {
            if (++given > companion_urls_limit)
                break;
            if (url.is_string() && is_companion_url(url.text()))
                companion.urls.emplace_back(url.text());
        }
        if (companion.urls.empty())
            continue;
        if (const json::Value* spki = item.find("spki"); spki != nullptr)
        {
            companion.spki = spki->is_string() ? digest_from_hex(spki->text()) : std::nullopt;
            if (!companion.spki)
                continue;
        }
        companion.uid.assign(uid->text());
        companion.name.assign(name->text());
        out.push_back(std::move(companion));
    }
    return true;
}

} // namespace lantern
