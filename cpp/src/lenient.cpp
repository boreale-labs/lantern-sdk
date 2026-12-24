// Fields a client reads without letting a malformed one refuse the document.
#include <lantern/json.hpp>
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

} // namespace lantern
