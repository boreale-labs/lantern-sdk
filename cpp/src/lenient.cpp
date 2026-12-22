// Fields a client reads without letting a malformed one refuse the document.
#include <lantern/json.hpp>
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

} // namespace lantern
