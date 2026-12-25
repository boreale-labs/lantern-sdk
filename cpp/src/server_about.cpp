// What a server says of itself in its handshake (SPEC.md § 4.2): `about`,
// `motd`, their language, and the icon.
#include <algorithm>

#include "server_internal.hpp"
#include "text_internal.hpp"

#include <lantern/encoding.hpp>
#include <lantern/icon.hpp>

namespace lantern::detail
{

namespace
{

constexpr std::size_t text_limit = 4096;

// An HTTPS address with a host and no user name, for a browser.
bool is_https(std::string_view url) noexcept
{
    constexpr std::string_view scheme = "https://";
    if (url.size() > text_limit || url.size() <= scheme.size()
        || !equal_fold(url.substr(0, scheme.size()), scheme))
        return false;
    for (const char c : url)
    {
        const auto byte = static_cast<unsigned char>(c);
        if (byte <= 0x20 || byte == 0x7F || c == '\\' || c == '"' || c == '<' || c == '>')
            return false;
    }
    const std::string_view rest      = url.substr(scheme.size());
    const std::string_view authority = rest.substr(0, rest.find_first_of("/?#"));
    return !authority.empty() && authority.front() != ':' && !authority.contains('@');
}

bool is_text(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= text_limit && is_plain_text(text, true);
}

std::string_view first_part(std::string_view tag) noexcept
{
    return tag.substr(0, tag.find('-'));
}

// A text given alone, in `language`, or one per language; false for one that is not a text.
bool take_texts(Vector<ServerText>& out, std::string_view alone, std::span<const LocalizedText> texts,
    std::string_view language)
{
    const auto add = [&](std::string_view tag, std::string_view text)
    {
        if (tag.empty() || !is_text(text))
            return false;
        ServerText& kept = out.emplace_back();
        kept.language    = tag;
        kept.text        = text;
        return true;
    };
    if (texts.empty())
        return alone.empty() || add(language, alone);
    return std::ranges::all_of(
        texts, [&](const LocalizedText& text) { return add(text.language, text.text); });
}

// A q of Accept-Language, in thousandths (1000 when absent); 0 for one that is not a number.
int weight_of(std::string_view params) noexcept
{
    while (!params.empty())
    {
        const std::size_t semi      = std::min(params.find(';'), params.size());
        const std::string_view part = trim(params.substr(0, semi));
        params                      = params.substr(std::min(semi + 1, params.size()));
        const std::size_t equals    = part.find('=');
        if (equals == std::string_view::npos || !equal_fold(trim(part.substr(0, equals)), "q"))
            continue;
        const std::string_view value = trim(part.substr(equals + 1));
        if (value.empty() || value.size() > 5 || (value[0] != '0' && value[0] != '1')
            || (value.size() > 1 && value[1] != '.'))
            return 0;
        int out   = (value[0] - '0') * 1000;
        int scale = 100;
        for (const char c : value.substr(std::min<std::size_t>(2, value.size())))
        {
            if (c < '0' || c > '9')
                return 0;
            out += (c - '0') * scale;
            scale /= 10;
        }
        return std::min(out, 1000);
    }
    return 1000;
}

} // namespace

// The languages a caller accepts, the best first.
Vector<std::string_view> wanted_languages(std::string_view header, const Allocator& allocator)
{
    struct Wanted
    {
        std::string_view tag;
        int weight = 0;
    };
    Vector<Wanted> found(allocator);
    while (!header.empty())
    {
        const std::size_t comma     = std::min(header.find(','), header.size());
        const std::string_view item = header.substr(0, comma);
        header                      = header.substr(std::min(comma + 1, header.size()));
        const std::size_t semi      = std::min(item.find(';'), item.size());
        const std::string_view tag  = trim(item.substr(0, semi));
        const int weight            = weight_of(item.substr(std::min(semi + 1, item.size())));
        if (!tag.empty() && tag != "*" && weight > 0)
            found.push_back({ tag, weight });
    }
    std::ranges::stable_sort(found, [](const Wanted& a, const Wanted& b) { return a.weight > b.weight; });
    Vector<std::string_view> out(allocator);
    for (const Wanted& item : found)
        out.push_back(item.tag);
    return out;
}

// The language a text is given in to a caller that accepts `wanted` (L-2.2-1): one it has, the same tag or
// the same first part (`fr` for `fr-CA`), else English, else the server's, else its first.
std::string_view language_of(
    const Vector<ServerText>& texts, std::span<const std::string_view> wanted, std::string_view server)
{
    if (texts.size() == 1)
        return texts.front().language;
    for (const std::string_view tag : wanted)
    {
        for (const ServerText& text : texts)
        {
            if (equal_fold(text.language, tag))
                return text.language;
        }
        for (const ServerText& text : texts)
        {
            if (equal_fold(first_part(text.language), first_part(tag)))
                return text.language;
        }
    }
    for (const std::string_view tag : { std::string_view("en"), server })
    {
        for (const ServerText& text : texts)
        {
            if (text.language == tag)
                return text.language;
        }
    }
    return texts.front().language;
}

// The text in `language`, or the first when there is none.
std::string_view in_language(const Vector<ServerText>& texts, std::string_view language)
{
    const auto found = std::ranges::find(texts, language, &ServerText::language);
    return found != texts.end() ? found->text : texts.front().text;
}

Result<AboutState> about_of(const ServerAbout& given, std::string_view language, const Allocator& allocator)
{
    AboutState about(allocator);
    if (!given.provider.empty() && !is_name_text(given.provider))
        return fail(
            Category::usage, "about.provider: 512 bytes at most, not blank, without control characters");
    about.provider = given.provider;
    if (!take_texts(about.texts, given.text, given.texts, language))
        return fail(
            Category::usage, "about.text: 4096 bytes at most in each language, without control characters");
    if ((!given.website.empty() && !is_https(given.website))
        || (!given.account_url.empty() && !is_https(given.account_url)))
        return fail(Category::usage, "about.website and about.account_url are HTTPS addresses");
    about.website     = given.website;
    about.account_url = given.account_url;
    if (given.icon.empty())
        return about;
    about.icon = describe_icon(given.icon, allocator);
    if (!about.icon)
        return fail(Category::usage,
            "about.icon is a PNG or a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at "
            "most");
    about.icon_file.size         = given.icon.size();
    about.icon_file.sha256       = about.icon->sha256;
    about.icon_file.content_type = about.icon->type;
    about.icon_file.reader       = std::allocate_shared<MemoryFileReader>(allocator, given.icon, allocator);
    return about;
}

void write_about(json::Writer& w, const AboutState& about, std::string_view language)
{
    w.key("about");
    w.begin_object();
    if (!about.provider.empty())
    {
        w.key("provider");
        w.string(about.provider);
    }
    if (!about.texts.empty())
    {
        w.key("text");
        w.string(in_language(about.texts, language));
    }
    if (about.icon)
    {
        const auto hex = to_hex(about.icon->sha256);
        w.key("icon");
        w.begin_object();
        w.key("url");
        w.string(about.icon->url);
        w.key("sha256");
        w.string(std::string_view(hex.data(), hex.size()));
        w.key("type");
        w.string(about.icon->type);
        w.key("width");
        w.number(about.icon->width);
        w.key("size");
        w.number(about.icon->size);
        w.end_object();
    }
    if (!about.website.empty())
    {
        w.key("website");
        w.begin_object();
        w.key("url");
        w.string(about.website);
        w.key("external");
        w.boolean(true);
        w.end_object();
    }
    if (!about.account_url.empty())
    {
        w.key("account_url");
        w.string(about.account_url);
    }
    w.end_object();
}

Result<void> take_presentation(ServerState& state, const ServerOptions& options)
{
    state.language = options.language.empty() ? std::string_view("en") : options.language;
    for (const RankingTitle& given : options.ranking_titles)
    {
        auto& [ranking, texts] = state.ranking_titles.emplace_back();
        ranking                = given.ranking;
        if (!take_texts(texts, given.title, given.titles, state.language) || texts.empty()
            || !std::ranges::all_of(texts, [](const ServerText& text) { return is_name_text(text.text); }))
            return fail(Category::usage, "ranking_titles: one line of 512 bytes at most in each language");
    }
    if (!take_texts(state.motd, options.motd, options.motds, state.language))
        return fail(Category::usage, "motd: 4096 bytes at most in each language, without control characters");
    if (!options.about)
        return {};
    auto about = about_of(*options.about, state.language, state.allocator);
    if (!about)
        return std::unexpected(about.error());
    if (about->icon)
    {
        // Its address holds its SHA-256, so that it never changes (L-4.2-14)
        const auto hex = to_hex(about->icon->sha256);
        about->icon_name.assign(hex.data(), hex.size());
        about->icon_name.append(about->icon->type == "image/png" ? ".png" : ".jpg");
        about->icon->url = state.base;
        about->icon->url.append("/v1/server/icon/");
        about->icon->url.append(about->icon_name);
    }
    state.about.emplace(std::move(*about));
    return {};
}

std::string_view ranking_title(const ServerState& state, const ServerRequest& request, Ranking ranking)
{
    const auto found
        = std::ranges::find(state.ranking_titles, ranking, [](const auto& item) { return item.first; });
    if (found != state.ranking_titles.end())
    {
        const auto wanted = wanted_languages(
            request.header("Accept-Language").value_or(std::string_view {}), state.allocator);
        return in_language(found->second, language_of(found->second, wanted, state.language));
    }
    switch (ranking)
    {
        case Ranking::most_played:
            return "Most played";
        case Ranking::rising:
            return "Rising";
        case Ranking::most_installed:
            return "Most installed";
        case Ranking::most_downloaded:
            break;
    }
    return "Most downloaded";
}

void write_presentation(json::Writer& w, const ServerState& state, const ServerRequest& request,
    const Caller& caller, const Offered& offered)
{
    const bool has_about = state.about && !state.about->texts.empty();
    auto wanted
        = wanted_languages(request.header("Accept-Language").value_or(std::string_view {}), state.allocator);
    std::string_view language;
    // One language for all of them, said once
    if (!state.motd.empty() || has_about)
    {
        language = language_of(state.motd.empty() ? state.about->texts : state.motd, wanted, state.language);
        wanted.assign(1, language);
    }
    const auto maintenance       = maintenance_for(state, caller, offered, wanted);
    const std::string_view texts = language;
    if (maintenance && !maintenance->language.empty())
        language = maintenance->language;
    if (!state.motd.empty())
    {
        w.key("motd");
        w.string(in_language(state.motd, texts));
    }
    if (!language.empty())
    {
        w.key("language");
        w.string(language);
    }
    if (state.about)
        write_about(w, *state.about, texts);
    if (maintenance)
        write_maintenance(w, *maintenance);
}

Answer icon_route(const ServerState& state, const ServerRequest& request, std::string_view name)
{
    if (!state.about || !state.about->icon || name != state.about->icon_name)
        return std::unexpected(not_found(state, "No such image."));
    auto served = serve_library_file(state, request, state.about->icon_file);
    if (served)
    {
        // The same for every caller, and for ever
        served->headers.erase("Vary");
        served->headers.set("Cache-Control", "public, max-age=31536000, immutable");
    }
    return served;
}

} // namespace lantern::detail
