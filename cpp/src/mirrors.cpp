// The mirrors a server names in a grant's answer (SPEC.md § 19.7): their order.
#include <lantern/mirrors.hpp>

#include <algorithm>
#include <tuple>

namespace lantern
{

namespace
{

struct Ranked
{
    int busy = 1;
    Digest mixed {};
    const GrantSource* source = nullptr;
};

} // namespace

Vector<GrantSource> spread(
    std::span<const GrantSource> sources, const SourceQuery& query, const Allocator& allocator)
{
    const auto file = to_hex(query.sha256);
    Vector<Ranked> ranked(allocator);
    ranked.reserve(sources.size());
    for (const GrantSource& source : sources)
    {
        Ranked each;
        if (source.load == "low")
            each.busy = 0;
        else if (source.load == "high")
            each.busy = 2;
        Sha256 mixed;
        mixed.update(query.address);
        mixed.update("\n");
        mixed.update(std::string_view(file.data(), file.size()));
        mixed.update("\n");
        mixed.update(std::string_view(source.url));
        each.mixed  = mixed.finish();
        each.source = &source;
        ranked.push_back(each);
    }
    std::ranges::stable_sort(ranked, [](const Ranked& a, const Ranked& b)
        { return std::tie(a.busy, a.mixed) < std::tie(b.busy, b.mixed); });
    Vector<GrantSource> out(allocator);
    out.reserve(ranked.size());
    for (const Ranked& each : ranked)
        out.emplace_back(*each.source);
    return out;
}

} // namespace lantern
