// The consoles a package is made for (SPEC.md § 3.5), read from the file and compared, and the icon of a
// server (§ 4.2): the cases of spec/vectors.
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "support.hpp"

using namespace lantern;
using lantern::test::spec_file;

namespace
{

json::Document vectors(std::string_view name)
{
    const std::string text = spec_file("vectors/" + std::string(name));
    auto parsed            = json::parse(text);
    REQUIRE(parsed);
    return std::move(*parsed);
}

std::vector<std::byte> bytes_in(const json::Value& item, std::string_view key)
{
    const std::string_view text = item.find(key)->text();
    std::vector<std::uint8_t> raw(base64_decoded_size(text).value());
    REQUIRE(base64_decode(text, raw));
    const auto view = std::as_bytes(std::span(raw));
    return { view.begin(), view.end() };
}

std::optional<std::string_view> text_or_none(const json::Value& item, std::string_view key)
{
    const json::Value* value = item.find(key);
    if (value == nullptr || !value->is_string())
        return std::nullopt;
    return value->text();
}

Package package_of(const json::Value& item)
{
    Package package;
    if (const json::Value* consoles = item.find("consoles"))
    {
        for (const json::Value& console : consoles->items())
            package.consoles.emplace_back(console.text());
    }
    if (const json::Value* sha256 = item.find("sha256"))
        package.sha256 = digest_from_hex(sha256->text()).value();
    return package;
}

std::string_view name_of(ConsoleCheck check)
{
    switch (check)
    {
        case ConsoleCheck::unsaid:
            return "unsaid";
        case ConsoleCheck::listed:
            return "listed";
        case ConsoleCheck::other:
            return "other";
    }
    return {};
}

std::string_view name_of(IconProblem problem)
{
    switch (problem)
    {
        case IconProblem::none:
            return "none";
        case IconProblem::size:
            return "size";
        case IconProblem::sha256:
            return "sha256";
        case IconProblem::type:
            return "type";
        case IconProblem::animated:
            return "animated";
        case IconProblem::dimensions:
            return "dimensions";
    }
    return {};
}

} // namespace

TEST_CASE("consoles: what a program says of the console it is for")
{
    const json::Document file = vectors("consoles.json");
    for (const json::Value& item : file.root().find("programs")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const auto head = bytes_in(item, "head");
        CHECK(program_console(head) == text_or_none(item, "console"));
        const auto listed = package_consoles("switch", "nro", head);
        CHECK(listed.empty() != text_or_none(item, "console").has_value());
        // Cut anywhere, it says nothing it does not hold
        for (std::size_t length = 0; length < head.size(); ++length)
        {
            const auto said = program_console(std::span(head).first(length));
            CHECK((!said || said == text_or_none(item, "console")));
        }
    }
    CHECK(package_consoles("android", "apk", {}).empty());
}

// Absent is not known (L-6.1-12), an unknown name another console (L-6.1-13), said before the download
// (L-6.1-14); and what the file states holds over the field (L-6.1-15).
TEST_CASE("consoles: a package against the console that asks, before and after its file is read")
{
    const json::Document file = vectors("consoles.json");
    for (const json::Value& item : file.root().find("cases")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const Package package = package_of(*item.find("package"));
        const auto mine       = text_or_none(item, "device").value_or("");
        CHECK(name_of(console_check(package, mine)) == item.find("before")->text());
        CHECK(
            name_of(console_check(package, mine, text_or_none(item, "file"))) == item.find("after")->text());
    }
}

// The one that lists it, or `package` (L-8.2-13).
TEST_CASE("consoles: the package of an entry a console takes")
{
    const json::Document file = vectors("consoles.json");
    for (const json::Value& item : file.root().find("picks")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const json::Value& described = *item.find("entry");
        Homebrew entry;
        entry.package = package_of(*described.find("package"));
        if (const json::Value* more = described.find("console_packages"))
        {
            for (const json::Value& one : more->items())
                entry.console_packages.push_back(package_of(one));
        }
        const auto mine      = text_or_none(item, "device").value_or("");
        const Package& taken = pick_for_console(entry, mine);
        CHECK(taken.sha256 == digest_from_hex(item.find("takes")->text()));
        CHECK(name_of(console_check(taken, mine)) == item.find("says")->text());
    }
}

// Checked before it is decoded (L-4.2-15).
TEST_CASE("icon: what a client may show of a server's icon")
{
    const json::Document file = vectors("server-icon.json");
    for (const json::Value& item : file.root().find("cases")->items())
    {
        CAPTURE(std::string(item.find("name")->text()));
        const json::Value& described = *item.find("icon");
        ServerIcon icon;
        icon.type       = described.find("type")->text();
        icon.width      = static_cast<std::uint32_t>(described.find("width")->to_u64().value());
        icon.size       = described.find("size")->to_u64().value();
        icon.sha256     = digest_from_hex(described.find("sha256")->text()).value();
        const auto data = bytes_in(item, "data");
        const auto want = text_or_none(item, "problem");
        CHECK(name_of(icon_problem(icon, data)) == want.value_or("none"));
        if (!want)
        {
            const auto made = describe_icon(data);
            REQUIRE(made);
            CHECK(made->sha256 == icon.sha256);
            CHECK(made->width == icon.width);
            CHECK(made->type == icon.type);
        }
        // Cut anywhere, it is read without going past its end
        for (std::size_t length = 0; length < data.size(); length += 7)
            (void)image_shape(std::span(data).first(length));
    }
}

TEST_CASE("consoles: what a library takes, and serves as it was given")
{
    const json::Document file = vectors("consoles.json");
    std::map<std::string, std::vector<std::byte>, std::less<>> programs;
    for (const json::Value& item : file.root().find("programs")->items())
    {
        if (const auto console = text_or_none(item, "console"))
            programs[std::string(*console)] = bytes_in(item, "head");
    }
    REQUIRE(programs.contains("switch1"));
    REQUIRE(programs.contains("switch2"));

    MemoryLibrary library("/api/lantern");
    // Never on a platform whose profile names no consoles (L-6.1-11), nor a name of the library's own
    // (L-6.1-10)
    const auto app = [&](std::string_view platform, std::span<const std::string_view> consoles)
    {
        AppDraft draft;
        draft.platform     = platform;
        draft.title_id     = platform == "switch" ? "0100AA0000010000" : "org.example.hills";
        draft.app_id       = draft.title_id;
        draft.type         = "base";
        draft.version_code = 1;
        draft.name         = "Gentle Hills";
        draft.format       = platform == "switch" ? "nsp" : "apk";
        draft.consoles     = consoles;
        return library.add_app(draft, programs["switch1"]);
    };
    constexpr std::array<std::string_view, 1> second { "switch2" };
    constexpr std::array<std::string_view, 1> unknown { "switch9" };
    constexpr std::array<std::string_view, 2> twice { "switch2", "switch2" };
    CHECK_FALSE(app("android", second));
    CHECK_FALSE(app("switch", unknown));
    CHECK_FALSE(app("switch", twice));
    const auto unsaid = app("switch", {});
    REQUIRE(unsaid);
    CHECK(unsaid->consoles.empty());
    const auto said = app("switch", second);
    REQUIRE(said);
    CHECK(said->id != unsaid->id); // two variants of one version
    // The one made for this console first, then the usual order (Annex B.15)
    const std::array<App, 2> variants { *unsaid, *said };
    const App* taken = prefer_variant(variants, "switch2");
    REQUIRE(taken != nullptr);
    CHECK(taken->id == said->id);
    taken = prefer_variant(variants, "switch1");
    REQUIRE(taken != nullptr);
    CHECK(taken->id == unsaid->id);

    // One build of a homebrew for each console
    const auto package = [&](std::string_view console)
    {
        const std::vector<std::byte>& data = programs[std::string(console)];
        Package out;
        out.format         = "nro";
        out.path           = "/switch/org.example.tide/org.example.tide.nro";
        out.size           = data.size();
        out.sha256         = Sha256::of(data);
        out.installed_size = data.size();
        ManifestEntry entry;
        entry.path          = out.path;
        entry.size          = out.size;
        entry.sha256        = out.sha256;
        out.manifest_sha256 = manifest_digest(std::span(&entry, 1));
        out.consoles        = package_consoles("switch", "nro", data);
        return out;
    };
    Homebrew entry;
    entry.platform = "switch";
    entry.id       = "org.example.tide";
    entry.kind     = "app";
    entry.name     = "Tide Table";
    entry.version  = "1.0.0";
    entry.build    = 1;
    entry.package  = package("switch1");
    entry.console_packages.push_back(package("switch2"));
    const std::array<std::span<const std::byte>, 2> contents { programs["switch1"], programs["switch2"] };
    const auto added = library.add_homebrew(entry, contents);
    REQUIRE(added);
    REQUIRE(added->console_packages.size() == 1);
    CHECK(packages_of(*added).size() == 2);
    CHECK_FALSE(added->console_packages[0].file.empty());
    CHECK(pick_for_console(*added, "switch2").file == added->console_packages[0].file);
    // Each says its consoles, and no console is in two packages (L-8.2-11)
    entry.console_packages[0].consoles.clear();
    CHECK_FALSE(library.add_homebrew(entry, contents));
    entry.console_packages[0].consoles = entry.package.consoles;
    CHECK_FALSE(library.add_homebrew(entry, contents));
}
