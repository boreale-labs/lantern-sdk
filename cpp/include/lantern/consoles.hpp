// The console a package is made for, where a platform has several (SPEC.md
// § 6.1 `consoles`, § 8.2 `console_packages`, Annex A.1: `switch1` and
// `switch2`).
//
// A client that knows its own console asks before it downloads, and again
// once it holds the file, which has the last word (L-6.1-14, L-6.1-15):
//
//     const Package& package = pick_for_console(entry, "switch2");
//     if (console_check(package, "switch2") == ConsoleCheck::other)
//         …                    // say so, then refuse or let the user choose
//     …download, keeping the file's first program_head bytes in `head`…
//     if (console_check(package, "switch2", program_console(head)) == ConsoleCheck::other)
//         …                    // say so before it installs
//
// A package that names no console is one whose console is not known: nothing
// is said, and it installs as before (L-6.1-12). A name this library does not
// know is another console's (L-6.1-13).
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// The most consoles a package names, and packages for other consoles a
// homebrew has (§ 13).
inline constexpr std::size_t max_consoles         = 8;
inline constexpr std::size_t max_console_packages = 8;
// How much of a program program_console() needs: what it reads is in the
// first 4 KiB (Annex A.1).
inline constexpr std::size_t program_head = 4096;

// A console's name (§ 6.1): 1 to 32 lower-case letters, digits and "-", not
// starting with "-".
[[nodiscard]] bool is_console_name(std::string_view name) noexcept;

// The console a Switch program (`.nro`, `.ovl`) states, from its first
// `program_head` bytes: `switch1`, `switch2`, or nothing when it states none,
// as most programs of the first Switch do (Annex A.1): never read nothing as
// `switch1`.
[[nodiscard]] std::optional<std::string_view> program_console(std::span<const std::byte> head) noexcept;
// The console every program of a zip archive states; nothing when it holds
// none, when one states nothing, when they differ (L-8.2-10), or when it is
// not an archive this library reads.
[[nodiscard]] std::optional<std::string_view> archive_console(
    std::span<const std::byte> zip, const Allocator& allocator = {});
// What a server gives as a homebrew package's `consoles`: what its file
// states, and nothing else (L-6.1-10); empty when it states nothing, and on a
// platform whose profile names no consoles (L-6.1-11).
[[nodiscard]] Vector<String> package_consoles(std::string_view platform, std::string_view format,
    std::span<const std::byte> data, const Allocator& allocator = {});

enum class ConsoleCheck : std::uint8_t
{
    unsaid, // nothing to say
    listed, // made for this console
    other, // made for another one: say so, then refuse it or leave the choice to the user
};

// The consoles an app or a package gives, as a client reads them: empty when
// it gives none that can be read (absent, too many, or a name not of its
// form), which is not known, never the platform's first console (L-6.1-12).
[[nodiscard]] std::span<const String> consoles_of(const App& app) noexcept;
[[nodiscard]] std::span<const String> consoles_of(const Package& package) noexcept;

// What a client on the console `mine` says of an app or a homebrew's package.
// `mine` empty: it cannot tell its own console, and says nothing. `stated`:
// what the file it received states (program_console()), which holds over the
// field (L-6.1-15); nothing before the download, or when the file states
// nothing.
[[nodiscard]] ConsoleCheck console_check(
    const App& app, std::string_view mine, std::optional<std::string_view> stated = std::nullopt) noexcept;
[[nodiscard]] ConsoleCheck console_check(const Package& package, std::string_view mine,
    std::optional<std::string_view> stated = std::nullopt) noexcept;

// The package of a homebrew that a client on the console `mine` takes
// (L-8.2-13): of `package` and `console_packages`, the one that lists it,
// else `package`, which console_check() then speaks of. The reference is into
// `entry`.
[[nodiscard]] const Package& pick_for_console(const Homebrew& entry, std::string_view mine) noexcept;

// Every package of an entry: `package`, `packages`, then `console_packages`.
// The pointers are into `entry`.
[[nodiscard]] Vector<const Package*> packages_of(const Homebrew& entry, const Allocator& allocator = {});

// The first way an entry's `consoles` and `console_packages` break § 8.2
// (L-6.1-11, L-8.2-11), which a server refuses to serve; empty when they do
// not.
[[nodiscard]] std::string_view console_problem(const Homebrew& entry) noexcept;

} // namespace lantern
