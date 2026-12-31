// Packages a device cannot use and variants of one game (SPEC.md § 6.1,
// Annex B.15): whether a client installs an app, which update an installed
// app already contains, and which variant it prefers by default.
#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

enum class Install : std::uint8_t
{
    install, // the client knows the format and every token, and the device has no update inside
    unavailable, // listed, not installed, with `reasons`
};

struct InstallDecision
{
    using allocator_type = Allocator;

    Install verdict = Install::install;
    // For people, one each: "format 'xcz'", "requires 'sigpatch'", "already included by an installed app".
    Vector<String> reasons;

    InstallDecision()
        : InstallDecision(allocator_type {})
    {
    }
    explicit InstallDecision(const allocator_type& allocator)
        : reasons(allocator)
    {
    }
    InstallDecision(const InstallDecision& other, const allocator_type& allocator)
        : verdict(other.verdict)
        , reasons(other.reasons, allocator)
    {
    }
    InstallDecision(InstallDecision&& other, const allocator_type& allocator)
        : verdict(other.verdict)
        , reasons(std::move(other.reasons), allocator)
    {
    }
    InstallDecision(const InstallDecision&)            = default;
    InstallDecision(InstallDecision&&) noexcept        = default;
    InstallDecision& operator=(const InstallDecision&) = default;
    InstallDecision& operator=(InstallDecision&&)      = default;
    ~InstallDecision()                                 = default;
};

// § 6.1: whether a client installs `app`. `formats`: the package formats it
// knows; `satisfies`: the `requires` tokens it knows and the device provides;
// `installed`: the apps the device has installed. A format or a token it does
// not know is refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is
// an update that an installed app includes (L-6.1-5).
[[nodiscard]] InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App> installed = {},
    const Allocator& allocator = {});
// The same, with the installed apps as pointers (apps held in several pages).
[[nodiscard]] InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App* const> installed,
    const Allocator& allocator = {});

// L-6.1-5: whether `app` is an update that an installed app `includes` at its
// `version_code` or above.
[[nodiscard]] bool included(const App& app, std::span<const App> installed) noexcept;
[[nodiscard]] bool included(const App& app, std::span<const App* const> installed) noexcept;

// Annex B.15: the variant to install by default among apps that share an
// `app_id` and a `version_code`: on the device's `console` ("switch2"; empty
// when the client cannot tell), one whose `consoles` lists it, then one
// without `consoles`, then the others (which console_check() warns of); among
// those, the fewest `requires`, then the smallest `size`, then the smaller
// `id`, so that two clients agree. Nothing for no variant. The pointer is
// into `variants`.
[[nodiscard]] const App* prefer_variant(
    std::span<const App> variants, std::string_view console = {}) noexcept;
[[nodiscard]] const App* prefer_variant(
    std::span<const App* const> variants, std::string_view console = {}) noexcept;

// Annex A.1, L-A.1-4: a file on FAT32 holds 4 GiB - 1 bytes at most.
inline constexpr std::uint64_t nup_part = 4294967295ULL;

// A file a client writes for a `nup`: its path on the card and its size.
struct NupFile
{
    using allocator_type = Allocator;

    String path;
    std::uint64_t size = 0;

    NupFile()
        : NupFile(allocator_type {})
    {
    }
    explicit NupFile(const allocator_type& allocator)
        : path(allocator)
    {
    }
    NupFile(const NupFile& other, const allocator_type& allocator)
        : path(other.path, allocator)
        , size(other.size)
    {
    }
    NupFile(NupFile&& other, const allocator_type& allocator)
        : path(std::move(other.path), allocator)
        , size(other.size)
    {
    }
    NupFile(const NupFile&)            = default;
    NupFile(NupFile&&) noexcept        = default;
    NupFile& operator=(const NupFile&) = default;
    NupFile& operator=(NupFile&&)      = default;
    ~NupFile()                         = default;
};

// Annex A.1, L-A.1-2 and L-A.1-4: where a client writes a `nup` and in which
// parts. One file `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32
// (`fat32`) a file over `nup_part` bytes in parts of at most that many bytes,
// `....nup.001`, `....nup.002` and so on, in order. `<name>` is `title` without
// the characters the file systems forbid (`/ \ : " * ? < > |` and control
// characters), the spaces and dots at its ends trimmed, and cut at a code
// point so that every name stays under 255 bytes (`game` when nothing is
// left). The file is written as `<path>.part` first and renamed once its
// SHA-256 is checked (L-A.1-3, not in this list).
[[nodiscard]] Vector<NupFile> nup_files(std::string_view title, std::string_view app_id,
    std::int64_t version_code, std::uint64_t size, bool fat32, const Allocator& allocator = {});

// The form of the parts of a file over `nup_part` bytes: `....001`, `....002`
// and so on, or a folder of that name holding `00`, `01` and so on, for a
// launcher that reads no `.001` (L-A.1-4, L-A.1-11).
enum class PartsForm : std::uint8_t
{
    numbered,
    folder,
};

// nup_files() with the form of the parts. In the folder form, what keeps the
// `.part` suffix until it is checked is the folder.
[[nodiscard]] Vector<NupFile> nup_files(std::string_view title, std::string_view app_id,
    std::int64_t version_code, std::uint64_t size, bool fat32, PartsForm form,
    const Allocator& allocator = {});

// Annex A.1, L-A.1-7: whether a client may place `app` in a launcher's folder
// instead of installing it: only where it cannot install (`can_install` false),
// an `nsp`, `nsz`, `xci` or `xcz` of the first Switch with no `requires`.
[[nodiscard]] bool launcher_placeable(const App& app, bool can_install) noexcept;

// What launcher_files() places, and where. The views are read during the call.
struct LauncherPackage
{
    std::string_view folder; // the folder the launcher reads, which the user agreed to (L-A.1-8)
    std::string_view title;  // the base game's, for its updates and add-ons too (L-A.1-9)
    std::string_view app_id;
    std::int64_t version_code = 0;
    std::string_view format;
    std::uint64_t size = 0;
    bool fat32         = false;               // the card is in FAT32
    PartsForm form     = PartsForm::numbered; // as the launcher reads them
};

// Annex A.1, L-A.1-8 to L-A.1-11: where a client places a package for a
// launcher. One file `<folder>/<name> [<app_id>][v<version_code>].<format>`, or
// on FAT32 a file over `nup_part` bytes in parts. What is written keeps `.part`
// until the SHA-256 of the whole file is checked, which these paths do not show.
[[nodiscard]] Vector<NupFile> launcher_files(
    const LauncherPackage& package, const Allocator& allocator = {});

} // namespace lantern
