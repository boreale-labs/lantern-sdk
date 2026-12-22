// The system version a package asks of the device (SPEC.md § 6.1 `min_system`,
// Annex A.1): what a client says before it downloads a package the device's
// system is too old for, and when it may refuse it (L-6.1-6 to L-6.1-9).
// Test vectors: vectors/min-system.json.
//
// check_min_system() is the decision; Client calls it before a download that
// carries the app's `min_system` (DownloadTarget::min_system) and asks the
// app (SystemDecider) or, with none, refuses an exact version only.
#pragma once

#include <cstdint>
#include <string_view>

#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// What a client does about an app's min_system on a device (L-6.1-8, L-6.1-9).
enum class SystemDecision : std::uint8_t
{
    ok, // nothing to say
    warn, // say so before the download: a floor the server worked out, never a reason to refuse
    refusable, // say so: the package states this version itself (`exact`), so the client may refuse it
};

struct SystemCheck
{
    using allocator_type = Allocator;

    SystemDecision decision = SystemDecision::ok;
    // What to tell the user, with both versions ("system 18.1.0 or later;
    // this device has 17.0.2"); empty for `ok`.
    String says;

    explicit SystemCheck(const allocator_type& allocator = {})
        : says(allocator)
    {
    }
};

// The app's, told before a download that the device's system is below the
// app's `min_system` (L-6.1-8): it says check.says to the user and returns
// false to stop. Without one, Client refuses an exact version and goes on for
// a floor (L-6.1-9).
class SystemDecider
{
  public:
    SystemDecider()                                = default;
    SystemDecider(const SystemDecider&)            = default;
    SystemDecider(SystemDecider&&)                 = default;
    SystemDecider& operator=(const SystemDecider&) = default;
    SystemDecider& operator=(SystemDecider&&)      = default;
    virtual ~SystemDecider()                       = default;

    [[nodiscard]] virtual bool proceed(const SystemCheck& check, const AppMinSystem& want) = 0;
};

// Compares an app's `min_system` with the device's system version, in the
// profile's own numbering (`device`: dotted, "18.1.0"). A client that cannot
// read the device's version (empty), an app with no `min_system`, or one
// whose version is not dotted (1 to 4 numbers), says nothing and installs as
// it would without the field (§ 6.1).
[[nodiscard]] SystemCheck check_min_system(
    const std::optional<AppMinSystem>& want, std::string_view device, const Allocator& allocator = {});

// The dotted version a Switch `RequiredSystemVersion` reads as (Annex A.1):
// the major version in bits 26 to 31, the minor in bits 20 to 25, the micro
// in bits 16 to 19; the release step of the low 16 bits is no part of it.
// Empty for a value below 65536 (it asks nothing) or above 32 bits.
[[nodiscard]] String system_version_from_packed(std::int64_t value, const Allocator& allocator = {});

} // namespace lantern
