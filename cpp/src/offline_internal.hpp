// What Client::permit() shares with KeptPermit::read(): the lists of the
// documents of SPEC.md § 27. Not installed.
#pragma once

#include <lantern/json.hpp>
#include <lantern/memory.hpp>
#include <lantern/offline.hpp>
#include <lantern/sha256.hpp>

namespace lantern::detail
{

// The SHA-256 of a permit's list; false for anything else, or too many.
[[nodiscard]] bool read_permit_files(const json::Value* list, Vector<Digest>& out);
// Its mirrors, less those that cannot be used: in clear, or whose fingerprint
// cannot be read (§ 27.1).
void read_permit_mirrors(const json::Value* list, Vector<OfflineMirror>& out);
// The base of a mirror that takes permits, without the slashes at its end;
// empty for an address that is not one.
[[nodiscard]] std::string_view permit_mirror_url(std::string_view url) noexcept;

} // namespace lantern::detail
