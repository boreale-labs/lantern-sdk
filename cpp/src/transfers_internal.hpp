// What transfers.cpp shares of the section `transfers`. Not installed.
#pragma once

#include <array>

#include <lantern/transfers.hpp>
#include <lantern/types.hpp>

namespace lantern::detail
{

// Whether this library knows the link and the storage of a group.
[[nodiscard]] bool known_group(const TelemetryTransferGroup& group) noexcept;
// The members of the causes, in the order of slow_causes.
inline constexpr std::array slowed_members { &TelemetrySlowedBy::network, &TelemetrySlowedBy::limited,
    &TelemetrySlowedBy::busy, &TelemetrySlowedBy::cold, &TelemetrySlowedBy::processing,
    &TelemetrySlowedBy::storage };

} // namespace lantern::detail
