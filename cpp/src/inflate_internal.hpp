// A deflate stream read for its beginning alone. Not installed.
#pragma once

#include <cstddef>
#include <span>

#include <lantern/memory.hpp>

namespace lantern::detail
{

// Appends the first bytes a deflate stream (RFC 1951) decompresses to: `size`
// of them at least, or all of them when there are fewer. False for a stream
// that does not decode that far.
[[nodiscard]] bool inflate_head(std::span<const std::byte> deflate, std::size_t size, String& output);

} // namespace lantern::detail
