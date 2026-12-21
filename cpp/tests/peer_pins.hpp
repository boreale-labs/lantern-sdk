// What the tests of a peer's trust (SPEC.md § 19.6) share: pins kept in
// memory, and a screen that answers as it was told.
#pragma once

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

namespace lantern::test
{

// A peer's uid, for the tests that do not care which.
inline constexpr std::string_view some_peer_uid = "6f1c2a8e-0000-4000-8000-0000000000a1";

class MemoryPeerPins final : public PeerPinStore
{
  public:
    std::map<std::string, PeerPin, std::less<>> pins;
    std::size_t stores = 0;

    Result<std::optional<PeerPin>> load(std::string_view uid) override
    {
        const auto found = pins.find(uid);
        if (found == pins.end())
            return std::optional<PeerPin> {};
        return std::optional<PeerPin>(found->second);
    }
    Result<void> store(std::string_view uid, const PeerPin& pin) override
    {
        pins[std::string(uid)] = pin;
        ++stores;
        return {};
    }
    Result<void> forget(std::string_view uid) override
    {
        const auto found = pins.find(uid);
        if (found != pins.end())
            pins.erase(found);
        return {};
    }
};

// Answers every question with `choice`, and keeps what it was asked.
class ScriptedPrompter final : public PeerPrompter
{
  public:
    explicit ScriptedPrompter(PeerChoice answer) noexcept
        : choice(answer)
    {
    }

    PeerChoice choice;
    std::vector<PeerState> asked;

    PeerChoice choose(const PeerPrompt& prompt) override
    {
        asked.push_back(prompt.state);
        return choice;
    }
};

} // namespace lantern::test
