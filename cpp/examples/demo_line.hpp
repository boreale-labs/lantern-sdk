// A line for files in memory (SPEC.md § 25): what an application writes behind ServerOptions::line, after the
// reference server's (spec/server/line.py). The demo server gives it room for everyone; the tests, one turn.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

namespace lantern::demo
{

class Line final : public FileLine
{
  public:
    // A line of `slots` turns, whose accounts have `passes` passes each.
    Line(std::size_t slots, std::uint64_t passes, Clock& clock)
        : slots_(slots)
        , passes_(passes)
        , clock_(clock)
    {
    }

    // Whom the turns are told to; it must outlive the requests of this line.
    void joins(const Server& server) { server_ = &server; }

    // Somebody else takes a turn, and gives it back.
    void hold()
    {
        const std::scoped_lock lock(mutex_);
        turns_[somebody] = { clock_.unix_seconds(), clock_.unix_seconds(), true };
    }
    void free()
    {
        const std::scoped_lock lock(mutex_);
        turns_.erase(somebody);
        settle({});
    }

    // What the devices asked, and how many have a place.
    struct Asked
    {
        Digest sha256 {};
        std::uint64_t size   = 0;
        std::uint64_t length = 0;
        bool can_wait        = false;
    };
    [[nodiscard]] std::vector<Asked> asked() const
    {
        const std::scoped_lock lock(mutex_);
        return asked_;
    }
    [[nodiscard]] std::size_t places() const
    {
        const std::scoped_lock lock(mutex_);
        return places_.size();
    }

    Result<std::optional<QueuePlace>> place(
        const LineCaller& caller, const LineFile& file, const Allocator& allocator) override
    {
        const std::string key(caller.key);
        const std::int64_t now = clock_.unix_seconds();
        const std::scoped_lock lock(mutex_);
        if (asked_.size() < 100)
            asked_.push_back({ file.sha256, file.size, file.length, file.can_wait });
        if (!turns_.contains(key))
        {
            Place& mine
                = places_.try_emplace(key, Place { std::string(caller.account), ++count_ }).first->second;
            mine.heard = now;
        }
        settle(key);
        if (has_turn(key, now))
        {
            places_.erase(key);
            turns_[key] = { now, now, false }; // a real one waits for the answer's end
        }
        if (const auto turn = turns_.find(key); turn != turns_.end())
        {
            turn->second.used = now;
            return std::nullopt;
        }
        return said(caller, allocator);
    }

    Result<QueuePlace> look(const LineCaller& caller, const Allocator& allocator) override
    {
        const std::string key(caller.key);
        const std::scoped_lock lock(mutex_);
        if (const auto mine = places_.find(key); mine != places_.end())
            mine->second.heard = clock_.unix_seconds();
        settle(key);
        return said(caller, allocator);
    }

    Result<void> leave(const LineCaller& caller) override
    {
        const std::string key(caller.key);
        const std::scoped_lock lock(mutex_);
        places_.erase(key);
        turns_.erase(key);
        settle({});
        return {};
    }

    Result<std::optional<QueuePlace>> use_pass(const LineCaller& caller, const Allocator& allocator) override
    {
        const std::string key(caller.key);
        const std::scoped_lock lock(mutex_);
        const auto mine = places_.find(key);
        if (mine == places_.end() || has_turn(key, clock_.unix_seconds()))
            return std::nullopt;
        if (!mine->second.priority)
        {
            std::uint64_t& spent = spent_[mine->second.account];
            if (spent >= passes_)
                return std::nullopt;
            ++spent;
            mine->second.priority = true;
        }
        settle(key);
        return said(caller, allocator);
    }

  private:
    // In seconds: a turn when others wait, a turn nobody uses, a turn that waits for its device, a place
    // kept.
    static constexpr std::int64_t turn_lasts = 1200;
    static constexpr std::int64_t idle       = 15;
    static constexpr std::uint32_t held_for  = 60;
    static constexpr std::int64_t kept       = 900;
    static constexpr const char* somebody    = "somebody";

    struct Place
    {
        std::string account;
        std::uint64_t number             = 0; // the order of arrival
        std::int64_t heard               = 0;
        bool priority                    = false;
        std::optional<std::int64_t> held = std::nullopt; // until when a turn waits for it
    };
    struct Turn
    {
        std::int64_t began = 0;
        std::int64_t used  = 0;
        bool open          = false;
    };

    // Each is called under the lock.

    [[nodiscard]] bool has_turn(const std::string& key, std::int64_t now) const
    {
        const auto place = places_.find(key);
        return place != places_.end() && place->second.held && *place->second.held >= now;
    }

    // Those that wait, the first to be served first.
    [[nodiscard]] std::vector<std::string> order(std::int64_t now) const
    {
        std::vector<std::tuple<bool, std::uint64_t, std::string>> waiting;
        for (const auto& [key, place] : places_)
        {
            if (!has_turn(key, now))
                waiting.emplace_back(!place.priority, place.number, key);
        }
        std::ranges::sort(waiting);
        std::vector<std::string> out;
        out.reserve(waiting.size());
        for (auto& [first, number, key] : waiting)
            out.push_back(std::move(key));
        return out;
    }

    [[nodiscard]] bool room(std::int64_t now) const
    {
        return turns_.size() + places_.size() - order(now).size() < slots_;
    }

    // Ends the turns and the places that are over, and gives what is free to the next ones; `asking` is not
    // told.
    void settle(const std::string& asking)
    {
        const std::int64_t now = clock_.unix_seconds();
        const bool others      = !places_.empty();
        std::erase_if(turns_,
            [&](const auto& item)
            {
                const Turn& turn = item.second;
                return (!turn.open && now - turn.used > idle) || (others && now - turn.began > turn_lasts);
            });
        std::erase_if(places_, [&](const auto& item) { return now - item.second.heard > kept; });
        for (const std::string& key : order(now))
        {
            if (!room(now))
                break;
            places_.at(key).held = now + held_for;
            if (key != asking && server_ != nullptr)
                static_cast<void>(server_->turn_came(key, held_for));
        }
    }

    [[nodiscard]] QueuePlace said(const LineCaller& caller, const Allocator& allocator) const
    {
        const std::string key(caller.key);
        const std::int64_t now = clock_.unix_seconds();
        QueuePlace out(allocator);
        out.state = place_turn;
        if (!caller.account.empty() && passes_ > 0)
        {
            const auto spent = spent_.find(std::string(caller.account));
            out.passes       = passes_ - (spent == spent_.end() ? 0 : spent->second);
        }
        if (turns_.contains(key) || has_turn(key, now))
            return out;
        const auto waiting = order(now);
        if (const auto mine = places_.find(key); mine != places_.end())
        {
            out.state    = place_waiting;
            out.position = static_cast<std::uint64_t>(std::ranges::find(waiting, key) - waiting.begin()) + 1;
            out.retry    = 10;
            out.keep     = static_cast<std::uint64_t>(kept);
            out.priority = mine->second.priority;
        }
        else if (room(now))
            out.state = place_free;
        else
        {
            out.state    = place_full;
            out.position = waiting.size() + 1;
        }
        return out;
    }

    std::size_t slots_;
    std::uint64_t passes_;
    Clock& clock_;
    const Server* server_ = nullptr;
    mutable std::mutex mutex_;
    std::uint64_t count_ = 0;
    std::map<std::string, Place> places_;
    std::map<std::string, Turn> turns_;
    std::map<std::string, std::uint64_t> spent_;
    std::vector<Asked> asked_;
};

} // namespace lantern::demo
