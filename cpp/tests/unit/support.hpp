// What the unit tests share: the specification's files, and a transport
// that answers from memory.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

namespace lantern::test
{

// A file of the specification (LANTERN_SPEC_DIR), whole; empty when missing.
inline std::string spec_file(std::string_view relative)
{
    std::string path = LANTERN_SPEC_DIR;
    path += '/';
    path += relative;
    std::string out;
    std::FILE* file = std::fopen(path.c_str(), "rb");
    if (file == nullptr)
        return out;
    char buffer[4096];
    std::size_t got = 0;
    while ((got = std::fread(buffer, 1, sizeof buffer, file)) > 0)
        out.append(buffer, got);
    std::fclose(file);
    return out;
}

struct Recorded
{
    std::string method;
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    bool by_ca = false; // Request::by_ca: the CA store decides (§ 19.7)

    [[nodiscard]] const std::string* header(std::string_view name) const
    {
        for (const auto& [key, value] : headers)
        {
            if (key == name)
                return &value;
        }
        return nullptr;
    }
};

struct Answer
{
    std::uint16_t status = 200;
    std::vector<std::pair<std::string, std::string>> headers { { "Content-Type", "application/json" } };
    std::string body;
    // Cut the body after this many bytes, then fail as a broken connection.
    std::size_t cut_after = std::string::npos;
};

// Answers each request with what `respond` returns, and records it.
class FakeTransport final : public Transport
{
  public:
    std::function<Answer(const Recorded&)> respond;
    std::vector<Recorded> requests;
    // The key an HTTPS peer's connection shows (a DER SubjectPublicKeyInfo),
    // given to the request's ConnectionCheck before anything is sent (§ 19.6)
    std::vector<std::uint8_t> shows { 1, 2, 3 };
    std::size_t connections_checked = 0;
    // Whether it reads Request::source, as the adapters do
    bool streams = false;
    [[nodiscard]] bool streams_bodies() const noexcept override { return streams; }

    Result<void> send(const Request& request, ResponseHandler& handler) override
    {
        if (request.check != nullptr && request.url.starts_with("https://"))
        {
            ++connections_checked;
            if (!request.check->accept(shows))
                return fail(Category::refused, "the peer's key was not accepted");
        }
        Recorded recorded;
        recorded.method = std::string(method_name(request.method));
        recorded.url    = std::string(request.url);
        recorded.by_ca  = request.by_ca;
        for (const Header& header : request.headers)
            recorded.headers.emplace_back(std::string(header.name), std::string(header.value));
        recorded.body.assign(reinterpret_cast<const char*>(request.body.data()), request.body.size());
        if (request.source != nullptr)
        {
            recorded.body.resize(static_cast<std::size_t>(request.source_size));
            const auto all = std::as_writable_bytes(std::span(recorded.body));
            for (std::size_t at = 0; at < all.size(); at += 5000)
            {
                if (auto got
                    = request.source->read(at, all.subspan(at, std::min<std::size_t>(5000, all.size() - at)));
                    !got)
                    return got;
            }
        }
        requests.push_back(recorded);
        const Answer answer = respond(recorded);
        if (!handler.on_status(answer.status))
            return {};
        for (const auto& [name, value] : answer.headers)
        {
            if (!handler.on_header(name, value))
                return {};
        }
        const std::size_t length = std::min(answer.body.size(), answer.cut_after);
        // In chunks of 7 bytes, to exercise the streaming
        for (std::size_t at = 0; at < length; at += 7)
        {
            const std::string_view chunk
                = std::string_view(answer.body).substr(at, std::min<std::size_t>(7, length - at));
            if (!handler.on_body(std::as_bytes(std::span(chunk.data(), chunk.size()))))
                return {};
        }
        if (answer.cut_after != std::string::npos)
            return fail(Category::transport, "connection reset");
        return {};
    }
};

// A maintenance whose clock the test moves.
struct TestMaintenance final : ServerMaintenance
{
    Time at { std::chrono::hours(1000) };
    [[nodiscard]] Time now() const noexcept override { return at; }
};

// Waits for the end of a maintenance, in no time.
struct Patient final : PaceWatch
{
    explicit Patient(TestMaintenance& clock)
        : maintenance_clock(&clock)
    {
    }
    TestMaintenance* maintenance_clock;
    std::chrono::milliseconds waited { 0 };
    std::vector<std::string> said; // the server's words, each time the app was asked
    std::function<void()> each = [] {}; // after each pause
    bool waits                 = true;

    void heard(const PaceHeard& /*said*/) override { }
    bool pause(std::chrono::milliseconds time) override
    {
        waited += time;
        maintenance_clock->at += time;
        each();
        return true;
    }
    bool maintenance(const Maintenance& now) override
    {
        said.emplace_back(now.text);
        return waits;
    }
};

} // namespace lantern::test
