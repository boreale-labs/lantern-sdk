// A console that shares the demo's files, on the grants of its server and on
// its permits (SPEC.md § 19.4, § 27.4), for the conformance run
// (tests/integration/run_conformance.py):
//
//     demo_peer SERVER PORT STATE
//
// It keeps in the file STATE what a restart needs: its server's uid and grant
// key, and what OfflineHolder gives, its card among it. Started again with a
// SERVER that does not answer, it goes by that file (L-27.4-7, L-27.5-10).
// Plain HTTP on loopback, one request at a time: for the conformance run only.
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <lantern/lantern.hpp>

#include "demo_accounts.hpp"
#include "demo_library.hpp"
#include "posix_http.hpp"
#include "posix_system.hpp"
#include "tcp.hpp"

namespace
{

// Its own uid, and the certificate its card names: it speaks plain HTTP on
// loopback, and shows none.
constexpr std::string_view peer_uid = "6b0e2f7a-4c1d-4e5b-9a38-7d2c5f1e0b94";

int report(const lantern::Error& error)
{
    std::fprintf(stderr, "demo_peer: %.*s\n", static_cast<int>(error.detail().size()), error.detail().data());
    return 1;
}

using Bytes = std::vector<std::byte>;

// The files of the demo's library, and their chunk indexes.
class Files final : public lantern::HeldFiles
{
  public:
    lantern::Result<void> fill()
    {
        lantern::MemoryLibrary library;
        if (auto filled = lantern::demo::fill(library); !filled)
            return filled;
        const auto apps = library.apps({}, {});
        if (!apps)
            return std::unexpected(apps.error());
        for (const lantern::App& app : *apps)
        {
            const std::string_view path = app.file;
            const auto file             = library.file(path.substr(path.rfind('/') + 1), {});
            if (!file || !*file)
                continue; // the one that a mirror has
            if (auto kept = keep(files_, app.sha256, **file); !kept)
                return kept;
            if (const auto index = library.chunk_index(app.sha256, {}); index && *index)
                if (auto kept = keep(indexes_, app.sha256, **index); !kept)
                    return kept;
        }
        return {};
    }

    std::optional<std::uint64_t> size_of(const lantern::Digest& sha256) override
    {
        return size(files_, sha256);
    }
    std::optional<std::uint64_t> index_size_of(const lantern::Digest& sha256) override
    {
        return size(indexes_, sha256);
    }
    [[nodiscard]] std::span<const char> part(const lantern::PeerAnswer& answer) const
    {
        const Bytes& whole = (answer.index ? indexes_ : files_).at(answer.sha256);
        return { reinterpret_cast<const char*>(whole.data()) + answer.offset,
            static_cast<std::size_t>(answer.length) };
    }

  private:
    using Held = std::map<lantern::Digest, Bytes>;

    static std::optional<std::uint64_t> size(const Held& held, const lantern::Digest& sha256)
    {
        const auto found = held.find(sha256);
        return found == held.end() ? std::nullopt : std::optional<std::uint64_t>(found->second.size());
    }
    static lantern::Result<void> keep(
        Held& held, const lantern::Digest& sha256, const lantern::LibraryFile& file)
    {
        Bytes bytes(static_cast<std::size_t>(file.size));
        for (std::size_t done = 0; done < bytes.size();)
        {
            const auto read = file.reader->read(done, std::span(bytes).subspan(done));
            if (!read)
                return std::unexpected(read.error());
            if (*read == 0)
                break;
            done += *read;
        }
        held.insert_or_assign(sha256, std::move(bytes));
        return {};
    }

    Held files_;
    Held indexes_;
};

// The file STATE: the uid, the grant key, then what the holder gives.
struct State
{
    std::string path;
    std::string uid;
    std::string key;
    std::string holder;

    void read()
    {
        std::ifstream in(path, std::ios::binary);
        std::getline(in, uid);
        std::getline(in, key);
        holder.assign(std::istreambuf_iterator<char>(in), {});
    }
    void write() const
    {
        const std::string next = path + ".new";
        std::ofstream(next, std::ios::binary) << uid << '\n' << key << '\n' << holder;
        if (std::rename(next.c_str(), path.c_str()) != 0)
            std::perror("demo_peer: its state");
    }
};

class Home final : public lantern::OfflineHome
{
  public:
    Home(lantern::Client& client, State& state)
        : client_(&client)
        , state_(&state)
    {
    }
    lantern::WithdrawnAnswer ask_withdrawn() override { return client_->ask_withdrawn(); }
    void keep(std::string_view kept) override
    {
        state_->holder = kept;
        state_->write();
    }

  private:
    lantern::Client* client_;
    State* state_;
};

// The value of the header `name`, in lower case, in a request's head; or empty.
std::string_view header(std::string_view head, std::string_view name)
{
    while (!head.empty())
    {
        const std::size_t end = head.find("\r\n");
        std::string_view line = head.substr(0, end);
        head                  = end == std::string_view::npos ? std::string_view {} : head.substr(end + 2);
        const auto lower      = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
        if (line.size() <= name.size() || line[name.size()] != ':'
            || !std::equal(
                name.begin(), name.end(), line.begin(), [&](char a, char b) { return a == lower(b); }))
            continue;
        line.remove_prefix(name.size() + 1);
        while (line.starts_with(' '))
            line.remove_prefix(1);
        return line;
    }
    return {};
}

// Reads one request, and has the gate answer it.
void answer(lantern::http1::TcpSocket socket, lantern::PeerGate& gate, const Files& files)
{
    std::string head;
    std::array<char, 4096> buffer {};
    while (!head.contains("\r\n\r\n"))
    {
        const auto read = socket.read(buffer);
        if (!read || *read == 0 || head.size() > std::size_t { 64 } * 1024)
            return;
        head.append(buffer.data(), *read);
    }
    const std::string_view text = head;
    const std::string_view line = text.substr(0, text.find("\r\n"));
    const std::size_t first     = line.find(' ');
    const std::size_t last      = line.rfind(' ');
    if (first == std::string_view::npos || first == last)
        return;
    lantern::PeerRequest request;
    request.method          = line.substr(0, first);
    request.target          = line.substr(first + 1, last - first - 1);
    request.grant           = header(text, "lantern-grant");
    request.range           = header(text, "range");
    request.if_range        = header(text, "if-range");
    request.remote_address  = "127.0.0.1"; // it listens nowhere else
    request.host            = header(text, "host");
    request.permit          = header(text, "lantern-permit");
    request.proof           = header(text, "lantern-proof");
    request.holder          = header(text, "lantern-holder");
    request.signature_input = header(text, "signature-input");
    request.signature       = header(text, "signature");

    lantern::PeerAnswer said = gate.handle(request);
    if (!said.date)
        said.date = static_cast<std::int64_t>(std::time(nullptr)); // headers() then gives it (L-5.4-7)
    std::string reply = "HTTP/1.1 " + std::to_string(said.status) + " Answer\r\nConnection: close\r\n";
    for (const lantern::Header& each : said.headers())
        reply.append(each.name).append(": ").append(each.value).append("\r\n");
    reply.append("\r\n");
    if (request.method != "HEAD")
        reply.append(said.body).append(said.document);
    if (socket.write(reply) && said.serve)
        (void)socket.write(files.part(said));
    if (said.slot)
        gate.release();
}

// Listens on loopback; -1 when it cannot. `port` 0: a free one, which it says.
int listen_on(std::uint16_t& port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    const int on = 1;
    ::sockaddr_in at {};
    at.sin_family      = AF_INET;
    at.sin_port        = htons(port);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::socklen_t size   = sizeof(at);
    auto* address      = reinterpret_cast<::sockaddr*>(&at);
    if (fd < 0 || ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0
        || ::bind(fd, address, size) != 0 || ::listen(fd, 64) != 0 || ::getsockname(fd, address, &size) != 0)
        return -1;
    port = ntohs(at.sin_port);
    return fd;
}

} // namespace

int main(int argc, char** argv)
{
    std::uint16_t port           = 0;
    const std::string_view asked = argc == 4 ? argv[2] : "";
    if (std::from_chars(asked.data(), asked.data() + asked.size(), port).ec != std::errc {})
    {
        std::fprintf(stderr, "usage: demo_peer SERVER PORT STATE\n");
        return 2;
    }
    State state { .path = argv[3], .uid = {}, .key = {}, .holder = {} };
    state.read();

    lantern::posix::LoopbackTransport transport;
    lantern::posix::SystemRandom random;
    lantern::SystemClock clock;
    lantern::ClientConfig config;
    config.origin     = argv[1];
    config.user_agent = "DemoPeer/1.0";
    config.random     = &random;
    auto client       = lantern::Client::create(transport, config);
    if (!client)
        return report(client.error());
    if (auto set = client->set_credentials(lantern::demo::token, lantern::demo::device_key()); !set)
        return report(set.error());

    // Its server says who it is; away, the console goes by what it kept
    const auto hello  = client->handshake();
    const bool within = hello && *hello && (*hello)->peers;
    if (within)
    {
        state.uid = (*hello)->uid;
        state.key = (*hello)->peers->key;
    }
    lantern::OfflineHolderOptions options;
    options.server.uid     = state.uid;
    options.everyone       = true;
    const std::string kept = state.holder;
    options.kept           = kept;
    if (state.uid.empty() || !lantern::base64_decode(state.key, options.server.key))
    {
        std::fprintf(stderr, "demo_peer: its server is away, and it kept nothing\n");
        return 1;
    }
    Home home(*client, state);
    lantern::OfflineHolder holder(options, home, clock);
    if (within)
    {
        const auto card = client->share_card(peer_uid, lantern::Sha256::of(peer_uid));
        if (!card)
            return report(card.error());
        holder.set_card(*card);
    }
    if (!holder.follow())
    {
        std::fprintf(stderr, "demo_peer: it may not serve\n");
        return 1;
    }

    Files files;
    if (auto filled = files.fill(); !filled)
        return report(filled.error());
    const std::array servers { options.server };
    lantern::PeerGate gate(servers, files, clock, { .per_second = 30 });
    gate.set_offline(&holder);
    const int listening = listen_on(port);
    if (listening < 0)
    {
        std::perror("demo_peer");
        return 1;
    }
    std::printf("http://127.0.0.1:%u/lantern\n", static_cast<unsigned>(port));
    std::fflush(stdout);
    while (true)
    {
        const int connection = ::accept(listening, nullptr, nullptr);
        if (connection < 0)
            continue;
        const ::timeval wait { .tv_sec = 5, .tv_usec = 0 };
        ::setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
        ::setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait));
        answer(lantern::http1::TcpSocket(connection), gate, files);
    }
}
