// A file read while its server may be away (SPEC.md § 27.6): the client asks
// the server, then the holders of its permit, and checks each chunk before it
// hands it on, whoever gave it.
#include <algorithm>
#include <array>
#include <limits>
#include <string>

#include <lantern/json.hpp>
#include <lantern/url.hpp>

#include "nearby_internal.hpp"
#include "sourced_reads_internal.hpp"

namespace lantern
{

namespace
{

using namespace std::chrono_literals;

// A holder that gives less than this over a whole range is not worth asking.
constexpr std::uint64_t holder_slowest = std::uint64_t { 16 } << 10U;

// The time a holder has for `size` bytes, `rate` per second at least.
std::chrono::milliseconds time_for(
    std::chrono::seconds first, std::uint64_t size, std::uint64_t rate) noexcept
{
    return first + std::chrono::seconds(size / rate + 1);
}

// The certificate that a connection shows, before anything is sent over it.
class ShownKey final : public ConnectionCheck
{
  public:
    explicit ShownKey(bool goes_on) noexcept
        : goes_on_(goes_on)
    {
    }
    [[nodiscard]] bool accept(std::span<const std::uint8_t> spki_der) override
    {
        seen_ = Sha256::of(std::as_bytes(spki_der));
        return goes_on_;
    }
    [[nodiscard]] const std::optional<Digest>& seen() const noexcept { return seen_; }

  private:
    bool goes_on_;
    std::optional<Digest> seen_;
};

} // namespace

// What a request to a holder carries: the permit, the file's place in its list,
// the certificate it is for, and the device's signature over them (§ 27.4).
struct Client::PermitHeaders
{
    std::array<char, 64> hex {};
    SignatureHeaders signature;
    std::array<Header, 6> headers {};
    std::size_t count    = 0;
    std::int64_t created = 0;
    std::optional<SpkiCheck> check;

    explicit PermitHeaders(const Allocator& allocator)
        : signature(allocator)
    {
    }
    void add(std::string_view name, std::string_view value) { headers[count++] = { name, value }; }
};

Result<void> Client::sign_permit(const NearbyFile& file, const NearbyFile::Turn& turn, std::string_view url,
    std::string_view proof, PermitHeaders& out)
{
    const auto uri = target_uri(url, allocator_);
    if (!uri)
        return std::unexpected(uri.error());
    SignedComponents components;
    components.method     = method_name(Method::get);
    components.target_uri = *uri;
    components.permit     = file.kept_->permit;
    components.proof      = proof;
    components.holder     = "none";
    if (turn.presented)
    {
        out.hex           = to_hex(*turn.presented);
        components.holder = { out.hex.data(), out.hex.size() };
        out.check.emplace(*turn.presented);
    }
    if (!signer_)
        return fail(Category::usage, "a permit is its device's alone (SPEC.md 27.4)");
    out.created = server_time() + turn.offset;
    if (auto made = signer_->sign(components, out.created, out.signature); !made)
        return made;
    out.count = 0;
    out.add("Lantern-Permit", components.permit);
    out.add("Lantern-Proof", components.proof);
    out.add("Lantern-Holder", components.holder);
    out.add("Signature-Input", out.signature.signature_input);
    out.add("Signature", out.signature.signature);
    return {};
}

// L-27.5-7, L-27.6-3, L-27.6-8: the first time, the certificate that a holder
// shows is checked before the permit goes to it: the server's word for a
// mirror, else the CA store's; for a console, the card its server gave it, read
// over that very certificate. From then on it is this certificate or nothing.
Result<void> Client::meet(NearbyFile& file, NearbyFile::Turn& turn)
{
    if (turn.met)
        return {};
    const std::scoped_lock meeting(file.meeting_);
    if (!file.may_meet(turn)) // another thread met others meanwhile
        return fail(Category::transport, "a holder that is no longer asked");
    if (turn.met)
        return {};
    if (turn.ask.spki)
    {
        file.met(turn, turn.ask.spki);
        return {};
    }
    if (turn.peer.empty() && turn.base.starts_with("http://")) // on loopback
    {
        file.met(turn, std::nullopt);
        return {};
    }
    Call call;
    call.untrusted = true;
    call.accept    = {}; // a User-Agent, and nothing else
    call.patience  = source_silence;
    call.within    = source_silence;
    call.max_body  = max_error_body_;
    ShownKey shown(!turn.peer.empty());
    String url(turn.base, allocator_);
    if (turn.peer.empty())
    {
        // The connection is closed there: nothing is asked over it
        call.url          = url;
        call.method       = Method::head;
        call.by_ca        = true;
        call.witness      = &shown;
        const auto answer = fetch(call);
        if (!shown.seen())
            return answer ? fail(Category::refused, "this transport does not say a mirror's certificate")
                          : std::unexpected(answer.error());
        file.met(turn, shown.seen());
        return {};
    }
    url.append("/v1/offline/cards/");
    url.append(file.kept_->uid);
    call.url              = url;
    call.connection_check = &shown;
    const auto answer     = fetch(call);
    if (!answer)
        return std::unexpected(answer.error());
    if (answer->status != 200)
        return std::unexpected(problem(*answer));
    const auto document = json::parse(answer->body, decode_.limits, decode_.memory);
    const json::Value* card
        = document && document->root().is_object() ? document->root().find("card") : nullptr;
    if (card == nullptr || !card->is_string()
        || !vouched_for(card->text(), file.kept_->server(), turn.peer, shown.seen(), server_time()))
        return fail(Category::refused, "a console that the server does not vouch for (SPEC.md 27.5)");
    file.met(turn, shown.seen());
    return {};
}

Read<ChunkIndex> Client::index_from(NearbyFile& file, NearbyFile::Turn& turn, const AppChunks& chunks)
{
    if (auto ok = meet(file, turn); !ok)
        return std::unexpected(ok.error());
    const auto proof = file_proof(file.kept_->files, file.target_.sha256, allocator_);
    if (!proof)
        return std::unexpected(proof.error());
    String url(turn.base, allocator_);
    url.append("/v1/chunks/sha256/");
    const auto hex = to_hex(file.target_.sha256);
    url.append(hex.data(), hex.size());
    for (bool again = false;; again = true)
    {
        PermitHeaders headers(allocator_);
        if (auto made = sign_permit(file, turn, url, *proof, headers); !made)
            return std::unexpected(made.error());
        Call call;
        call.url       = url;
        call.untrusted = true;
        call.accept    = {};
        call.patience  = source_silence;
        call.within    = time_for(source_silence, chunks.size, source_slowest);
        call.max_body  = static_cast<std::size_t>(chunks.size);
        call.extra     = std::span(headers.headers).first(headers.count);
        if (headers.check)
        {
            call.by_ca                                          = !turn.ask.spki && turn.peer.empty();
            (call.by_ca ? call.witness : call.connection_check) = &*headers.check;
        }
        const auto answer = fetch(call);
        if (!answer)
            return std::unexpected(answer.error());
        if (answer->status == 200)
            return read_chunk_index(
                answer->body, &chunks, file.target_.sha256, file.target_.size, allocator_);
        const auto date = parse_http_date(answer->date);
        if (!date || after_holder(answer->status, headers.created, date, again) != AfterHolder::sign)
            return std::unexpected(problem(*answer));
        file.set_clock(turn, *date - server_time());
    }
}

void Client::find_index(NearbyFile& file, const AppChunks* chunks)
{
    if (file.kept_ != nullptr && (!signer_ || signer_->key().public_key() != file.kept_->claims.key))
        file.forget_holders(); // a permit is its device's alone
    if (chunks == nullptr || file.index_ || chunks->size == 0 || chunks->size > chunk_index_limit)
        return;
    if (const NearbyFile::Turn turn = file.next(); turn.ask.server)
    {
        if (file.left() == 0)
        {
            if (auto index = index_of(*chunks, file.target()))
                file.index_ = std::move(*index);
            return;
        }
        auto index = chunk_index(*chunks, file.target(), source_silence);
        if (index)
        {
            file.server_answered();
            file.index_ = std::move(*index);
            return;
        }
        // An answer: the file is then checked whole, or the error comes back with it
        if (!file.server_failed(turn, index.error()))
            return;
    }
    for (NearbyFile::Turn& turn : file.turns())
    {
        auto index = index_from(file, turn, *chunks);
        if (index && *index)
        {
            file.index_ = std::move(*index);
            return;
        }
        const Error error = index
            ? Error::make(Category::invalid_response, "a chunk index that cannot be read")
            : index.error();
        // One without the index may hold the file
        if (!turn.met || (error.status() != 404 && error.status() != 429))
            file.failed(turn, error, std::nullopt, std::nullopt, 0s);
    }
}

Result<void> Client::read_nearby(NearbyFile& file, SourceFeed& feed)
{
    if (file.kept_ != nullptr && (!signer_ || signer_->key().public_key() != file.kept_->claims.key))
        file.forget_holders();
    while (!feed.finished())
    {
        if (const Error* why = feed.stopped())
            return std::unexpected(*why);
        NearbyFile::Turn turn       = file.next();
        const FileSources::Ask& ask = turn.ask;
        if (ask.wait.count() > 0 && watch_ != nullptr)
        {
            auto from = turn.peer.empty() ? BytesFrom::mirror : BytesFrom::peer;
            if (ask.server)
                from = BytesFrom::server;
            if (!wait_for({ file.target_.sha256, from, ask.pace, ask.wait }, feed.stop_flag())
                && feed.stopped() == nullptr)
                return fail(Category::usage, "the download was stopped");
            continue;
        }
        const auto holder_failed
            = [&](const Error& error, std::optional<std::uint64_t> slow, const std::optional<Pace>& pace)
        { file.failed(turn, error, slow, pace, watch_ != nullptr ? source_patience : 0s); };

        String url(ask.url, allocator_);
        String proof(allocator_);
        if (ask.server)
        {
            const auto resolved = resolve_url(origin(), file.target_.url, allocator_);
            if (!resolved)
                return std::unexpected(resolved.error());
            url = *resolved;
        }
        else
        {
            if (auto ok = meet(file, turn); !ok)
            {
                holder_failed(ok.error(), std::nullopt, last_pace_);
                continue;
            }
            auto made = file_proof(file.kept_->files, file.target_.sha256, allocator_);
            if (!made)
                return std::unexpected(made.error());
            proof = std::move(*made);
        }

        const ByteRange range
            = feed.range(ask.server ? std::numeric_limits<std::uint64_t>::max() : NearbyFile::longest(turn));
        const std::string text = "bytes=" + std::to_string(range.first) + '-' + std::to_string(range.last);
        for (bool again = false;; again = true)
        {
            Call call;
            call.url  = url;
            call.file = &file.target_.sha256;
            PermitHeaders headers(allocator_);
            if (ask.server)
            {
                call.accept = "*/*";
                if (file.left() != 0)
                    call.patience = source_silence; // L-27.6-1
            }
            else
            {
                if (auto signed_ok = sign_permit(file, turn, url, proof, headers); !signed_ok)
                {
                    holder_failed(signed_ok.error(), std::nullopt, std::nullopt);
                    break;
                }
                // The permit, a User-Agent and the range, nothing else (L-27.6-3)
                call.accept    = {};
                call.untrusted = true;
                call.from      = turn.peer.empty() ? BytesFrom::mirror : BytesFrom::peer;
                call.patience  = source_silence;
                call.within    = time_for(2 * nearby_server_every, range.length(), holder_slowest);
                if (headers.check)
                {
                    call.by_ca                                          = !ask.spki && turn.peer.empty();
                    (call.by_ca ? call.witness : call.connection_check) = &*headers.check;
                }
            }
            headers.add("Range", text);
            call.extra = std::span(headers.headers).first(headers.count);

            feed.begin(ask);
            const std::uint64_t before = feed.offset();
            SourceHandler handler(
                feed, range, file.target_.size, [&file](std::uint64_t rate, std::uint64_t best)
                { return file.leaves(rate, best); }, *file.memory_, ask, max_error_body_, allocator_);
            const auto sent = exchange(call, handler);
            file.counted(turn, feed.offset() - before);
            if (const Error* why = feed.own_error())
                return std::unexpected(*why);
            const std::optional<Error> error = failure_of(handler, sent, !ask.server);
            if (!error)
            {
                file.served(turn, handler.got(), handler.waited(), range.last + 1 == file.target_.size);
                break;
            }
            if (!ask.server)
            {
                const auto date = parse_http_date(handler.date());
                if (date && after_holder(handler.status(), headers.created, date, again) == AfterHolder::sign)
                {
                    file.set_clock(turn, *date - server_time()); // L-27.6-5
                    continue;
                }
                holder_failed(*error, handler.slow_rate(), last_pace_);
                break;
            }
            if (file.server_failed(turn, *error))
                break;
            if (error->code() == Code::maintenance)
            {
                if (auto over
                    = wait_over(*error, family_at(url, true), file.target_.sha256, feed.stop_flag());
                    !over)
                    return over;
                break;
            }
            if (watch_ == nullptr || !file.server_later(*error, last_pace_, longest_wait_))
                return std::unexpected(*error);
            break;
        }
    }
    return {};
}

Result<void> Client::download_without_server(
    NearbyFile& file, DownloadState& state, DownloadSink& sink, const std::atomic<bool>* stop)
{
    const SystemScope scope(*this);
    if (const auto said = scope.check(file.target_); !said)
        return std::unexpected(said.error());
    return read_whole(
        file, state, sink, stop, [this, &file](SourceFeed& feed) { return read_nearby(file, feed); },
        [&file](const FileSources::Ask& ask, const Error& error)
        {
            NearbyFile::Turn turn;
            turn.ask = ask;
            file.failed(turn, error, std::nullopt, std::nullopt, 0s);
        });
}

Result<void> Client::read_chunks(
    NearbyFile& file, std::size_t first, std::size_t count, DownloadSink& sink, const std::atomic<bool>* stop)
{
    const ChunkIndex* index = file.index();
    if (index == nullptr)
        return fail(Category::usage, "a file without a chunk index: read it whole");
    if (first > index->chunks.size() || count > index->chunks.size() - first)
        return fail(Category::usage, "chunks past the end of the index");
    SourceFeed feed(
        std::span(index->chunks).subspan(first, count), file.offset_of(first), sink, stop, allocator_);
    return read_nearby(file, feed);
}

} // namespace lantern
