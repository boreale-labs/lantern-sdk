// The app's callbacks, seen as the C++ library's interfaces: each opaque
// type of lantern.h made from a struct of function pointers is one of these.
#pragma once

#include <lantern/lantern.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/accounts.hpp>
#include <lantern/activity.hpp>
#include <lantern/app_backups.hpp>
#include <lantern/client.hpp>
#include <lantern/credentials.hpp>
#include <lantern/device_key.hpp>
#include <lantern/discovery.hpp>
#include <lantern/download.hpp>
#include <lantern/durable_stores.hpp>
#include <lantern/encrypted_save.hpp>
#include <lantern/file_line.hpp>
#include <lantern/group_store.hpp>
#include <lantern/homebrew.hpp>
#include <lantern/http_signature.hpp>
#include <lantern/line.hpp>
#include <lantern/maintenance.hpp>
#include <lantern/messages.hpp>
#include <lantern/nearby.hpp>
#include <lantern/peer_trust.hpp>
#include <lantern/persist.hpp>
#include <lantern/pinning.hpp>
#include <lantern/requests.hpp>
#include <lantern/saves.hpp>
#include <lantern/server.hpp>
#include <lantern/sources.hpp>
#include <lantern/static_export.hpp>
#include <lantern/static_library.hpp>
#include <lantern/sync_store.hpp>
#include <lantern/system.hpp>
#include <lantern/tls.hpp>
#include <lantern/transport.hpp>

#include "internal.hpp"

// Each holds a reference to the resource it was made with, and calls the
// app's `release` when it goes.
template <class Callbacks> class CallbackHolder
{
  public:
    CallbackHolder(lantern_c::Resource* memory, const Callbacks& given) noexcept
        : resource_(memory)
        , callbacks_(given)
    {
    }
    CallbackHolder(const CallbackHolder&)            = delete;
    CallbackHolder& operator=(const CallbackHolder&) = delete;
    CallbackHolder(CallbackHolder&&)                 = delete;
    CallbackHolder& operator=(CallbackHolder&&)      = delete;
    ~CallbackHolder()
    {
        if (callbacks_.release != nullptr)
            callbacks_.release(callbacks_.user);
    }

    // The resource it was made with.
    [[nodiscard]] lantern_c::Resource* resource() const noexcept { return resource_.get(); }

  protected:
    [[nodiscard]] const Callbacks& callbacks() const noexcept { return callbacks_; }

  private:
    lantern_c::ResourceRef resource_;
    Callbacks callbacks_;
};

struct lantern_random final : lantern::RandomSource, CallbackHolder<lantern_random_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<void> fill(std::span<std::uint8_t> out) override;
};

struct lantern_request_signer final : lantern::RequestSigner, CallbackHolder<lantern_request_signer_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<void> sign(
        const lantern::SigningInput& request, lantern::HeaderSink& headers) override;
};

// Where the app's signer puts the headers it adds, for the call to sign().
struct lantern_header_sink
{
    lantern::HeaderSink* sink;
    lantern::Result<void>* failure;
};

struct lantern_clock final : lantern::Clock, CallbackHolder<lantern_clock_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] std::int64_t unix_seconds() override;
};

// CredentialStore is an interface whose two defaults (the kept key) are overridden below
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct lantern_credential_store final : lantern::CredentialStore, CallbackHolder<lantern_credential_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<std::optional<lantern::Credentials>> load(
        std::string_view uid, lantern::Allocator allocator) override;
    [[nodiscard]] lantern::Result<void> store(
        std::string_view uid, const lantern::Credentials& credentials) override;
    [[nodiscard]] lantern::Result<void> erase(std::string_view uid) override;
    [[nodiscard]] lantern::Result<std::optional<lantern::KeptKey>> kept_key(
        std::string_view uid, lantern::Allocator allocator) override;
    [[nodiscard]] lantern::Result<void> keep_key(std::string_view uid, const lantern::KeptKey& key) override;
};

struct lantern_pin_store final : lantern::KeyPinStore, CallbackHolder<lantern_pin_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<std::optional<lantern::PinnedKey>> load(
        std::string_view platform, std::string_view id) override;
    [[nodiscard]] lantern::Result<void> store(
        std::string_view platform, std::string_view id, const lantern::PinnedKey& pin) override;
};

struct lantern_deprecation_log final : lantern::DeprecationLog, CallbackHolder<lantern_deprecation_callbacks>
{
    using CallbackHolder::CallbackHolder;
    void deprecated(std::string_view url, std::string_view deprecation, std::string_view sunset) override;
};

struct lantern_system_decider final : lantern::SystemDecider, CallbackHolder<lantern_system_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] bool proceed(const lantern::SystemCheck& check, const lantern::AppMinSystem& want) override;
};

// The app's PaceWatch, over the callbacks of the lantern_pace_watch that holds it.
class PaceCalls final : public lantern::PaceWatch
{
  public:
    explicit PaceCalls(const lantern_pace_callbacks* callbacks) noexcept
        : callbacks_(callbacks)
    {
    }
    void heard(const lantern::PaceHeard& said) override;
    [[nodiscard]] bool pause(std::chrono::milliseconds time) override;
    [[nodiscard]] bool maintenance(const lantern::Maintenance& said) override;
    [[nodiscard]] bool queued(const lantern::QueuePlace& place) override;

  private:
    const lantern_pace_callbacks* callbacks_;
};

// Apart from it: a PaceWatch is no pure interface, it sleeps by itself.
struct lantern_pace_watch final : CallbackHolder<lantern_pace_callbacks>
{
    using CallbackHolder::CallbackHolder;
    PaceCalls watch { &callbacks() };
};

// The app's pins and its screen (§ 19.6), and the library's decision over them.
struct lantern_peer_trust final : lantern::PeerPinStore,
                                  lantern::PeerPrompter,
                                  CallbackHolder<lantern_peer_trust_callbacks>
{
    lantern::PeerTrust trust;

    lantern_peer_trust(lantern_c::Resource* memory, const lantern_peer_trust_callbacks& given) noexcept
        : CallbackHolder(memory, given)
        , trust(*this, given.choose == nullptr ? nullptr : this)
    {
    }
    [[nodiscard]] lantern::Result<std::optional<lantern::PeerPin>> load(std::string_view uid) override;
    [[nodiscard]] lantern::Result<void> store(std::string_view uid, const lantern::PeerPin& pin) override;
    [[nodiscard]] lantern::Result<void> forget(std::string_view uid) override;
    [[nodiscard]] lantern::PeerChoice choose(const lantern::PeerPrompt& prompt) override;
};

class CallbackDownloadSink final : public lantern::DownloadSink,
                                   public CallbackHolder<lantern_download_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<void> write(std::span<const std::byte> bytes) override;
    [[nodiscard]] lantern::Result<void> restart() override;
};

class CallbackUploadSource final : public lantern::UploadSource,
                                   public CallbackHolder<lantern_upload_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<void> read(std::uint64_t offset, std::span<std::byte> out) override;
};

struct lantern_data_probe final : lantern::DataProbe, CallbackHolder<lantern_data_probe_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<std::optional<std::uint64_t>> size(std::string_view path) override;
    [[nodiscard]] lantern::Result<lantern::Digest> sha256(std::string_view path) override;
};

// UdpSocket is an interface whose one default (`is_ipv6()`) is overridden below
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct lantern_udp_socket final : lantern::UdpSocket, CallbackHolder<lantern_udp_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] bool is_ipv6() const noexcept override;
    [[nodiscard]] lantern::Result<void> send_to(
        std::string_view address, std::uint16_t port, std::span<const std::byte> bytes) override;
    [[nodiscard]] lantern::Result<std::optional<lantern::Datagram>> receive(
        std::span<std::byte> buffer, std::chrono::milliseconds timeout) override;
};

// The app's transport, through its callbacks.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackTransport final : public lantern::Transport, public CallbackHolder<lantern_transport_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<void> send(
        const lantern::Request& request, lantern::ResponseHandler& handler) override;
    [[nodiscard]] bool checks_addresses() const noexcept override { return callbacks().checks_addresses; }
};

// Any transport: the app's, or one of the library's. `destroy` frees
// `object`, the box `impl` lives in.
struct lantern_transport
{
    lantern::Transport* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
};

// Any download sink: the app's, or one of the library's (a decrypting
// one, which `decrypting` names). `destroy` frees `object`, the box of
// `impl`; null for a sink the library lends a callback.
struct lantern_download_sink
{
    lantern::DownloadSink* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern::DecryptingSink* decrypting;
};

// Any upload source: the app's, or an encrypting one, which `encrypting`
// names; `key_id` is the text describe() points the request to.
struct lantern_upload_source
{
    lantern::UploadSource* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern::EncryptingSource* encrypting;
    std::array<char, 17> key_id;
};

// A peer's connection, judged for the call to the app's send().
struct lantern_connection_check
{
    lantern::ConnectionCheck* check = nullptr;
    bool accepted                   = false;
};

// A plain HTTP connection's address (§ 2.6), judged for the call to send().
struct lantern_address_check
{
    lantern::AddressCheck* check = nullptr;
    bool accepted                = false;
};

struct lantern_response
{
    lantern::ResponseHandler* handler = nullptr;
    // A peer over HTTPS: no answer is taken before its key was accepted
    const lantern_connection_check* check = nullptr;
    // Plain HTTP on a local network: nor before its address was accepted
    const lantern_address_check* address = nullptr;

    [[nodiscard]] bool open() const noexcept
    {
        return (check == nullptr || check->accepted) && (address == nullptr || address->accepted);
    }
};

struct lantern_credentials_sink
{
    std::optional<lantern::Credentials>* out;
    lantern::Allocator allocator;
};

struct lantern_kept_key_sink
{
    std::optional<lantern::KeptKey>* out;
    lantern::Allocator allocator;
};

// A server's key: ServerTrust itself.
struct lantern_trust final
{
    lantern::ServerTrust trust;
};

namespace lantern_c
{

// The transport the app's NULL-checked handle stands for.
[[nodiscard]] inline lantern::Transport* impl(lantern_transport* transport) noexcept
{
    return transport == nullptr ? nullptr : transport->impl;
}

// Makes the opaque object of a callbacks struct, after checking that the
// functions it needs are there.
template <class Object, class Callbacks, class Complete>
lantern_status make_callbacks(const Callbacks* callbacks, const lantern_allocator* allocator,
    Complete complete, Object** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const Callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the object needs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    *out = box_new<Object>(resource.get(), resource.get(), copy);
    return ok(error);
}

} // namespace lantern_c

// A download in progress, and the text it was loaded from (its unknown
// members are kept when it is saved again).
struct lantern_download_state
{
    lantern_c::Resource* resource;
    lantern::DownloadState state;
    lantern::String loaded;
    // Loaded from a document of a newer schema: never saved over.
    bool newer = false;

    explicit lantern_download_state(lantern_c::Resource* memory)
        : resource(memory)
        , loaded(lantern::Allocator(memory))
    {
    }
};

struct lantern_upload_progress
{
    lantern_c::Resource* resource;
    lantern::UploadProgress progress;
    lantern::String loaded;
    bool newer = false;

    explicit lantern_upload_progress(lantern_c::Resource* memory)
        : resource(memory)
        , loaded(lantern::Allocator(memory))
    {
    }
};

// The client, and the resource every document it reads comes from.
struct lantern_client
{
    lantern_c::ResourceRef resource;
    lantern::Client client;

    lantern_client(lantern_c::Resource* memory, lantern::Client&& made)
        : resource(memory)
        , client(std::move(made))
    {
    }
};

// What the clients of one server share of its maintenance (§ 4.4).
struct lantern_server_maintenance
{
    lantern::ServerMaintenance shared;

    explicit lantern_server_maintenance(lantern::Allocator allocator)
        : shared(allocator)
    {
    }
};

// Where the clients of one server stand in its line for files (§ 25).
struct lantern_server_line
{
    lantern::ServerLine shared;

    explicit lantern_server_line(lantern::Allocator allocator)
        : shared(allocator)
    {
    }
};

struct lantern_source_memory
{
    lantern::SourceMemory memory;

    explicit lantern_source_memory(lantern::Allocator allocator)
        : memory(allocator)
    {
    }
};

// A file's sources, and the `min_system` its target points to.
struct lantern_file_sources
{
    std::optional<lantern::AppMinSystem> min_system;
    lantern::FileSources file;

    lantern_file_sources(
        lantern::SourceMemory& memory, const lantern::DownloadTarget& target, lantern::Allocator allocator)
        : file(memory, keep(target, allocator), allocator)
    {
    }

  private:
    // `min_system` is made before `file`, which is given what it holds
    lantern::DownloadTarget keep(lantern::DownloadTarget target, lantern::Allocator allocator)
    {
        if (target.min_system != nullptr)
            target.min_system = &min_system.emplace(*target.min_system, allocator);
        return target;
    }
};

// A file read while its server may be away, and the same.
struct lantern_nearby_file
{
    std::optional<lantern::AppMinSystem> min_system;
    lantern::NearbyFile file;

    lantern_nearby_file(lantern::SourceMemory& memory, lantern::DownloadTarget target,
        const lantern::KeptPermit* kept, std::span<const lantern::PeerEndpoint> peers, std::int64_t now,
        lantern::Allocator allocator, bool links)
        : file(memory, keep(target, allocator), kept, peers, now, allocator, links)
    {
    }

  private:
    // `min_system` is made before `file`, which is given what it holds
    lantern::DownloadTarget keep(lantern::DownloadTarget target, lantern::Allocator allocator)
    {
        if (target.min_system != nullptr)
            target.min_system = &min_system.emplace(*target.min_system, allocator);
        return target;
    }
};

struct lantern_stop
{
    std::atomic<bool> stopped { false };
};

// A pairing in progress, and its server key's short fingerprint as a
// NUL-terminated text.
struct lantern_pairing
{
    lantern::Pairing pairing;
    std::array<char, 20> fingerprint {};

    explicit lantern_pairing(lantern::Pairing&& made)
        : pairing(std::move(made))
    {
        const std::string_view view = pairing.fingerprint_view();
        std::copy_n(view.data(), std::min(view.size(), fingerprint.size() - 1), fingerprint.begin());
    }
};

namespace lantern_c
{

// The handle of a sink in its box, `impl` its own box (freed with it), or
// null for one lent to a callback.
template <class Impl>
lantern_download_sink* give_sink(Resource* resource, Impl* impl, lantern::DecryptingSink* decrypting)
{
    return box_new<lantern_download_sink>(resource,
        lantern_download_sink {
            impl, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); }, decrypting });
}

template <class Impl>
lantern_upload_source* give_source(Resource* resource, Impl* impl, lantern::EncryptingSource* encrypting)
{
    return box_new<lantern_upload_source>(resource,
        lantern_upload_source {
            impl, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); }, encrypting, {} });
}

} // namespace lantern_c

// A static library, and the resource it was opened with, which its documents use
struct lantern_static_library
{
    lantern_c::Resource* memory {}; // the box's, which holds its reference
    lantern::StaticLibrary library;
};

// An account store: the app's, or the library's own, in memory or over blobs. `object` is the box of `impl`,
// freed with it; `state` what a durable one found when it was opened.
struct lantern_account_store
{
    lantern::AccountStore* impl;
    lantern::MemoryAccountStore* memory; // set for the library's own, the durable one included
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A request store, as the account store above.
struct lantern_request_store
{
    lantern::RequestStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A save store: the app's, or the library's own in memory. `object` is the box of `impl`, freed with it.
struct lantern_save_store
{
    lantern::SaveStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
};

// A sync store: the app's, or the library's own, in memory or over blobs. `object` is the box of `impl`,
// freed with it.
struct lantern_sync_store
{
    lantern::SyncStore* impl;
    lantern::DurableSyncStore* durable; // set for the one over blobs
    void* object;
    void (*destroy)(void* object) noexcept;
};

// What a callback that gives bytes puts them into, copied at once (blob_store.cpp).
struct lantern_blob_sink
{
    std::optional<lantern::String>* out = nullptr;
    lantern::Allocator allocator;
    std::size_t max_bytes = 0;
    bool over             = false;
};

// The app's blobs (§ 5.8, § 5.9): what the durable stores need of them, the others unsupported.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
struct lantern_blob_store final : lantern::BlobStore, CallbackHolder<lantern_blob_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<std::optional<lantern::String>> read(
        std::string_view name, std::size_t max_bytes, const lantern::Allocator& allocator) override;
    [[nodiscard]] lantern::Result<void> write(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] lantern::Result<void> append(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] lantern::Result<void> remove(std::string_view name) override;
    // A store that keeps one blob per thing needs it.
    [[nodiscard]] bool removes() const noexcept { return callbacks().remove != nullptr; }
    // The event log needs it.
    [[nodiscard]] bool appends() const noexcept { return callbacks().append != nullptr; }
};

// The journal of a server's events, over the app's blobs.
struct lantern_event_log
{
    lantern::DurableEventLog log;

    lantern_event_log(lantern::BlobStore& blobs, std::string_view name, const lantern::Allocator& allocator)
        : log(blobs, name, kept_beyond, allocator)
    {
    }

  private:
    // How many events that were dropped may pile up before the blob is written again without them
    static constexpr std::size_t kept_beyond = 1000;
};

// An activity store: the app's, or the library's own, in memory or over blobs. `object` is the box of `impl`,
// freed with it; `state` what a durable one found when it was opened.
struct lantern_activity_store
{
    lantern::ActivityStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A message store, as the activity store above; `images` whether it can erase those it keeps.
struct lantern_message_store
{
    lantern::MessageStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
    bool images;
};

// A store of the apps' own backups, as the activity store above.
struct lantern_app_backup_store
{
    lantern::AppBackupStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
    // Whether it can erase the parts and versions it keeps
    bool forgets_parts;
};

// A store of the accounts' groups, as the activity store above.
struct lantern_group_store
{
    lantern::GroupStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A backup read in part.
struct lantern_app_backup_reader
{
    lantern::AppBackupReader reader;
};

// A store of the telemetry, as the activity store above.
struct lantern_telemetry_store
{
    lantern::TelemetryStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A store of what a server signed for when it is away, as the activity store above.
struct lantern_offline_store
{
    lantern::OfflineStore* impl;
    void* object;
    void (*destroy)(void* object) noexcept;
    lantern_durable_state state;
};

// A server, and what it was made of: borrowed, held for as long as it lives.
struct lantern_server
{
    // Tells the app of a maintenance
    struct Told final : lantern::MaintenanceObserver
    {
        void (*told)(void* user, bool active, std::uint32_t spread) = nullptr;
        void* user                                                  = nullptr;

        void maintenance(bool active, std::uint32_t spread) override
        {
            if (told != nullptr)
                told(user, active, spread);
        }
    };

    lantern_c::ResourceRef resource;
    std::shared_ptr<Told> told; // outlives the server below
    lantern::Server server;
    // Whether the store of the messages can erase the images it keeps
    bool images;
    // Whether the store of the apps' backups can erase the parts it keeps
    bool forgets_parts;

    lantern_server(lantern_c::Resource* memory, std::shared_ptr<Told> observer, lantern::Server&& made,
        bool keeps_images, bool can_forget_parts)
        : resource(memory)
        , told(std::move(observer))
        , server(std::move(made))
        , images(keeps_images)
        , forgets_parts(can_forget_parts)
    {
    }
};

// The entries a server's own pages read (server_telemetry.cpp).
struct lantern_kept_telemetry
{
    lantern::Vector<lantern::StoredTelemetry> items;
};

// Where a callback that gives a file puts it (server.cpp): the reader is the app's.
struct lantern_file_sink
{
    std::optional<lantern::LibraryFile>* out = nullptr;
    lantern_c::Resource* resource            = nullptr;
};

// What a pairing waiting for its user shows the app's approval page.
struct lantern_waiting_pairing
{
    lantern::PendingPairing pairing;

    explicit lantern_waiting_pairing(lantern::PendingPairing&& made)
        : pairing(std::move(made))
    {
    }
};

// Where a static library is written: the app's callbacks.
struct lantern_static_sink final : lantern::StaticSink, CallbackHolder<lantern_static_sink_callbacks>
{
    using CallbackHolder::CallbackHolder;
    [[nodiscard]] lantern::Result<std::optional<lantern::String>> read_handshake(
        const lantern::Allocator& allocator) override;
    [[nodiscard]] lantern::Result<bool> has_tree() override;
    [[nodiscard]] lantern::Result<void> remove_tree() override;
    [[nodiscard]] lantern::Result<void> begin(std::string_view path) override;
    [[nodiscard]] lantern::Result<void> append(std::span<const std::byte> bytes) override;
    [[nodiscard]] lantern::Result<void> end(bool keep) override;
};

// What a message holds beyond its text, as an app writes it (rich_messages.cpp).
struct lantern_message_content
{
    lantern::String display;
    lantern::Vector<lantern::MessageBlock> rich;
    lantern::String text; // the plain text of `rich`
    std::optional<lantern::Digest> image;
    lantern::Vector<lantern::MessageAction> actions;

    explicit lantern_message_content(const lantern::Allocator& allocator)
        : display(allocator)
        , rich(allocator)
        , text(allocator)
        , actions(allocator)
    {
    }
};

// What a user agreed to, a plan and a document an app fills (§ 5.10, telemetry.cpp).
struct lantern_telemetry_agreement
{
    lantern::TelemetryAgreement agreed;
};

struct lantern_telemetry_plan
{
    lantern::TelemetryPlan plan;
};

struct lantern_telemetry_draft
{
    lantern::Telemetry document;
};

namespace lantern_c
{
// The app's line for a server's files; null for none.
[[nodiscard]] lantern::FileLine* line_of(lantern_file_line* line) noexcept;
// What a server asks of its app for the permits; null for nothing.
[[nodiscard]] lantern::OfflineApp* offline_app_of(lantern_offline_app* app) noexcept;
// The settings an app gave of them, each 0 the default.
[[nodiscard]] lantern::OfflineSettings offline_settings_of(const lantern_offline_settings& settings) noexcept;

[[nodiscard]] lantern::DownloadTarget target_of(const lantern_download_target& target) noexcept;
// A peer and what it says it is; `identity` null for one that cannot be identified.
[[nodiscard]] lantern::OfflineHolder* offline_holder_of(lantern_offline_holder* holder) noexcept;
[[nodiscard]] lantern::PeerEndpoint endpoint_of(
    const lantern_peer_endpoint& peer, const lantern_peer_identity* identity) noexcept;
[[nodiscard]] lantern_peer_state peer_state_of(lantern::PeerState state) noexcept;
[[nodiscard]] lantern_system_decision system_decision_of(lantern::SystemDecision decision) noexcept;
[[nodiscard]] lantern_durable_state durable_state_of(lantern::DurableState state) noexcept;
// The app a device runs, or nothing for NULL.
[[nodiscard]] std::optional<lantern::ClientApp> client_app_of(
    const lantern_client_app_input* app, const lantern::Allocator& allocator);
// The blocks and the buttons of a kept message, as the app reads them: JSON arrays, "" for none; and its
// consoles, their texts borrowed from it.
struct MessageJson
{
    using allocator_type = lantern::Allocator;

    lantern::String rich;
    lantern::String actions;
    lantern::Vector<lantern_kept_target> targets;

    MessageJson(const lantern::StoredMessage& message, const lantern::Allocator& allocator);
    MessageJson(MessageJson&& other, const lantern::Allocator& allocator)
        : rich(std::move(other.rich), allocator)
        , actions(std::move(other.actions), allocator)
        , targets(std::move(other.targets), allocator)
    {
    }
};
// A kept message as the app reads it, its texts borrowed from both.
[[nodiscard]] lantern_message_info message_info_of(
    const lantern::StoredMessage& message, const MessageJson& json) noexcept;
// An account a message was written to, as the app reads it, its texts borrowed.
[[nodiscard]] lantern_recipient_info recipient_info_of(const lantern::StoredRecipient& account) noexcept;
// The ways to be shown and the kinds of buttons, as bits; nothing for a bit that is none of them.
[[nodiscard]] std::optional<lantern::Vector<std::string_view>> names_of(
    std::uint32_t bits, std::span<const std::string_view> names, const lantern::Allocator& allocator);
[[nodiscard]] std::uint32_t bits_of(
    std::span<const std::string_view> chosen, std::span<const std::string_view> names) noexcept;
// The sections and the uses of telemetry, as bits; nothing for a bit that is none of them.
[[nodiscard]] std::uint32_t bits_of(lantern::TelemetrySections sections) noexcept;
[[nodiscard]] std::uint32_t bits_of(lantern::TelemetryUses uses) noexcept;
[[nodiscard]] std::optional<lantern::TelemetrySections> sections_of(std::uint32_t bits) noexcept;
[[nodiscard]] std::optional<lantern::TelemetryUses> uses_of(std::uint32_t bits) noexcept;
// The services of § 5.12, as bits of LANTERN_SERVICE_*, the same way.
[[nodiscard]] std::uint32_t bits_of(lantern::Services services) noexcept;
[[nodiscard]] std::optional<lantern::Services> services_of(std::uint32_t bits) noexcept;
// The lists of games, as bits, the same way.
[[nodiscard]] std::uint32_t bits_of(lantern::Rankings rankings) noexcept;
[[nodiscard]] std::optional<lantern::Rankings> rankings_of(std::uint32_t bits) noexcept;
// The settings an app gave, each 0 the default; Category::usage for a bit that is none, or a missing array.
[[nodiscard]] lantern::Result<lantern::TelemetrySettings> telemetry_settings_of(
    const lantern_telemetry_settings& settings);
// Puts in `settings` what the server asks for (NULL: nothing); false for a bit that is none.
[[nodiscard]] bool take_asks(
    lantern::TelemetrySettings& settings, const lantern_telemetry_asks* asks) noexcept;
// A kept entry as the app reads it, its texts borrowed.
[[nodiscard]] lantern_telemetry_info telemetry_info_of(const lantern::StoredTelemetry& entry) noexcept;
[[nodiscard]] lantern_icon_problem icon_problem_of(lantern::IconProblem problem) noexcept;
// Texts in several languages, borrowed; false when the array, or one of its texts, is missing.
[[nodiscard]] bool localized(
    const lantern_localized_text* texts, std::size_t count, lantern::Vector<lantern::LocalizedText>& out);
// What a server or a static library says of itself, borrowed: `texts` holds its texts for as long. Nothing
// for a NULL array.
[[nodiscard]] std::optional<lantern::ServerAbout> about_of(
    const lantern_server_about& about, lantern::Vector<lantern::LocalizedText>& texts);
// The C++ Library behind a lantern_library (server.cpp).
[[nodiscard]] lantern::Library& library_of(lantern_library* library) noexcept;
} // namespace lantern_c
