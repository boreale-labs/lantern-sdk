// The durable stores (durable_stores.hpp): the memory stores with a snapshot in a BlobStore.
#include <lantern/durable_stores.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <memory_resource>
#include <tuple>
#include <utility>

#include <lantern/encoding.hpp>
#include <lantern/hkdf.hpp>

#include "persist_internal.hpp"

namespace lantern
{

namespace
{

using detail::ExtrasMap;

// The shape of a document read: Category::storage with what is wrong.
Error malformed(std::string_view what)
{
    String text("durable state: ");
    text.append(what);
    return Error::make(Category::storage, text);
}

const json::Value* field(const json::Value& object, std::string_view key) noexcept
{
    return object.is_object() ? object.find(key) : nullptr;
}

// A string member; `required` makes its absence an error.
Result<String> text_of(
    const json::Value& object, std::string_view key, bool required, const Allocator& allocator)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
    {
        if (required)
            return std::unexpected(malformed(key));
        return String(allocator);
    }
    if (!value->is_string())
        return std::unexpected(malformed(key));
    return String(value->text(), allocator);
}

Result<std::int64_t> integer_of(const json::Value& object, std::string_view key, std::int64_t fallback)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return fallback;
    const auto number = value->is_number() ? value->to_i64() : std::nullopt;
    if (!number)
        return std::unexpected(malformed(key));
    return *number;
}

Result<std::optional<std::int64_t>> optional_integer_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return std::optional<std::int64_t> {};
    const auto number = value->is_number() ? value->to_i64() : std::nullopt;
    if (!number)
        return std::unexpected(malformed(key));
    return number;
}

Result<bool> flag_of(const json::Value& object, std::string_view key, bool fallback)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return fallback;
    if (value->kind() != json::Kind::boolean)
        return std::unexpected(malformed(key));
    return value->boolean();
}

Result<Vector<String>> strings_of(const json::Value& object, std::string_view key, const Allocator& allocator)
{
    Vector<String> out(allocator);
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return out;
    if (!value->is_array())
        return std::unexpected(malformed(key));
    for (const json::Value& item : value->items())
    {
        if (!item.is_string())
            return std::unexpected(malformed(key));
        out.emplace_back(item.text());
    }
    return out;
}

void write_strings(json::Writer& w, std::string_view key, const Vector<String>& values)
{
    w.key(key);
    w.begin_array();
    for (const String& value : values)
        w.string(value);
    w.end_array();
}

constexpr std::array<std::string_view, 4> cap_keys { "age", "system", "rating", "unrated" };

Result<std::optional<RatingCap>> cap_of(
    const json::Value& object, std::string_view path, ExtrasMap& extras, const Allocator& allocator)
{
    const json::Value* value = field(object, "rating_cap");
    if (value == nullptr)
        return std::optional<RatingCap> {};
    if (!value->is_object())
        return std::unexpected(malformed("rating_cap"));
    RatingCap cap(allocator);
    if (const json::Value* age = value->find("age"); age != nullptr)
    {
        const auto number = age->is_number() ? age->to_u64() : std::nullopt;
        if (!number)
            return std::unexpected(malformed("rating_cap.age"));
        cap.age = number;
    }
    auto system  = text_of(*value, "system", false, allocator);
    auto rating  = text_of(*value, "rating", false, allocator);
    auto unrated = text_of(*value, "unrated", false, allocator);
    if (!system || !rating || !unrated)
        return std::unexpected(malformed("rating_cap"));
    cap.system  = std::move(*system);
    cap.rating  = std::move(*rating);
    cap.unrated = std::move(*unrated);
    extras.keep(path, *value, cap_keys);
    return std::optional<RatingCap>(std::move(cap));
}

void write_cap(json::Writer& w, const RatingCap& cap, const ExtrasMap& extras, std::string_view path)
{
    w.key("rating_cap");
    w.begin_object();
    if (cap.age)
    {
        w.key("age");
        w.number(*cap.age);
    }
    if (!cap.system.empty())
    {
        w.key("system");
        w.string(cap.system);
    }
    if (!cap.rating.empty())
    {
        w.key("rating");
        w.string(cap.rating);
    }
    if (!cap.unrated.empty())
    {
        w.key("unrated");
        w.string(cap.unrated);
    }
    extras.write(w, path);
    w.end_object();
}

String path_of(std::string_view kind, std::string_view id, const Allocator& allocator)
{
    String out(kind, allocator);
    out.push_back(':');
    out.append(id);
    return out;
}

// The root of a document read: parsed, its schema checked. `DurableState::newer` for a later version's.
struct Opened
{
    DurableState found = DurableState::nothing;
    std::optional<json::Document> document;
};

Result<Opened> open_blob(
    BlobStore& blobs, std::string_view name, std::string_view what, const Allocator& allocator)
{
    Opened out;
    auto held = blobs.read(name, detail::blob_limit, allocator);
    if (!held)
        return std::unexpected(held.error());
    if (!*held)
        return out;
    auto document = detail::parse_blob(**held, what);
    if (!document)
        return std::unexpected(document.error());
    switch (detail::check_schema(document->root()))
    {
        case detail::SchemaCheck::bad:
            return std::unexpected(malformed(what));
        case detail::SchemaCheck::newer:
            out.found = DurableState::newer;
            return out;
        case detail::SchemaCheck::current:
            break;
    }
    out.found = DurableState::loaded;
    out.document.emplace(std::move(*document));
    return out;
}

constexpr std::array<std::string_view, 5> account_keys { "name", "scopes", "frozen", "created",
    "suspension" };
constexpr std::array<std::string_view, 4> suspension_keys { "reason", "language", "until", "messages" };
constexpr std::array<std::string_view, 12> device_keys { "id", "user", "name", "scopes", "key", "created",
    "expires", "rating_cap", "invitation", "app", "last_used", "token_hash" };
constexpr std::array<std::string_view, 2> app_keys { "name", "version" };
constexpr std::array<std::string_view, 10> invitation_keys { "id", "code", "user", "scopes", "expires",
    "devices", "used", "rating_cap", "note", "created" };
constexpr std::array<std::string_view, 4> accounts_root { "schema", "accounts", "devices", "invitations" };
constexpr std::array<std::string_view, 2> requests_root { "schema", "requests" };
constexpr std::array<std::string_view, 9> request_keys { "id", "user", "platform", "title_id", "name",
    "status", "created", "updated", "reason" };

Result<void> refuse_newer(DurableState found)
{
    if (found == DurableState::newer)
        return fail(Category::storage, "durable state written by a later version is never written over");
    return {};
}

} // namespace

// The accounts.

DurableAccountStore::DurableAccountStore(
    BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings)
    : MemoryAccountStore(allocator, max_pairings)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableAccountStore::~DurableAccountStore() = default;

Result<std::unique_ptr<DurableAccountStore>> DurableAccountStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableAccountStore> store(new DurableAccountStore(blobs, name, allocator, max_pairings));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableAccountStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the accounts", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, accounts_root);

    const std::scoped_lock lock(mutex_);
    if (const json::Value* list = root.find("accounts"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("accounts"));
        for (const json::Value& item : list->items())
        {
            StoredAccount account(allocator_);
            auto name   = text_of(item, "name", true, allocator_);
            auto scopes = strings_of(item, "scopes", allocator_);
            auto frozen = flag_of(item, "frozen", false);
            auto made   = integer_of(item, "created", 0);
            if (!name || !scopes || !frozen || !made || !is_account_name(*name))
                return std::unexpected(malformed("an account"));
            account.name      = std::move(*name);
            account.scopes    = std::move(*scopes);
            account.frozen    = *frozen;
            account.created   = *made;
            const String path = path_of("account", account.name, allocator_);
            // With a frozen account alone: an older version that lifted one left it behind
            if (const json::Value* held = item.find("suspension"); held != nullptr && account.frozen)
            {
                auto reason   = text_of(*held, "reason", false, allocator_);
                auto language = text_of(*held, "language", false, allocator_);
                auto until    = optional_integer_of(*held, "until");
                auto messages = flag_of(*held, "messages", true);
                if (!held->is_object() || !reason || !language || !until || !messages)
                    return std::unexpected(malformed("an account's suspension"));
                account.suspension.emplace(allocator_);
                account.suspension->reason   = std::move(*reason);
                account.suspension->language = std::move(*language);
                account.suspension->until    = *until;
                account.suspension->messages = *messages;
                extras_->keep(path + "/suspension", *held, suspension_keys);
            }
            extras_->keep(path, item, account_keys);
            accounts_.push_back(std::move(account));
        }
    }
    if (const json::Value* list = root.find("devices"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("devices"));
        for (const json::Value& item : list->items())
        {
            PairedDevice device(allocator_);
            auto id         = text_of(item, "id", true, allocator_);
            auto user       = text_of(item, "user", true, allocator_);
            auto name       = text_of(item, "name", false, allocator_);
            auto scopes     = strings_of(item, "scopes", allocator_);
            auto made       = integer_of(item, "created", 0);
            auto expires    = optional_integer_of(item, "expires");
            auto invitation = text_of(item, "invitation", false, allocator_);
            auto last_used  = optional_integer_of(item, "last_used");
            if (!id || !user || !name || !scopes || !made || !expires || !invitation || !last_used)
                return std::unexpected(malformed("a device"));
            device.id         = std::move(*id);
            device.user       = std::move(*user);
            device.name       = std::move(*name);
            device.scopes     = std::move(*scopes);
            device.created    = *made;
            device.expires    = *expires;
            device.invitation = std::move(*invitation);
            device.last_used  = *last_used;
            const String path = path_of("device", device.id, allocator_);
            auto cap          = cap_of(item, path + "/cap", *extras_, allocator_);
            if (!cap)
                return std::unexpected(cap.error());
            device.rating_cap = std::move(*cap);
            if (const json::Value* app = item.find("app"); app != nullptr)
            {
                auto app_name = text_of(*app, "name", true, allocator_);
                auto version  = text_of(*app, "version", true, allocator_);
                if (!app_name || !version)
                    return std::unexpected(malformed("a device's app"));
                device.app.emplace(allocator_);
                device.app->name    = std::move(*app_name);
                device.app->version = std::move(*version);
                extras_->keep(path + "/app", *app, app_keys);
            }
            if (const json::Value* key = item.find("key"); key != nullptr)
            {
                PublicKey bytes {};
                if (!key->is_string() || !detail::hex_decode(key->text(), bytes))
                    return std::unexpected(malformed("a device's key"));
                device.key = bytes;
            }
            const json::Value* hash_text = item.find("token_hash");
            Digest hash {};
            if (hash_text == nullptr || !hash_text->is_string()
                || !detail::hex_decode(hash_text->text(), hash))
                return std::unexpected(malformed("a device's token hash"));
            extras_->keep(path, item, device_keys);
            devices_.push_back(StoredDevice { std::move(device), hash });
        }
    }
    if (const json::Value* list = root.find("invitations"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("invitations"));
        for (const json::Value& item : list->items())
        {
            StoredInvitation invitation(allocator_);
            auto id      = text_of(item, "id", true, allocator_);
            auto code    = text_of(item, "code", true, allocator_);
            auto user    = text_of(item, "user", true, allocator_);
            auto scopes  = strings_of(item, "scopes", allocator_);
            auto expires = integer_of(item, "expires", 0);
            auto note    = text_of(item, "note", false, allocator_);
            auto made    = integer_of(item, "created", 0);
            auto devices = integer_of(item, "devices", 1);
            auto used    = integer_of(item, "used", 0);
            if (!id || !code || !user || !scopes || !expires || !note || !made || !devices || !used
                || *devices < 0 || *used < 0
                || std::cmp_greater(*devices, std::numeric_limits<std::uint32_t>::max())
                || std::cmp_greater(*used, std::numeric_limits<std::uint32_t>::max()))
                return std::unexpected(malformed("an invitation"));
            invitation.id      = std::move(*id);
            invitation.code    = std::move(*code);
            invitation.user    = std::move(*user);
            invitation.scopes  = std::move(*scopes);
            invitation.expires = *expires;
            invitation.note    = std::move(*note);
            invitation.created = *made;
            invitation.devices = static_cast<std::uint32_t>(*devices);
            invitation.used    = static_cast<std::uint32_t>(*used);
            const String path  = path_of("invitation", invitation.id, allocator_);
            auto cap           = cap_of(item, path + "/cap", *extras_, allocator_);
            if (!cap)
                return std::unexpected(cap.error());
            invitation.rating_cap = std::move(*cap);
            extras_->keep(path, item, invitation_keys);
            invitations_.push_back(std::move(invitation));
        }
    }
    return {};
}

Result<void> DurableAccountStore::changed()
{
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, "");
    w.key("accounts");
    w.begin_array();
    for (const StoredAccount& account : accounts_)
    {
        w.begin_object();
        w.key("name");
        w.string(account.name);
        write_strings(w, "scopes", account.scopes);
        w.key("frozen");
        w.boolean(account.frozen);
        w.key("created");
        w.number(account.created);
        const String path = path_of("account", account.name, allocator_);
        if (account.frozen && account.suspension)
        {
            const Suspension& why = *account.suspension;
            w.key("suspension");
            w.begin_object();
            if (!why.reason.empty())
            {
                w.key("reason");
                w.string(why.reason);
            }
            if (!why.language.empty())
            {
                w.key("language");
                w.string(why.language);
            }
            if (why.until)
            {
                w.key("until");
                w.number(*why.until);
            }
            if (!why.messages)
            {
                w.key("messages");
                w.boolean(false);
            }
            extras_->write(w, path + "/suspension");
            w.end_object();
        }
        extras_->write(w, path);
        w.end_object();
    }
    w.end_array();
    w.key("devices");
    w.begin_array();
    for (const StoredDevice& stored : devices_)
    {
        const PairedDevice& device = stored.device;
        const String path          = path_of("device", device.id, allocator_);
        w.begin_object();
        w.key("id");
        w.string(device.id);
        w.key("user");
        w.string(device.user);
        w.key("name");
        w.string(device.name);
        write_strings(w, "scopes", device.scopes);
        if (device.key)
        {
            String hex(allocator_);
            detail::hex_encode(*device.key, hex);
            w.key("key");
            w.string(hex);
        }
        w.key("created");
        w.number(device.created);
        if (device.expires)
        {
            w.key("expires");
            w.number(*device.expires);
        }
        if (device.rating_cap)
            write_cap(w, *device.rating_cap, *extras_, path + "/cap");
        if (!device.invitation.empty())
        {
            w.key("invitation");
            w.string(device.invitation);
        }
        if (device.app)
        {
            w.key("app");
            w.begin_object();
            w.key("name");
            w.string(device.app->name);
            w.key("version");
            w.string(device.app->version);
            extras_->write(w, path + "/app");
            w.end_object();
        }
        if (device.last_used)
        {
            w.key("last_used");
            w.number(*device.last_used);
        }
        String hash(allocator_);
        detail::hex_encode(stored.token_hash, hash);
        w.key("token_hash");
        w.string(hash);
        extras_->write(w, path);
        w.end_object();
    }
    w.end_array();
    w.key("invitations");
    w.begin_array();
    for (const StoredInvitation& invitation : invitations_)
    {
        const String path = path_of("invitation", invitation.id, allocator_);
        w.begin_object();
        w.key("id");
        w.string(invitation.id);
        w.key("code");
        w.string(invitation.code);
        w.key("user");
        w.string(invitation.user);
        write_strings(w, "scopes", invitation.scopes);
        w.key("expires");
        w.number(invitation.expires);
        w.key("devices");
        w.number(static_cast<std::uint64_t>(invitation.devices));
        w.key("used");
        w.number(static_cast<std::uint64_t>(invitation.used));
        if (invitation.rating_cap)
            write_cap(w, *invitation.rating_cap, *extras_, path + "/cap");
        if (!invitation.note.empty())
        {
            w.key("note");
            w.string(invitation.note);
        }
        w.key("created");
        w.number(invitation.created);
        extras_->write(w, path);
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    // The invitations' codes were in it
    secure_wipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(text.data()), text.size()));
    if (saved && state_ == DurableState::nothing)
        state_ = DurableState::loaded;
    return saved;
}

// The requests.

DurableRequestStore::DurableRequestStore(BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : MemoryRequestStore(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableRequestStore::~DurableRequestStore() = default;

Result<std::unique_ptr<DurableRequestStore>> DurableRequestStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableRequestStore> store(new DurableRequestStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableRequestStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the requests", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, requests_root);
    const json::Value* list = root.find("requests");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("requests"));
    const std::scoped_lock lock(mutex_);
    for (const json::Value& item : list->items())
    {
        StoredRequest request(allocator_);
        auto id       = text_of(item, "id", true, allocator_);
        auto user     = text_of(item, "user", true, allocator_);
        auto platform = text_of(item, "platform", true, allocator_);
        auto title_id = text_of(item, "title_id", true, allocator_);
        auto name     = text_of(item, "name", false, allocator_);
        auto status   = text_of(item, "status", true, allocator_);
        auto reason   = text_of(item, "reason", false, allocator_);
        auto made     = integer_of(item, "created", 0);
        auto updated  = integer_of(item, "updated", 0);
        if (!id || !user || !platform || !title_id || !name || !status || !reason || !made || !updated)
            return std::unexpected(malformed("a request"));
        request.id       = std::move(*id);
        request.user     = std::move(*user);
        request.platform = std::move(*platform);
        request.title_id = std::move(*title_id);
        request.name     = std::move(*name);
        request.status   = std::move(*status);
        request.reason   = std::move(*reason);
        request.created  = *made;
        request.updated  = *updated;
        extras_->keep(path_of("request", request.id, allocator_), item, request_keys);
        kept_.push_back(std::move(request));
    }
    return {};
}

Result<void> DurableRequestStore::changed()
{
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, "");
    w.key("requests");
    w.begin_array();
    for (const StoredRequest& request : kept_)
    {
        w.begin_object();
        w.key("id");
        w.string(request.id);
        w.key("user");
        w.string(request.user);
        w.key("platform");
        w.string(request.platform);
        w.key("title_id");
        w.string(request.title_id);
        if (!request.name.empty())
        {
            w.key("name");
            w.string(request.name);
        }
        w.key("status");
        w.string(request.status);
        w.key("created");
        w.number(request.created);
        w.key("updated");
        w.number(request.updated);
        if (!request.reason.empty())
        {
            w.key("reason");
            w.string(request.reason);
        }
        extras_->write(w, path_of("request", request.id, allocator_));
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved && state_ == DurableState::nothing)
        state_ = DurableState::loaded;
    return saved;
}

namespace
{

constexpr std::array<std::string_view, 3> activity_root { "schema", "seq", "items" };
constexpr std::array<std::string_view, 11> activity_keys { "id", "user", "kind", "time", "device",
    "device_id", "platform", "title_id", "homebrew", "name", "seq" };
constexpr std::array<std::string_view, 6> messages_root { "schema", "seq", "messages", "read", "views",
    "images" };
constexpr std::array<std::string_view, 25> message_keys { "id", "from", "by", "user", "client_id", "created",
    "body", "language", "reply_to", "subject", "level", "expires", "author", "device", "seq", "to", "hidden",
    "display", "rich", "image", "actions", "removed", "known", "targeted", "targets" };
constexpr std::array<std::string_view, 3> target_keys { "console", "homebrew", "device" };
constexpr std::array<std::string_view, 4> known_keys { "user", "seen", "choice", "answered" };
constexpr std::array<std::string_view, 7> image_keys { "sha256", "type", "width", "height", "size", "came",
    "used" };
constexpr std::size_t messages_name_limit = 31;
constexpr std::array<std::string_view, 3> subject_keys { "kind", "platform", "ident" };
constexpr std::array<std::string_view, 2> read_keys { "user", "seq" };

// The order a store gave: 0 when it is missing.
Result<std::uint64_t> seq_of(const json::Value& object)
{
    const json::Value* value = field(object, "seq");
    if (value == nullptr)
        return 0;
    const auto number = value->is_number() ? value->to_u64() : std::nullopt;
    if (!number)
        return std::unexpected(malformed("seq"));
    return *number;
}

void write_text(json::Writer& w, std::string_view key, std::string_view value)
{
    if (value.empty())
        return;
    w.key(key);
    w.string(value);
}

struct TextMember
{
    std::string_view key;
    String* into;
};

// The text members of an object, each into its String; the first `required` of them must be there.
Result<void> read_texts(const json::Value& object, std::span<const TextMember> members, std::size_t required,
    const Allocator& allocator)
{
    for (std::size_t i = 0; i < members.size(); ++i)
    {
        auto text = text_of(object, members[i].key, i < required, allocator);
        if (!text)
            return std::unexpected(text.error());
        *members[i].into = std::move(*text);
    }
    return {};
}

// A message's blocks or buttons, as their document has them: written again as they were read when they hold
// what this version does not know.
template <class T>
Result<void> read_part(const json::Value& message, std::string_view key, Vector<T>& out,
    std::string_view path, ExtrasMap& extras, const Allocator& allocator)
{
    const json::Value* list = field(message, key);
    if (list == nullptr)
        return {};
    String raw(allocator);
    json::Writer given(raw);
    given.value(*list);
    const DecodeOptions options { detail::file_limits(), allocator.resource() };
    // No text of a part is longer than what the part is written in
    Vector<char> scratch(raw.size() + 1, allocator);
    BindContext c(raw, options, scratch);
    if (!c.array(out, SIZE_MAX, key, [&](T& item) { return bind(c, item); }))
        return std::unexpected(malformed(key));
    String known(allocator);
    json::Writer w(known);
    w.begin_array();
    for (const T& item : out)
        write(w, item);
    w.end_array();
    if (known != raw)
        extras.keep_raw(path, key, raw);
    return {};
}

template <class T>
void write_part(json::Writer& w, std::string_view key, const Vector<T>& items, std::string_view path,
    const ExtrasMap& extras)
{
    if (extras.has(path))
    {
        extras.write(w, path);
        return;
    }
    if (items.empty())
        return;
    w.key(key);
    w.begin_array();
    for (const T& item : items)
        write(w, item);
    w.end_array();
}

String hex_of(const Digest& sha256, const Allocator& allocator)
{
    String out(allocator);
    detail::hex_encode(sha256, out);
    return out;
}

} // namespace

// The activity.

DurableActivityStore::DurableActivityStore(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : MemoryActivityStore(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableActivityStore::~DurableActivityStore() = default;

Result<std::unique_ptr<DurableActivityStore>> DurableActivityStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableActivityStore> store(new DurableActivityStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableActivityStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the activity", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    blob_state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, activity_root);
    const std::scoped_lock lock(mutex_);
    auto last = seq_of(root);
    if (!last)
        return std::unexpected(last.error());
    seq_                    = *last;
    const json::Value* list = root.find("items");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("items"));
    for (const json::Value& item : list->items())
    {
        StoredActivity kept(allocator_);
        const std::array<TextMember, 9> texts { { { "id", &kept.id }, { "user", &kept.user },
            { "kind", &kept.kind }, { "device", &kept.device }, { "device_id", &kept.device_id },
            { "platform", &kept.platform }, { "title_id", &kept.title_id }, { "homebrew", &kept.homebrew },
            { "name", &kept.name } } };
        auto read = read_texts(item, texts, 5, allocator_);
        auto time = integer_of(item, "time", 0);
        auto seq  = seq_of(item);
        if (!read || !time || !seq)
            return std::unexpected(malformed("an item of activity"));
        kept.time = *time;
        kept.seq  = *seq;
        seq_      = std::max(seq_, kept.seq);
        extras_->keep(path_of("item", kept.id, allocator_), item, activity_keys);
        kept_.push_back(std::move(kept));
    }
    return {};
}

Result<void> DurableActivityStore::changed()
{
    if (auto newer = refuse_newer(blob_state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("seq");
    w.number(seq_);
    extras_->write(w, "");
    w.key("items");
    w.begin_array();
    for (const StoredActivity& item : kept_)
    {
        w.begin_object();
        w.key("id");
        w.string(item.id);
        w.key("user");
        w.string(item.user);
        w.key("kind");
        w.string(item.kind);
        w.key("time");
        w.number(item.time);
        w.key("device");
        w.string(item.device);
        w.key("device_id");
        w.string(item.device_id);
        write_text(w, "platform", item.platform);
        write_text(w, "title_id", item.title_id);
        write_text(w, "homebrew", item.homebrew);
        write_text(w, "name", item.name);
        w.key("seq");
        w.number(item.seq);
        extras_->write(w, path_of("item", item.id, allocator_));
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved && blob_state_ == DurableState::nothing)
        blob_state_ = DurableState::loaded;
    return saved;
}

// The messages.

namespace
{

// Where what is not known of a message's console is kept.
String target_path(const String& message, const StoredTarget& target)
{
    return message + "/targets:" + target.console + "/" + target.homebrew;
}

} // namespace

DurableMessageStore::DurableMessageStore(BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : MemoryMessageStore(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableMessageStore::~DurableMessageStore() = default;

Result<std::unique_ptr<DurableMessageStore>> DurableMessageStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableMessageStore> store(new DurableMessageStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableMessageStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the messages", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    blob_state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, messages_root);
    const std::scoped_lock lock(mutex_);
    auto last = seq_of(root);
    if (!last)
        return std::unexpected(last.error());
    state_.seq = *last;
    if (const json::Value* list = root.find("messages"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("messages"));
        for (const json::Value& item : list->items())
        {
            if (auto loaded = load_message(item); !loaded)
                return loaded;
        }
    }
    if (const json::Value* list = root.find("read"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("read"));
        for (const json::Value& item : list->items())
        {
            auto user = text_of(item, "user", true, allocator_);
            auto seq  = seq_of(item);
            if (!user || !seq)
                return std::unexpected(malformed("what an account read"));
            extras_->keep(path_of("read", *user, allocator_), item, read_keys);
            state_.seq = std::max(state_.seq, *seq);
            state_.read.push_back(ReadMark { std::move(*user), *seq });
        }
    }
    auto views = strings_of(root, "views", allocator_);
    if (!views)
        return std::unexpected(views.error());
    state_.views = std::move(*views);
    return load_images(root);
}

Result<void> DurableMessageStore::load_message(const json::Value& item)
{
    Kept kept(allocator_);
    StoredMessage& message = kept.message;
    String from(allocator_);
    String image(allocator_);
    const std::array<TextMember, 13> texts { { { "id", &message.id }, { "from", &from },
        { "client_id", &message.client_id }, { "body", &message.body }, { "by", &message.by },
        { "user", &message.user }, { "language", &message.language }, { "reply_to", &message.reply_to },
        { "level", &message.level }, { "author", &message.author }, { "device", &message.device },
        { "display", &message.display }, { "image", &image } } };
    auto read    = read_texts(item, texts, 4, allocator_);
    auto created = integer_of(item, "created", 0);
    auto expires = optional_integer_of(item, "expires");
    auto seq     = seq_of(item);
    auto to      = strings_of(item, "to", allocator_);
    auto hidden  = flag_of(item, "hidden", false);
    auto removed = strings_of(item, "removed", allocator_);
    if (!read || !created || !expires || !seq || !to || !hidden || !removed
        || (from != "server" && from != "account")
        || (!image.empty() && !detail::hex_decode(image, message.image.emplace())))
        return std::unexpected(malformed("a message"));
    message.from_server = from == "server";
    message.created     = *created;
    message.expires     = *expires;
    message.seq         = *seq;
    kept.to             = std::move(*to);
    kept.hidden         = *hidden;
    kept.removed        = std::move(*removed);
    state_.seq          = std::max(state_.seq, message.seq);
    const String path   = path_of("message", message.id, allocator_);
    if (const json::Value* about = item.find("subject"); about != nullptr)
    {
        StoredSubject& subject = message.subject.emplace(allocator_);
        const std::array<TextMember, 3> parts { { { "kind", &subject.kind },
            { "platform", &subject.platform }, { "ident", &subject.ident } } };
        if (!read_texts(*about, parts, 3, allocator_))
            return std::unexpected(malformed("a message's subject"));
        extras_->keep(path + "/subject", *about, subject_keys);
    }
    if (auto rich = read_part(item, "rich", message.rich, path + "/rich", *extras_, allocator_); !rich)
        return rich;
    if (auto actions = read_part(item, "actions", message.actions, path + "/actions", *extras_, allocator_);
        !actions)
        return actions;
    if (const json::Value* list = item.find("known"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("a message's accounts"));
        for (const json::Value& entry : list->items())
        {
            StoredRecipient& account = kept.known.emplace_back();
            const std::array<TextMember, 2> names { { { "user", &account.user },
                { "choice", &account.choice } } };
            auto named    = read_texts(entry, names, 1, allocator_);
            auto seen     = optional_integer_of(entry, "seen");
            auto answered = integer_of(entry, "answered", 0);
            if (!named || !seen || !answered)
                return std::unexpected(malformed("a message's accounts"));
            account.seen     = *seen;
            account.answered = *answered;
            extras_->keep(path + "/known:" + account.user, entry, known_keys);
        }
    }
    auto targeted = flag_of(item, "targeted", false);
    if (!targeted)
        return std::unexpected(malformed("a message's consoles"));
    message.targeted = *targeted;
    if (const json::Value* list = item.find("targets"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("a message's consoles"));
        for (const json::Value& entry : list->items())
        {
            StoredTarget& target = message.targets.emplace_back();
            const std::array<TextMember, 3> parts { { { "console", &target.console },
                { "homebrew", &target.homebrew }, { "device", &target.device } } };
            if (!read_texts(entry, parts, 3, allocator_))
                return std::unexpected(malformed("a message's consoles"));
            extras_->keep(target_path(path, target), entry, target_keys);
        }
    }
    extras_->keep(path, item, message_keys);
    state_.messages.push_back(std::move(kept));
    return {};
}

Result<void> DurableMessageStore::load_images(const json::Value& root)
{
    const json::Value* list = root.find("images");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("images"));
    for (const json::Value& item : list->items())
    {
        KeptImage& kept = state_.images.emplace_back();
        String sha256(allocator_);
        const std::array<TextMember, 2> texts { { { "sha256", &sha256 }, { "type", &kept.image.type } } };
        auto read   = read_texts(item, texts, 2, allocator_);
        auto width  = integer_of(item, "width", 0);
        auto height = integer_of(item, "height", 0);
        auto size   = integer_of(item, "size", 0);
        auto came   = integer_of(item, "came", 0);
        auto used   = flag_of(item, "used", false);
        if (!read || !width || !height || !size || !came || !used || *width < 1 || *height < 1 || *size < 1
            || !detail::hex_decode(sha256, kept.image.sha256))
            return std::unexpected(malformed("a message's image"));
        kept.image.width  = static_cast<std::uint64_t>(*width);
        kept.image.height = static_cast<std::uint64_t>(*height);
        kept.image.size   = static_cast<std::uint64_t>(*size);
        kept.came         = *came;
        kept.used         = *used;
        extras_->keep(path_of("image", sha256, allocator_), item, image_keys);
    }
    return {};
}

bool DurableMessageStore::keeps_parts() const noexcept
{
    return name_.size() <= messages_name_limit;
}

String DurableMessageStore::blob_of(const Digest& sha256) const
{
    String out(name_, allocator_);
    out.push_back('.');
    detail::hex_encode(sha256, out);
    return out;
}

// The bytes first: an image the messages' blob names has its own.
Result<void> DurableMessageStore::keep_bytes(const Digest& sha256, std::span<const std::byte> data)
{
    if (auto newer = refuse_newer(blob_state_); !newer)
        return newer;
    return blobs_->write(
        blob_of(sha256), std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
}

Result<std::optional<Vector<std::byte>>> DurableMessageStore::bytes_of(
    const Digest& sha256, const Allocator& allocator)
{
    const auto held = blobs_->read(blob_of(sha256), message_image_limit, allocator);
    if (!held)
        return std::unexpected(held.error());
    if (!*held)
        return std::optional<Vector<std::byte>> {};
    const auto bytes = std::as_bytes(std::span(**held));
    return std::optional<Vector<std::byte>>(std::in_place, bytes.begin(), bytes.end(), allocator);
}

void DurableMessageStore::drop_bytes(const Digest& sha256) noexcept
{
    // Bytes that could not be erased are named by nothing: the same image sent again takes their place
    if (!blobs_->remove(blob_of(sha256)))
        return;
}

void DurableMessageStore::write_kept(json::Writer& w, const Kept& kept) const
{
    const StoredMessage& message = kept.message;
    const String path            = path_of("message", message.id, allocator_);
    w.begin_object();
    w.key("id");
    w.string(message.id);
    w.key("from");
    w.string(message.from_server ? "server" : "account");
    write_text(w, "by", message.by);
    write_text(w, "user", message.user);
    w.key("client_id");
    w.string(message.client_id);
    w.key("created");
    w.number(message.created);
    w.key("body");
    w.string(message.body);
    write_text(w, "language", message.language);
    write_text(w, "reply_to", message.reply_to);
    if (message.subject)
    {
        w.key("subject");
        w.begin_object();
        w.key("kind");
        w.string(message.subject->kind);
        w.key("platform");
        w.string(message.subject->platform);
        w.key("ident");
        w.string(message.subject->ident);
        extras_->write(w, path + "/subject");
        w.end_object();
    }
    write_text(w, "level", message.level);
    if (message.expires)
    {
        w.key("expires");
        w.number(*message.expires);
    }
    write_text(w, "author", message.author);
    write_text(w, "device", message.device);
    w.key("seq");
    w.number(message.seq);
    if (message.user.empty())
        write_strings(w, "to", kept.to);
    if (kept.hidden)
    {
        w.key("hidden");
        w.boolean(true);
    }
    write_text(w, "display", message.display);
    write_part(w, "rich", message.rich, path + "/rich", *extras_);
    if (message.image)
        write_text(w, "image", hex_of(*message.image, allocator_));
    write_part(w, "actions", message.actions, path + "/actions", *extras_);
    if (!kept.removed.empty())
        write_strings(w, "removed", kept.removed);
    if (!kept.known.empty())
    {
        w.key("known");
        w.begin_array();
        for (const StoredRecipient& account : kept.known)
        {
            w.begin_object();
            w.key("user");
            w.string(account.user);
            if (account.seen)
            {
                w.key("seen");
                w.number(*account.seen);
            }
            if (!account.choice.empty())
            {
                w.key("choice");
                w.string(account.choice);
                w.key("answered");
                w.number(account.answered);
            }
            extras_->write(w, path + "/known:" + account.user);
            w.end_object();
        }
        w.end_array();
    }
    if (message.targeted)
    {
        w.key("targeted");
        w.boolean(true);
    }
    if (!message.targets.empty())
    {
        w.key("targets");
        w.begin_array();
        for (const StoredTarget& target : message.targets)
        {
            w.begin_object();
            w.key("console");
            w.string(target.console);
            w.key("homebrew");
            w.string(target.homebrew);
            w.key("device");
            w.string(target.device);
            extras_->write(w, target_path(path, target));
            w.end_object();
        }
        w.end_array();
    }
    extras_->write(w, path);
    w.end_object();
}

Result<void> DurableMessageStore::changed()
{
    if (auto newer = refuse_newer(blob_state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("seq");
    w.number(state_.seq);
    extras_->write(w, "");
    w.key("messages");
    w.begin_array();
    for (const Kept& kept : state_.messages)
        write_kept(w, kept);
    w.end_array();
    w.key("read");
    w.begin_array();
    for (const ReadMark& mark : state_.read)
    {
        w.begin_object();
        w.key("user");
        w.string(mark.user);
        w.key("seq");
        w.number(mark.seq);
        extras_->write(w, path_of("read", mark.user, allocator_));
        w.end_object();
    }
    w.end_array();
    if (!state_.views.empty())
        write_strings(w, "views", state_.views);
    if (!state_.images.empty())
    {
        w.key("images");
        w.begin_array();
        for (const KeptImage& kept : state_.images)
        {
            const String sha256 = hex_of(kept.image.sha256, allocator_);
            w.begin_object();
            w.key("sha256");
            w.string(sha256);
            w.key("type");
            w.string(kept.image.type);
            w.key("width");
            w.number(kept.image.width);
            w.key("height");
            w.number(kept.image.height);
            w.key("size");
            w.number(kept.image.size);
            w.key("came");
            w.number(kept.came);
            w.key("used");
            w.boolean(kept.used);
            extras_->write(w, path_of("image", sha256, allocator_));
            w.end_object();
        }
        w.end_array();
    }
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved && blob_state_ == DurableState::nothing)
        blob_state_ = DurableState::loaded;
    return saved;
}

// The apps' own backups.

namespace
{

constexpr std::array<std::string_view, 3> backups_root { "schema", "seq", "backups" };
constexpr std::array<std::string_view, 13> backup_keys { "user", "seq", "platform", "homebrew", "backup_id",
    "created", "size", "sha256", "device", "device_id", "encryption", "parts", "app_version" };
constexpr std::array<std::string_view, 2> encryption_keys { "scheme", "key_id" };
constexpr std::size_t backups_name_limit = 24;

// A blob's bytes, as they were read.
class StringReader final : public FileReader
{
  public:
    explicit StringReader(String bytes)
        : bytes_(std::move(bytes))
    {
    }

    [[nodiscard]] Result<std::size_t> read(std::uint64_t offset, std::span<std::byte> buffer) override
    {
        if (offset >= bytes_.size())
            return 0;
        const auto left = std::as_bytes(std::span(bytes_.data(), bytes_.size()))
                              .subspan(static_cast<std::size_t>(offset));
        const std::size_t take = std::min(left.size(), buffer.size());
        std::ranges::copy(left.first(take), buffer.begin());
        return take;
    }

  private:
    String bytes_;
};

} // namespace

DurableAppBackupStore::DurableAppBackupStore(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : allocator_(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , kept_(allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableAppBackupStore::~DurableAppBackupStore() = default;

Result<std::unique_ptr<DurableAppBackupStore>> DurableAppBackupStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name) || name.size() > backups_name_limit)
        return fail(Category::usage, "not a blob's name, or one of more than 24 bytes");
    std::unique_ptr<DurableAppBackupStore> store(new DurableAppBackupStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

String DurableAppBackupStore::blob_of(std::string_view backup_id) const
{
    String out(name_, allocator_);
    out.push_back('.');
    out.append(backup_id);
    return out;
}

Result<void> DurableAppBackupStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the apps' backups", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, backups_root);
    const std::scoped_lock lock(mutex_);
    auto last = seq_of(root);
    if (!last)
        return std::unexpected(last.error());
    seq_                    = *last;
    const json::Value* list = root.find("backups");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("backups"));
    for (const json::Value& item : list->items())
    {
        Kept kept { String(allocator_), StoredAppBackup(allocator_) };
        AppBackup& entry = kept.backup.entry;
        String sha256(allocator_);
        const std::array<TextMember, 8> texts { { { "user", &kept.user }, { "platform", &entry.platform },
            { "homebrew", &entry.homebrew }, { "backup_id", &entry.backup_id }, { "created", &entry.created },
            { "device_id", &entry.device_id }, { "sha256", &sha256 }, { "device", &entry.device } } };
        const std::array<TextMember, 2> sealing { { { "scheme", &entry.encryption.scheme },
            { "key_id", &entry.encryption.key_id } } };
        auto read                     = read_texts(item, texts, texts.size(), allocator_);
        auto size                     = integer_of(item, "size", -1);
        auto seq                      = seq_of(item);
        const json::Value* encryption = field(item, "encryption");
        if (!read || !size || *size < 0 || !seq || encryption == nullptr
            || !read_texts(*encryption, sealing, sealing.size(), allocator_)
            || !detail::hex_decode(sha256, entry.sha256) || !is_blob_name(blob_of(entry.backup_id)))
            return std::unexpected(malformed("an app's backup"));
        auto parts   = strings_of(item, "parts", allocator_);
        auto version = text_of(item, "app_version", false, allocator_);
        if (!parts || !version)
            return std::unexpected(malformed("an app's backup"));
        entry.parts       = std::move(*parts);
        entry.app_version = std::move(*version);
        entry.size        = static_cast<std::uint64_t>(*size);
        kept.backup.seq   = *seq;
        seq_              = std::max(seq_, *seq);
        String path       = path_of("backup", entry.backup_id, allocator_);
        extras_->keep(path, item, backup_keys);
        path.append("/encryption");
        extras_->keep(path, *encryption, encryption_keys);
        kept_.push_back(std::move(kept));
    }
    return {};
}

Result<void> DurableAppBackupStore::save()
{
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("seq");
    w.number(seq_);
    extras_->write(w, "");
    w.key("backups");
    w.begin_array();
    for (const auto& [user, backup] : kept_)
    {
        const AppBackup& entry = backup.entry;
        String sha256(allocator_);
        detail::hex_encode(entry.sha256, sha256);
        String path = path_of("backup", entry.backup_id, allocator_);
        w.begin_object();
        w.key("user");
        w.string(user);
        w.key("seq");
        w.number(backup.seq);
        w.key("platform");
        w.string(entry.platform);
        w.key("homebrew");
        w.string(entry.homebrew);
        w.key("backup_id");
        w.string(entry.backup_id);
        w.key("created");
        w.string(entry.created);
        w.key("size");
        w.number(entry.size);
        w.key("sha256");
        w.string(sha256);
        w.key("device");
        w.string(entry.device);
        w.key("device_id");
        w.string(entry.device_id);
        if (!entry.parts.empty())
            write_strings(w, "parts", entry.parts);
        if (!entry.app_version.empty())
        {
            w.key("app_version");
            w.string(entry.app_version);
        }
        extras_->write(w, path);
        w.key("encryption");
        w.begin_object();
        w.key("scheme");
        w.string(entry.encryption.scheme);
        w.key("key_id");
        w.string(entry.encryption.key_id);
        path.append("/encryption");
        extras_->write(w, path);
        w.end_object();
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved)
        state_ = DurableState::loaded;
    return saved;
}

Result<Vector<StoredAppBackup>> DurableAppBackupStore::backups(
    std::string_view user, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredAppBackup> out(allocator);
    for (const Kept& item : kept_)
    {
        if (item.user == user)
            out.emplace_back(item.backup);
    }
    return out;
}

Result<std::optional<LibraryFile>> DurableAppBackupStore::archive(
    std::string_view user, std::string_view backup_id, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto found = std::ranges::find_if(kept_,
        [&](const Kept& item) { return item.user == user && item.backup.entry.backup_id == backup_id; });
    if (found == kept_.end())
        return std::optional<LibraryFile> {};
    const AppBackup& entry = found->backup.entry;
    auto bytes             = blobs_->read(blob_of(backup_id), detail::blob_limit, allocator);
    if (!bytes)
        return std::unexpected(bytes.error());
    if (!*bytes)
        return std::optional<LibraryFile> {};
    if ((*bytes)->size() != entry.size)
        return fail(Category::storage, "an app's backup is not of the size it was kept with");
    LibraryFile file(allocator);
    file.size   = entry.size;
    file.sha256 = entry.sha256;
    file.reader = std::allocate_shared<StringReader>(
        std::pmr::polymorphic_allocator<StringReader>(allocator), std::move(**bytes));
    return std::optional<LibraryFile>(std::move(file));
}

Result<void> DurableAppBackupStore::keep(
    std::string_view user, const AppBackup& entry, std::span<const std::byte> bytes)
{
    const std::scoped_lock lock(mutex_);
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    // The bytes first: a crash between the two leaves bytes no list names, never an entry without its bytes
    const String blob = blob_of(entry.backup_id);
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (auto written = detail::write_blob(*blobs_, blob, text); !written)
        return written;
    Kept kept { String(user, allocator_), StoredAppBackup(allocator_) };
    kept.backup.seq   = ++seq_;
    kept.backup.entry = AppBackup(entry, allocator_);
    kept_.push_back(std::move(kept));
    if (auto saved = save(); !saved)
    {
        kept_.pop_back(); // what is not saved is not kept
        std::ignore = blobs_->remove(blob);
        return saved;
    }
    return {};
}

Result<void> DurableAppBackupStore::drop(std::string_view user, std::span<const std::string_view> backup_ids)
{
    return erase(user, backup_ids);
}

Result<void> DurableAppBackupStore::forget(std::string_view user)
{
    return erase(user, std::nullopt);
}

Result<void> DurableAppBackupStore::forget_parts()
{
    const std::scoped_lock lock(mutex_);
    if (state_ == DurableState::newer) // never written over
        return {};
    for (auto& [user, backup] : kept_)
    {
        AppBackup& entry = backup.entry;
        if (entry.parts.empty() && entry.app_version.empty())
            continue;
        entry.parts.clear();
        entry.app_version.clear();
        parts_unsaved_ = true;
    }
    if (!parts_unsaved_)
        return {};
    if (auto saved = save(); !saved)
        return saved;
    parts_unsaved_ = false;
    return {};
}

Result<void> DurableAppBackupStore::erase(
    std::string_view user, std::optional<std::span<const std::string_view>> backup_ids)
{
    const std::scoped_lock lock(mutex_);
    // Said even when nothing is listed: what a later version kept of this account is still there
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    // The bytes first: a crash between the two leaves an entry to erase again, never bytes. What could not be
    // erased stays listed, and the call fails once the rest is gone.
    Result<void> outcome;
    const std::size_t erased = std::erase_if(kept_,
        [&](const Kept& item)
        {
            const std::string_view id = item.backup.entry.backup_id;
            if (item.user != user || (backup_ids && std::ranges::find(*backup_ids, id) == backup_ids->end()))
                return false;
            if (auto removed = blobs_->remove(blob_of(id)); !removed)
            {
                outcome = std::unexpected(removed.error());
                return false;
            }
            extras_->forget(path_of("backup", id, allocator_));
            return true;
        });
    if (erased != 0)
    {
        if (auto saved = save(); !saved)
            return saved;
    }
    return outcome;
}

// The telemetry.
//
// The list names every entry before its blob is written, and says that an agreement ended before the blob
// goes: a crash leaves a name without a blob, which is no entry, or a blob that the list says is over, which
// load() erases. Never a document that nothing names.

namespace
{

constexpr std::array<std::string_view, 4> telemetry_root { "schema", "seq", "entries", "rankings" };
constexpr std::array<std::string_view, 4> telemetry_list_keys { "user", "console", "homebrew", "ended" };
constexpr std::array<std::string_view, 20> telemetry_keys { "schema", "user", "console", "homebrew",
    "platform", "consent", "received", "device", "device_id", "uses", "rankings_accounts", "sections",
    "refused", "stopped", "size", "since", "history_days", "seq", "document", "history" };
constexpr std::array<std::string_view, 2> telemetry_history_keys { "changes", "play" };
constexpr std::size_t telemetry_name_limit = 31;

// The words of a list that this version knows; those of a later one are left out: it makes no such use.
Result<void> read_words(const json::Value& object, std::string_view key, TelemetryUses* uses,
    TelemetrySections* sections, const Allocator& allocator)
{
    const auto words = strings_of(object, key, allocator);
    if (!words)
        return std::unexpected(words.error());
    for (const String& word : *words)
    {
        if (const auto use = find_telemetry_use(word); use && uses != nullptr)
            uses->insert(*use);
        if (const auto section = find_telemetry_section(word); section && sections != nullptr)
            sections->insert(*section);
    }
    return {};
}

void write_words(json::Writer& w, std::string_view key, TelemetryUses uses, TelemetrySections sections)
{
    w.key(key);
    w.begin_array();
    for (const TelemetryUse use : telemetry_uses)
    {
        if (uses.contains(use))
            w.string(telemetry_word(use));
    }
    for (const TelemetrySection section : telemetry_sections)
    {
        if (sections.contains(section))
            w.string(telemetry_word(section));
    }
    w.end_array();
}

} // namespace

DurableTelemetryStore::DurableTelemetryStore(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : allocator_(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , kept_(allocator)
    , rankings_(allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableTelemetryStore::~DurableTelemetryStore() = default;

Result<std::unique_ptr<DurableTelemetryStore>> DurableTelemetryStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name) || name.size() > telemetry_name_limit)
        return fail(Category::usage, "not a blob's name, or one of more than 31 bytes");
    std::unique_ptr<DurableTelemetryStore> store(new DurableTelemetryStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

String DurableTelemetryStore::blob_of(const TelemetryKey& key) const
{
    String whose(key.user, allocator_);
    whose.push_back('\n');
    whose.append(key.console);
    whose.push_back('\n');
    whose.append(key.homebrew);
    String out(name_, allocator_);
    out.push_back('.');
    detail::hex_encode(Sha256::of(std::string_view(whose)), out);
    return out;
}

Vector<DurableTelemetryStore::Kept>::iterator DurableTelemetryStore::find(const TelemetryKey& key) noexcept
{
    return std::ranges::find_if(kept_, [&](const Kept& item) { return item.is(key); });
}

Result<void> DurableTelemetryStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the telemetry", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, telemetry_root);
    const std::scoped_lock lock(mutex_);
    auto last = seq_of(root);
    if (!last)
        return std::unexpected(last.error());
    seq_ = *last;
    if (const json::Value* rankings = field(root, "rankings"); rankings != nullptr)
    {
        json::Writer w(rankings_);
        w.value(*rankings);
    }
    const json::Value* list = root.find("entries");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("entries"));
    for (const json::Value& item : list->items())
    {
        Kept kept { String(allocator_), String(allocator_), String(allocator_), String(allocator_),
            String(allocator_), std::nullopt };
        const std::array<TextMember, 4> texts { { { "user", &kept.user }, { "console", &kept.console },
            { "homebrew", &kept.homebrew }, { "ended", &kept.ended } } };
        if (!read_texts(item, texts, 3, allocator_))
            return std::unexpected(malformed("an entry of telemetry"));
        kept.blob = blob_of({ kept.user, kept.console, kept.homebrew });
        extras_->keep(path_of("key", kept.blob, allocator_), item, telemetry_list_keys);
        if (!kept.ended.empty())
        {
            if (auto removed = blobs_->remove(kept.blob); !removed)
                return removed;
        }
        else if (auto loaded = load_entry(kept); !loaded)
            return loaded;
        if (kept.entry || kept.newer || !kept.ended.empty())
            kept_.push_back(std::move(kept));
    }
    return {};
}

Result<void> DurableTelemetryStore::load_entry(Kept& kept)
{
    const auto opened = open_blob(*blobs_, kept.blob, "an entry of telemetry", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    kept.newer = opened->found == DurableState::newer;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    StoredTelemetry entry(allocator_);
    const std::array<TextMember, 8> texts { { { "user", &entry.user }, { "console", &entry.console },
        { "homebrew", &entry.homebrew }, { "platform", &entry.platform }, { "consent", &entry.consent },
        { "device", &entry.device }, { "device_id", &entry.device_id }, { "since", &entry.since } } };
    auto read                  = read_texts(root, texts, 7, allocator_);
    auto received              = integer_of(root, "received", -1);
    auto size                  = integer_of(root, "size", -1);
    auto seq                   = seq_of(root);
    const json::Value* days    = field(root, "history_days");
    const json::Value* history = field(root, "history");
    const json::Value* parts   = field(root, "document");
    const bool limited         = days != nullptr && days->kind() != json::Kind::null;
    entry.history_days         = limited ? days->to_u64() : HistoryDays {};
    if (!read || !received || *received < 0 || !size || *size < 0 || !seq || *seq == 0 || parts == nullptr
        || !parts->is_object() || (limited && !entry.history_days)
        || (history != nullptr && !history->is_object())
        || entry.key() != TelemetryKey { kept.user, kept.console, kept.homebrew }
        || !read_words(root, "uses", &entry.uses, nullptr, allocator_)
        || !read_words(root, "sections", nullptr, &entry.sections, allocator_)
        || !read_words(root, "refused", nullptr, &entry.refused, allocator_)
        || !read_words(root, "stopped", &entry.stopped_uses, &entry.stopped_sections, allocator_))
        return std::unexpected(malformed("an entry of telemetry"));
    if (const json::Value* told = field(root, "rankings_accounts"); told != nullptr && told->is_number())
        entry.rankings_accounts = told->to_u64();
    entry.received = *received;
    entry.size     = static_cast<std::uint64_t>(*size);
    entry.seq      = *seq;
    seq_           = std::max(seq_, *seq);
    String path    = path_of("entry", kept.blob, allocator_);
    extras_->keep(path, root, telemetry_keys);
    if (history != nullptr)
    {
        String text(allocator_);
        json::Writer w(text);
        w.value(*history);
        entry.history_size = text.size();
        path.append("/history");
        extras_->keep(path, *history, telemetry_history_keys);
    }
    kept.entry.emplace(std::move(entry));
    return {};
}

Result<void> DurableTelemetryStore::save_list()
{
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("seq");
    w.number(seq_);
    extras_->write(w, "");
    if (!rankings_.empty())
    {
        w.key("rankings");
        w.raw(rankings_);
    }
    w.key("entries");
    w.begin_array();
    for (const Kept& kept : kept_)
    {
        w.begin_object();
        w.key("user");
        w.string(kept.user);
        w.key("console");
        w.string(kept.console);
        w.key("homebrew");
        w.string(kept.homebrew);
        write_text(w, "ended", kept.ended);
        extras_->write(w, path_of("key", kept.blob, allocator_));
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved)
        state_ = DurableState::loaded;
    return saved;
}

Result<Vector<StoredTelemetry>> DurableTelemetryStore::entries(
    std::string_view user, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    Vector<StoredTelemetry> out(allocator);
    for (const Kept& kept : kept_)
    {
        if (kept.entry && (user.empty() || kept.user == user))
            out.emplace_back(*kept.entry);
    }
    std::ranges::sort(out, {}, &StoredTelemetry::seq);
    return out;
}

Result<std::optional<String>> DurableTelemetryStore::member(
    const TelemetryKey& key, std::string_view name, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto found = find(key);
    if (found == kept_.end() || !found->entry)
        return std::optional<String> {};
    const auto opened = open_blob(*blobs_, found->blob, "an entry of telemetry", allocator);
    if (!opened)
        return std::unexpected(opened.error());
    const json::Value* value = opened->document ? field(opened->document->root(), name) : nullptr;
    if (value == nullptr)
        return std::optional<String> {};
    std::optional<String> out(std::in_place, allocator);
    json::Writer w(*out);
    w.value(*value);
    return out;
}

Result<std::optional<String>> DurableTelemetryStore::document(
    const TelemetryKey& key, const Allocator& allocator)
{
    return member(key, "document", allocator);
}

Result<std::optional<TelemetryHistory>> DurableTelemetryStore::history(
    const TelemetryKey& key, const Allocator& allocator)
{
    const auto text = member(key, "history", allocator);
    if (!text)
        return std::unexpected(text.error());
    if (!*text)
        return std::optional<TelemetryHistory> {};
    auto history = read_telemetry_history(**text, allocator);
    if (!history)
        return std::unexpected(history.error());
    return std::optional<TelemetryHistory>(std::move(*history));
}

Result<std::uint64_t> DurableTelemetryStore::save(
    const StoredTelemetry& entry, std::string_view document, const TelemetryHistory* history)
{
    const std::scoped_lock lock(mutex_);
    if (auto newer = refuse_newer(state_); !newer)
        return std::unexpected(newer.error());
    const TelemetryKey key = entry.key();
    auto kept              = find(key);
    const bool named       = kept != kept_.end();
    if (named && kept->newer)
        return std::unexpected(refuse_newer(DurableState::newer).error());
    if (!named)
    {
        kept_.push_back({ String(key.user, allocator_), String(key.console, allocator_),
            String(key.homebrew, allocator_), blob_of(key), String(allocator_), std::nullopt });
        kept = std::prev(kept_.end());
        if (auto saved = save_list(); !saved)
        {
            kept_.pop_back(); // what is not saved is not kept
            return std::unexpected(saved.error());
        }
    }
    StoredTelemetry next(entry, allocator_);
    if (next.seq == 0)
        next.seq = ++seq_;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    const std::array<std::pair<std::string_view, const String*>, 7> texts { { { "user", &next.user },
        { "console", &next.console }, { "homebrew", &next.homebrew }, { "platform", &next.platform },
        { "consent", &next.consent }, { "device", &next.device }, { "device_id", &next.device_id } } };
    for (const auto& [name, value] : texts)
    {
        w.key(name);
        w.string(*value);
    }
    w.key("received");
    w.number(next.received);
    write_words(w, "uses", next.uses, {});
    if (next.rankings_accounts)
    {
        w.key("rankings_accounts");
        w.number(*next.rankings_accounts);
    }
    write_words(w, "sections", {}, next.sections);
    write_words(w, "refused", {}, next.refused);
    write_words(w, "stopped", next.stopped_uses, next.stopped_sections);
    w.key("size");
    w.number(next.size);
    write_text(w, "since", next.since);
    if (!next.since.empty())
    {
        w.key("history_days");
        if (next.history_days)
            w.number(*next.history_days);
        else
            w.null();
    }
    w.key("seq");
    w.number(next.seq);
    String path = path_of("entry", kept->blob, allocator_);
    extras_->write(w, path);
    w.key("document");
    w.raw(document);
    if (history != nullptr)
    {
        String held(allocator_);
        write_telemetry_history(*history, held);
        path.append("/history");
        w.key("history");
        if (extras_->has(path)) // before the closing brace
        {
            held.pop_back();
            String more(allocator_);
            json::Writer extra(more);
            extra.begin_object();
            extras_->write(extra, path);
            extra.end_object();
            held.push_back(',');
            held.append(std::string_view(more).substr(1));
        }
        w.raw(held);
    }
    w.end_object();
    if (auto written = detail::write_blob(*blobs_, kept->blob, text); !written)
    {
        if (!named)
            kept_.pop_back();
        return std::unexpected(written.error());
    }
    const std::uint64_t seq = next.seq;
    seq_                    = std::max(seq_, seq);
    kept->entry             = std::move(next);
    if (!kept->ended.empty())
    {
        // Last: until then, a crash leaves the agreement ended, and the entry erased
        String ended = std::move(kept->ended);
        kept->ended.clear();
        if (auto saved = save_list(); !saved)
        {
            kept->ended = std::move(ended);
            return std::unexpected(saved.error());
        }
    }
    return seq;
}

Result<void> DurableTelemetryStore::drop(const TelemetryKey& key, std::string_view ended)
{
    const std::scoped_lock lock(mutex_);
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    const auto kept = find(key);
    if (kept == kept_.end())
        return {};
    const String blob = kept->blob;
    if (!ended.empty())
    {
        String before = std::exchange(kept->ended, String(ended, allocator_));
        if (auto saved = save_list(); !saved)
        {
            kept->ended = std::move(before);
            return saved;
        }
    }
    // An entry whose blob could not be erased stays listed, to be dropped again
    if (auto removed = blobs_->remove(blob); !removed)
        return removed;
    extras_->forget(path_of("entry", blob, allocator_));
    kept->entry.reset();
    kept->newer = false;
    if (!kept->ended.empty())
        return {};
    extras_->forget(path_of("key", blob, allocator_));
    kept_.erase(kept);
    return save_list();
}

Result<String> DurableTelemetryStore::ended(const TelemetryKey& key, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto found = find(key);
    return found != kept_.end() ? String(found->ended, allocator) : String(allocator);
}

Result<void> DurableTelemetryStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    // Said even when nothing is listed: what a later version kept of this account is still there
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    // The blobs first: what could not be erased stays listed, and the call fails once the rest is gone
    Result<void> outcome;
    const std::size_t erased = std::erase_if(kept_,
        [&](const Kept& kept)
        {
            if (kept.user != user)
                return false;
            if (auto removed = blobs_->remove(kept.blob); !removed)
            {
                outcome = std::unexpected(removed.error());
                return false;
            }
            extras_->forget(path_of("entry", kept.blob, allocator_));
            extras_->forget(path_of("key", kept.blob, allocator_));
            return true;
        });
    if (erased != 0)
    {
        if (auto saved = save_list(); !saved)
            return saved;
    }
    return outcome;
}

Result<String> DurableTelemetryStore::rankings(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    return String(rankings_, allocator);
}

Result<void> DurableTelemetryStore::keep_rankings(std::string_view rankings)
{
    const std::scoped_lock lock(mutex_);
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String before = std::exchange(rankings_, String(rankings, allocator_));
    auto saved    = save_list();
    if (!saved)
        rankings_ = std::move(before); // what is not saved is not kept
    return saved;
}

// The permits.
//
// The lists are written before the blob that names them, and go after it: a crash leaves a list that nothing
// names, which the next permit of the same list writes again.

namespace
{

constexpr std::array<std::string_view, 7> offline_root { "schema", "iat", "keys", "files", "permits", "cards",
    "accounts" };
constexpr std::array<std::string_view, 7> permit_keys { "device", "user", "platform", "key", "iat", "exp",
    "root" };
constexpr std::array<std::string_view, 3> card_keys { "peer", "device", "exp" };
constexpr std::array<std::string_view, 2> permit_account_keys { "user", "account" };
constexpr std::array<std::string_view, 2> permit_list_keys { "schema", "files" };
constexpr std::size_t offline_name_limit = 31;

bool read_keyid(std::string_view text, Withdrawn::Keyid& out) noexcept
{
    if (!is_base64url(text, out.size(), out.size()))
        return false;
    std::ranges::copy(text, out.begin());
    return true;
}

bool read_digest(std::string_view text, Digest& out) noexcept
{
    return detail::hex_decode(text, out);
}

// [[name, time], …], each name once and in ascending order.
template <class Name, class Read>
Result<void> read_times(
    const json::Value& root, std::string_view key, Vector<std::pair<Name, std::int64_t>>& out, Read read)
{
    const json::Value* list = field(root, key);
    if (list == nullptr || !list->is_array())
        return std::unexpected(malformed(key));
    out.reserve(list->items().size());
    for (const json::Value& entry : list->items())
    {
        Name name {};
        const bool pair = entry.is_array() && entry.items().size() == 2 && entry.items()[0].is_string()
            && entry.items()[1].is_number() && read(entry.items()[0].text(), name);
        const auto time = pair ? entry.items()[1].to_i64() : std::nullopt;
        if (!time || (!out.empty() && !(out.back().first < name)))
            return std::unexpected(malformed(key));
        out.emplace_back(name, *time);
    }
    return {};
}

template <class Name, class Text>
void write_times(
    json::Writer& w, std::string_view key, const Vector<std::pair<Name, std::int64_t>>& list, Text text)
{
    w.key(key);
    w.begin_array();
    for (const auto& [name, time] : list)
    {
        const auto written = text(name);
        w.begin_array();
        w.string(std::string_view(written.data(), written.size()));
        w.number(time);
        w.end_array();
    }
    w.end_array();
}

// The paths of what is kept, for the keys a version does not know.
String path_of(const FollowedPermit& one, const Allocator& allocator)
{
    String out = path_of("permit", one.device, allocator);
    out.push_back(' ');
    out.append(one.platform);
    out.push_back(' ');
    detail::hex_encode(one.root, out);
    return out;
}

String path_of(const KeptCard& one, const Allocator& allocator)
{
    return path_of("card", one.peer, allocator);
}

String path_of(const PermitAccount& one, const Allocator& allocator)
{
    return path_of("account", one.user, allocator);
}

// Forgets the unknown keys of what `now` no longer has.
template <class T>
void forget_gone(ExtrasMap& extras, const Vector<T>& before, const Vector<T>& now, const Allocator& allocator)
{
    for (const T& one : before)
    {
        const String path = path_of(one, allocator);
        if (extras.has(path)
            && std::ranges::none_of(now, [&](const T& other) { return path_of(other, allocator) == path; }))
            extras.forget(path);
    }
}

// Reads `key`, an array of objects, one by one.
template <class Read> Result<void> each_of(const json::Value& root, std::string_view key, Read read)
{
    const json::Value* list = field(root, key);
    if (list == nullptr || !list->is_array())
        return std::unexpected(malformed(key));
    for (const json::Value& item : list->items())
    {
        if (!read(item))
            return std::unexpected(malformed(key));
    }
    return {};
}

} // namespace

DurableOfflineStore::DurableOfflineStore(BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : allocator_(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , records_(allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableOfflineStore::~DurableOfflineStore() = default;

Result<std::unique_ptr<DurableOfflineStore>> DurableOfflineStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name) || name.size() > offline_name_limit)
        return fail(Category::usage, "not a blob's name, or one of more than 31 bytes");
    std::unique_ptr<DurableOfflineStore> store(new DurableOfflineStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

String DurableOfflineStore::blob_of(const Digest& root) const
{
    String out(name_, allocator_);
    out.push_back('.');
    detail::hex_encode(root, out);
    return out;
}

Result<void> DurableOfflineStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the permits", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, offline_root);
    auto iat = integer_of(root, "iat", 0);
    if (!iat)
        return std::unexpected(iat.error());
    OfflineRecords& to = records_;
    to.withdrawn.iat   = *iat;
    if (auto read = read_times(root, "keys", to.withdrawn.keys, read_keyid); !read)
        return read;
    if (auto read = read_times(root, "files", to.withdrawn.files, read_digest); !read)
        return read;
    const auto permit = [&](const json::Value& item)
    {
        FollowedPermit& one = to.permits.emplace_back();
        String key(allocator_);
        String of(allocator_);
        const std::array<TextMember, 5> texts { { { "device", &one.device }, { "user", &one.user },
            { "key", &key }, { "root", &of }, { "platform", &one.platform } } };
        auto made = integer_of(item, "iat", -1);
        auto exp  = integer_of(item, "exp", -1);
        if (!read_texts(item, texts, 4, allocator_) || !made || !exp || *made < 0 || *exp < 0
            || !read_keyid(key, one.key) || !read_digest(of, one.root))
            return false;
        one.iat = *made;
        one.exp = *exp;
        extras_->keep(path_of(one, allocator_), item, permit_keys);
        return true;
    };
    const auto card = [&](const json::Value& item)
    {
        KeptCard& one = to.cards.emplace_back();
        const std::array<TextMember, 2> texts { { { "peer", &one.peer }, { "device", &one.device } } };
        auto exp = integer_of(item, "exp", -1);
        if (!read_texts(item, texts, 2, allocator_) || !exp || *exp < 0)
            return false;
        one.exp = *exp;
        extras_->keep(path_of(one, allocator_), item, card_keys);
        return true;
    };
    const auto account = [&](const json::Value& item)
    {
        PermitAccount& one = to.accounts.emplace_back();
        const std::array<TextMember, 2> texts { { { "user", &one.user }, { "account", &one.value } } };
        if (!read_texts(item, texts, 2, allocator_))
            return false;
        extras_->keep(path_of(one, allocator_), item, permit_account_keys);
        return true;
    };
    if (auto read = each_of(root, "permits", permit); !read)
        return read;
    if (auto read = each_of(root, "cards", card); !read)
        return read;
    return each_of(root, "accounts", account);
}

Result<OfflineRecords> DurableOfflineStore::records(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    return OfflineRecords(records_, allocator);
}

Result<std::optional<Vector<Digest>>> DurableOfflineStore::list(
    const Digest& root, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto held = blobs_->read(blob_of(root), detail::blob_limit, allocator_);
    if (!held)
        return std::unexpected(held.error());
    std::optional<Vector<Digest>> out;
    if (!*held)
        return out;
    // One that is not of the form is one it does not have: what it opened is withdrawn, not left open
    const auto document = detail::parse_blob(**held, "a permit's list");
    if (!document || detail::check_schema(document->root()) != detail::SchemaCheck::current)
        return out;
    const json::Value* files = field(document->root(), "files");
    if (files == nullptr || !files->is_array())
        return out;
    Vector<Digest> read(allocator);
    read.reserve(files->items().size());
    for (const json::Value& item : files->items())
    {
        Digest file {};
        if (!item.is_string() || !read_digest(item.text(), file) || (!read.empty() && !(read.back() < file)))
            return out;
        read.push_back(file);
    }
    out.emplace(std::move(read));
    return out;
}

Result<void> DurableOfflineStore::write_list(const PermitList& list) const
{
    const String blob = blob_of(list.root);
    // Its name says what is in it: one that is there was left by a crash, or is a later version's
    const auto there = open_blob(*blobs_, blob, "a permit's list", allocator_);
    if (there)
    {
        if (auto newer = refuse_newer(there->found); !newer)
            return newer;
    }
    ExtrasMap extras(allocator_);
    if (there && there->document)
        extras.keep("", there->document->root(), permit_list_keys);
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras.write(w, "");
    w.key("files");
    w.begin_array();
    for (const Digest& file : list.files)
    {
        const auto hex = to_hex(file);
        w.string(std::string_view(hex.data(), hex.size()));
    }
    w.end_array();
    w.end_object();
    return detail::write_blob(*blobs_, blob, text);
}

Result<void> DurableOfflineStore::save(const OfflineRecords& records) const
{
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, "");
    w.key("iat");
    w.number(records.withdrawn.iat);
    write_times(w, "keys", records.withdrawn.keys, [](const Withdrawn::Keyid& keyid) { return keyid; });
    write_times(w, "files", records.withdrawn.files, [](const Digest& file) { return to_hex(file); });
    w.key("permits");
    w.begin_array();
    for (const FollowedPermit& one : records.permits)
    {
        const auto root = to_hex(one.root);
        w.begin_object();
        w.key("device");
        w.string(one.device);
        w.key("user");
        w.string(one.user);
        write_text(w, "platform", one.platform);
        w.key("key");
        w.string(std::string_view(one.key.data(), one.key.size()));
        w.key("iat");
        w.number(one.iat);
        w.key("exp");
        w.number(one.exp);
        w.key("root");
        w.string(std::string_view(root.data(), root.size()));
        extras_->write(w, path_of(one, allocator_));
        w.end_object();
    }
    w.end_array();
    w.key("cards");
    w.begin_array();
    for (const KeptCard& one : records.cards)
    {
        w.begin_object();
        w.key("peer");
        w.string(one.peer);
        w.key("device");
        w.string(one.device);
        w.key("exp");
        w.number(one.exp);
        extras_->write(w, path_of(one, allocator_));
        w.end_object();
    }
    w.end_array();
    w.key("accounts");
    w.begin_array();
    for (const PermitAccount& one : records.accounts)
    {
        w.begin_object();
        w.key("user");
        w.string(one.user);
        w.key("account");
        w.string(one.value);
        extras_->write(w, path_of(one, allocator_));
        w.end_object();
    }
    w.end_array();
    w.end_object();
    return detail::write_blob(*blobs_, name_, text);
}

Result<void> DurableOfflineStore::keep(const OfflineRecords& records, std::span<const PermitList> added)
{
    const std::scoped_lock lock(mutex_);
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    const auto names = [](const OfflineRecords& in, const Digest& root)
    { return std::ranges::contains(in.permits, root, &FollowedPermit::root); };
    for (const PermitList& one : added)
    {
        if (names(records_, one.root) || !names(records, one.root))
            continue;
        if (auto written = write_list(one); !written)
            return written;
    }
    if (auto saved = save(records); !saved)
        return saved;
    state_ = DurableState::loaded;
    std::pmr::set<Digest> gone(allocator_);
    for (const FollowedPermit& one : records_.permits)
    {
        if (!names(records, one.root) && gone.insert(one.root).second)
            std::ignore = blobs_->remove(blob_of(one.root)); // left there, nothing names it
    }
    forget_gone(*extras_, records_.permits, records.permits, allocator_);
    forget_gone(*extras_, records_.cards, records.cards, allocator_);
    forget_gone(*extras_, records_.accounts, records.accounts, allocator_);
    records_ = OfflineRecords(records, allocator_);
    return {};
}

// The sync data.

namespace
{

constexpr std::array<std::string_view, 3> sync_root { "schema", "generation", "collections" };
constexpr std::array<std::string_view, 3> collection_keys { "rev", "floor", "items" };
constexpr std::array<std::string_view, 6> item_keys { "key", "value", "deleted", "updated", "rev", "at" };

} // namespace

DurableSyncStore::DurableSyncStore(BlobStore& blobs, RandomSource& random, std::string_view name,
    std::uint32_t item_limit, std::int64_t retention, const Allocator& allocator)
    : MemorySyncStore(random, item_limit, retention, allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , newer_(allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableSyncStore::~DurableSyncStore() = default;

Result<std::unique_ptr<DurableSyncStore>> DurableSyncStore::open(BlobStore& blobs, RandomSource& random,
    std::string_view name, std::uint32_t item_limit, std::int64_t retention, const Allocator& allocator)
{
    // The longest account name (64) after the prefix and a dot must still be a blob's name
    if (!is_blob_name(name) || name.size() + 1 + 64 > 96)
        return fail(Category::usage, "not a blob's prefix");
    return std::unique_ptr<DurableSyncStore>(
        new DurableSyncStore(blobs, random, name, item_limit, retention, allocator));
}

String DurableSyncStore::blob_of(std::string_view user) const
{
    String out(name_);
    out.push_back('.');
    out.append(user);
    return out;
}

bool DurableSyncStore::newer(std::string_view user) const
{
    const std::scoped_lock lock(state_mutex_);
    return newer_.contains(user);
}

Result<bool> DurableSyncStore::recall(std::string_view user, Account& into)
{
    const String blob = blob_of(user);
    auto opened       = open_blob(*blobs_, blob, "an account's sync data", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    {
        const std::scoped_lock lock(state_mutex_);
        if (opened->found == DurableState::newer)
            newer_.emplace(user);
        else
            newer_.erase(String(user, allocator_));
    }
    if (!opened->document)
        return false;
    const json::Value& root = opened->document->root();
    const String account    = String(user, allocator_);
    extras_->forget(account);
    extras_->keep(account, root, sync_root);
    auto generation = text_of(root, "generation", true, allocator_);
    if (!generation || generation->empty())
        return std::unexpected(malformed("a sync generation"));
    into.generation                = std::move(*generation);
    const json::Value* collections = root.find("collections");
    if (collections == nullptr)
        return true;
    if (!collections->is_object())
        return std::unexpected(malformed("collections"));
    for (const json::Member& member : collections->members())
    {
        const json::Value& value = member.value;
        if (!value.is_object())
            return std::unexpected(malformed("a collection"));
        const String where = account + "/c:" + String(member.key, allocator_);
        Collection collection(allocator_);
        const json::Value* rev_value   = field(value, "rev");
        const json::Value* floor_value = field(value, "floor");
        const auto rev = rev_value != nullptr && rev_value->is_number() ? rev_value->to_u64() : std::nullopt;
        const auto floor
            = floor_value != nullptr && floor_value->is_number() ? floor_value->to_u64() : std::nullopt;
        if (!rev || !floor)
            return std::unexpected(malformed("a collection's revision"));
        collection.rev   = *rev;
        collection.floor = *floor;
        extras_->keep(where, value, collection_keys);
        const json::Value* items = value.find("items");
        if (items != nullptr)
        {
            if (!items->is_array())
                return std::unexpected(malformed("items"));
            for (const json::Value& entry : items->items())
            {
                Kept kept(allocator_);
                auto key     = text_of(entry, "key", true, allocator_);
                auto content = text_of(entry, "value", false, allocator_);
                auto updated = text_of(entry, "updated", false, allocator_);
                auto deleted = field(entry, "deleted") != nullptr ? flag_of(entry, "deleted", false)
                                                                  : Result<bool>(false);
                auto at      = integer_of(entry, "at", 0);
                if (!key || !content || !updated || !deleted || !at)
                    return std::unexpected(malformed("an item"));
                kept.item.key     = *key;
                kept.item.value   = std::move(*content);
                kept.item.updated = std::move(*updated);
                if (field(entry, "deleted") != nullptr)
                    kept.item.deleted = *deleted;
                if (const json::Value* item_rev = entry.find("rev"); item_rev != nullptr)
                {
                    const auto number = item_rev->is_number() ? item_rev->to_u64() : std::nullopt;
                    if (!number)
                        return std::unexpected(malformed("an item's revision"));
                    kept.item.rev = number;
                }
                kept.at = *at;
                extras_->keep(where + "/i:" + *key, entry, item_keys);
                collection.items.insert_or_assign(*key, std::move(kept));
            }
        }
        into.collections.insert_or_assign(String(member.key, allocator_), std::move(collection));
    }
    return true;
}

Result<void> DurableSyncStore::changed(std::string_view user, const Account* mine)
{
    const String blob = blob_of(user);
    if (newer(user))
        return fail(Category::storage, "durable state written by a later version is never written over");
    if (mine == nullptr)
    {
        extras_->forget(String(user, allocator_));
        return blobs_->remove(blob);
    }
    const String account = String(user, allocator_);
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, account);
    w.key("generation");
    w.string(mine->generation);
    w.key("collections");
    w.begin_object();
    // In name order, so that the same data is the same bytes
    Vector<const std::pair<const String, Collection>*> ordered(allocator_);
    for (const auto& entry : mine->collections)
        ordered.push_back(&entry);
    std::ranges::sort(ordered, [](const auto* a, const auto* b) { return a->first < b->first; });
    for (const auto* entry : ordered)
    {
        const String where = account + "/c:" + entry->first;
        w.key(entry->first);
        w.begin_object();
        w.key("rev");
        w.number(entry->second.rev);
        w.key("floor");
        w.number(entry->second.floor);
        extras_->write(w, where);
        Vector<const Kept*> items(allocator_);
        for (const auto& item : entry->second.items)
            items.push_back(&item.second);
        std::ranges::sort(items, [](const Kept* a, const Kept* b) { return a->item.key < b->item.key; });
        w.key("items");
        w.begin_array();
        for (const Kept* kept : items)
        {
            w.begin_object();
            w.key("key");
            w.string(kept->item.key);
            w.key("value");
            w.string(kept->item.value);
            if (kept->item.deleted)
            {
                w.key("deleted");
                w.boolean(*kept->item.deleted);
            }
            w.key("updated");
            w.string(kept->item.updated);
            if (kept->item.rev)
            {
                w.key("rev");
                w.number(*kept->item.rev);
            }
            w.key("at");
            w.number(kept->at);
            extras_->write(w, where + "/i:" + kept->item.key);
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.end_object();
    w.end_object();
    return detail::write_blob(*blobs_, blob, text);
}

// One account's devices together.

namespace
{

constexpr std::array<std::string_view, 4> groups_root { "schema", "change", "documents", "seen" };
constexpr std::array<std::string_view, 7> group_keys { "user", "homebrew", "device", "name", "seq", "sealed",
    "change" };

String group_path(const StoredGroupDocument& one, const Allocator& allocator)
{
    String out("group:", allocator);
    for (const std::string_view part : { std::string_view(one.user), std::string_view(one.homebrew),
             std::string_view(one.device), std::string_view(one.name) })
    {
        out.append(part);
        out.push_back('\n');
    }
    return out;
}

} // namespace

DurableGroupStore::DurableGroupStore(BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : MemoryGroupStore(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableGroupStore::~DurableGroupStore() = default;

Result<std::unique_ptr<DurableGroupStore>> DurableGroupStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableGroupStore> store(new DurableGroupStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableGroupStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the groups", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, groups_root);
    const std::scoped_lock lock(mutex_);
    const auto change = integer_of(root, "change", 0);
    if (!change || *change < 0)
        return std::unexpected(malformed("change"));
    change_ = static_cast<std::uint64_t>(*change);
    if (const json::Value* list = root.find("documents"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("documents"));
        for (const json::Value& item : list->items())
        {
            StoredGroupDocument one(allocator_);
            auto user     = text_of(item, "user", true, allocator_);
            auto homebrew = text_of(item, "homebrew", true, allocator_);
            auto device   = text_of(item, "device", true, allocator_);
            auto name     = text_of(item, "name", true, allocator_);
            auto sealed   = text_of(item, "sealed", true, allocator_);
            auto seq      = integer_of(item, "seq", 0);
            auto at       = integer_of(item, "change", 0);
            if (!user || !homebrew || !device || !name || !sealed || !seq || !at || *seq < 1 || *at < 0)
                return std::unexpected(malformed("a group's document"));
            one.user     = std::move(*user);
            one.homebrew = std::move(*homebrew);
            one.device   = std::move(*device);
            one.name     = std::move(*name);
            one.sealed   = std::move(*sealed);
            one.seq      = static_cast<std::uint64_t>(*seq);
            one.change   = static_cast<std::uint64_t>(*at);
            extras_->keep(group_path(one, allocator_), item, group_keys);
            kept_.push_back(std::move(one));
        }
    }
    if (const json::Value* list = root.find("seen"); list != nullptr && list->is_object())
    {
        for (const json::Member& member : list->members())
        {
            const auto at = member.value.is_number() ? member.value.to_i64() : std::nullopt;
            if (!at)
                return std::unexpected(malformed("seen"));
            seen_.push_back({ String(member.key, allocator_), *at });
        }
    }
    return {};
}

Result<void> DurableGroupStore::changed()
{
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("change");
    w.number(change_);
    extras_->write(w, "");
    w.key("documents");
    w.begin_array();
    for (const StoredGroupDocument& one : kept_)
    {
        w.begin_object();
        w.key("user");
        w.string(one.user);
        w.key("homebrew");
        w.string(one.homebrew);
        w.key("device");
        w.string(one.device);
        w.key("name");
        w.string(one.name);
        w.key("seq");
        w.number(one.seq);
        w.key("sealed");
        w.string(one.sealed);
        w.key("change");
        w.number(one.change);
        extras_->write(w, group_path(one, allocator_));
        w.end_object();
    }
    w.end_array();
    w.key("seen");
    w.begin_object();
    for (const Seen& seen : seen_)
    {
        w.key(seen.device);
        w.number(seen.at);
    }
    w.end_object();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved && state_ == DurableState::nothing)
        state_ = DurableState::loaded;
    return saved;
}

} // namespace lantern
