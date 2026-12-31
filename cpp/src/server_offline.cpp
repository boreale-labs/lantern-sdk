// What a server signs for when it is away (SPEC.md § 27.1 to § 27.3, § 27.5): the permits and the lists they
// stand for, what was withdrawn, and the cards of the consoles that share.
#include <lantern/server.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <utility>

#include <lantern/consoles.hpp>
#include <lantern/encoding.hpp>
#include <lantern/homebrew.hpp>
#include <lantern/offline.hpp>
#include <lantern/offline_store.hpp>
#include <lantern/peers.hpp>
#include <lantern/url.hpp>

#include "offline_internal.hpp"
#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::Caller;
using detail::CapFilter;
using detail::ProblemError;
using detail::ServerState;

namespace
{

using Keyid = Withdrawn::Keyid;

// The permits followed for one device and one platform: more than one only while a file is away for a moment.
constexpr std::size_t permits_followed = 8;
// The consoles one device may have a card for, beside the one it asks for.
constexpr std::size_t cards_kept = 4;

std::string_view view(const std::array<char, 64>& hex) noexcept
{
    return { hex.data(), hex.size() };
}

// The root of a list, whose tree is made once.
Digest root_of(const ServerState& state, std::span<const Digest> files)
{
    auto& roots       = state.offline_runtime.roots;
    const Digest name = Sha256::of(std::as_bytes(files));
    if (const auto found = roots.find(name); found != roots.end())
        return found->second;
    if (roots.size() >= detail::OfflineRuntime::roots_kept)
        roots.clear();
    return roots.emplace(name, files_root(files)).first->second;
}

// The files a device may read now, in ascending order, each once: every one, and those its permit lists,
// whose tree has the root.
struct Readable
{
    Vector<Digest> every;
    Digest root {};

    [[nodiscard]] std::span<const Digest> files() const noexcept
    {
        return std::span(every).first(std::min(every.size(), offline_files_limit));
    }
    [[nodiscard]] bool whole() const noexcept { return every.size() <= offline_files_limit; }
};

void sort_once(Vector<Digest>& files)
{
    std::ranges::sort(files);
    const auto again = std::ranges::unique(files);
    files.erase(again.begin(), again.end());
}

// Who may read what, at one moment. Each answer is worked out once.
class Rights
{
  public:
    explicit Rights(const ServerState& state)
        : state_(&state)
        , held_(state.allocator)
        , away_(state.allocator)
        , apps_(state.allocator)
        , homebrew_(state.allocator)
        , readers_(state.allocator)
        , caps_(state.allocator)
        , found_(state.allocator)
    {
    }

    // Reads the library and the devices of these accounts.
    [[nodiscard]] std::optional<ProblemError> read(
        const std::pmr::set<std::string_view>& users, std::int64_t now)
    {
        if (state_->offline_app != nullptr)
        {
            auto away = state_->offline_app->away(state_->allocator);
            if (!away)
            {
                auto said = detail::refused_by_app(*state_, away.error(), "Not now");
                return said ? std::move(said) : detail::internal_error(*state_);
            }
            away_ = std::move(*away);
            sort_once(away_);
        }
        auto apps = state_->library->apps(AppsFilter {}, state_->allocator);
        if (!apps)
            return detail::internal_error(*state_);
        apps_ = std::move(*apps);
        for (const App& app : apps_)
            held_.push_back(app.sha256);
        if (state_->library->offers_homebrew())
        {
            auto homebrew = state_->library->homebrew({}, state_->allocator);
            if (!homebrew)
                return detail::internal_error(*state_);
            homebrew_ = std::move(*homebrew);
            for (const Homebrew& entry : homebrew_)
                for (const Package* package : packages_of(entry, state_->allocator))
                    held_.push_back(package->sha256);
        }
        sort_once(held_);
        for (const std::string_view user : users)
        {
            if (auto wrong = read_devices(user, now))
                return wrong;
        }
        return std::nullopt;
    }

    // What this device may read, for this platform (empty: all); null when it is no longer one of the
    // server's, with this key and the right to read the library.
    [[nodiscard]] const Readable* of(std::string_view device, const Keyid& key, std::string_view platform)
    {
        const auto reader = readers_.find(device);
        if (reader == readers_.end() || reader->second.key != key)
            return nullptr;
        const std::size_t cap = reader->second.cap;
        std::pair<String, std::size_t> name(String(platform, state_->allocator), cap);
        if (const auto found = found_.find(name); found != found_.end())
            return &found->second;
        const CapFilter& filter = caps_[cap].second;
        Readable out { .every = Vector<Digest>(state_->allocator) };
        for (const App& app : apps_)
        {
            if ((platform.empty() || app.platform == platform)
                && !filter.hides_title(app.platform, app.title_id))
                out.every.push_back(app.sha256);
        }
        for (const Homebrew& entry : homebrew_)
        {
            if ((platform.empty() || entry.platform == platform) && !filter.hides(entry.ratings))
                for (const Package* package : packages_of(entry, state_->allocator))
                    out.every.push_back(package->sha256);
        }
        sort_once(out.every);
        out.root = root_of(*state_, out.files());
        return &found_.emplace(std::move(name), std::move(out)).first->second;
    }

    // Whether the server serves the file to someone, and whether it is away for a moment.
    [[nodiscard]] bool held(const Digest& file) const { return std::ranges::binary_search(held_, file); }
    [[nodiscard]] bool away(const Digest& file) const { return std::ranges::binary_search(away_, file); }

  private:
    struct Reader
    {
        Keyid key {};
        std::size_t cap = 0; // in caps_
    };

    [[nodiscard]] std::optional<ProblemError> read_devices(std::string_view user, std::int64_t now)
    {
        const auto reads = [](const Vector<String>& scopes)
        { return std::ranges::find(scopes, std::string_view("library")) != scopes.end(); };
        const auto account = state_->accounts->account(user, state_->allocator);
        if (!account)
            return detail::internal_error(*state_);
        if (!*account || (*account)->suspended(now) || !reads((*account)->scopes))
            return std::nullopt;
        const auto devices = state_->accounts->devices(user, now, state_->allocator);
        if (!devices)
            return detail::internal_error(*state_);
        for (const PairedDevice& device : *devices)
        {
            if (!device.key || !reads(device.scopes))
                continue;
            const auto cap = cap_of(device.rating_cap);
            if (!cap)
                return cap.error();
            readers_.insert_or_assign(
                String(device.id, state_->allocator), Reader { key_thumbprint(*device.key), *cap });
        }
        return std::nullopt;
    }

    // The place in caps_ of what a cap hides.
    [[nodiscard]] std::expected<std::size_t, ProblemError> cap_of(const std::optional<RatingCap>& cap)
    {
        String name(state_->allocator);
        if (cap)
        {
            json::Writer w(name);
            detail::write_rating_cap(w, *cap);
        }
        const auto known = std::ranges::find(caps_, name, &std::pair<String, CapFilter>::first);
        if (known != caps_.end())
            return static_cast<std::size_t>(known - caps_.begin());
        Caller caller(state_->allocator);
        if (cap)
            caller.rating_cap.emplace(*cap, state_->allocator);
        auto filter = CapFilter::of(*state_, caller);
        if (!filter)
            return std::unexpected(std::move(filter.error()));
        caps_.emplace_back(std::move(name), std::move(*filter));
        return caps_.size() - 1;
    }

    const ServerState* state_;
    Vector<Digest> held_;
    Vector<Digest> away_;
    Vector<App> apps_;
    Vector<Homebrew> homebrew_;
    std::pmr::map<String, Reader, std::less<>> readers_; // by the device's id
    Vector<std::pair<String, CapFilter>> caps_;
    std::pmr::map<std::pair<String, std::size_t>, Readable> found_;
};

template <class Name> using Times = std::pmr::map<Name, std::int64_t>;

template <class Name> void later(Times<Name>& times, const Name& name, std::int64_t at)
{
    const auto place = times.try_emplace(name, at).first;
    place->second    = std::max(place->second, at);
}

template <class Name>
const std::int64_t* time_of(const Vector<std::pair<Name, std::int64_t>>& list, const Name& name) noexcept
{
    const auto at = std::ranges::lower_bound(list, name, {}, &std::pair<Name, std::int64_t>::first);
    return at != list.end() && at->first == name ? &at->second : nullptr;
}

// Adds the entries of `times` to a list of § 27.3, or puts them later, never earlier.
template <class Name> void merge(Vector<std::pair<Name, std::int64_t>>& list, const Times<Name>& times)
{
    if (times.empty())
        return;
    list.insert(list.end(), times.begin(), times.end());
    std::ranges::sort(list, [](const auto& a, const auto& b)
        { return a.first != b.first ? a.first < b.first : a.second > b.second; });
    const auto again = std::ranges::unique(list, {}, &std::pair<Name, std::int64_t>::first);
    list.erase(again.begin(), again.end());
}

// One change of what the store keeps, while `offline_mutex` is held: what is no longer allowed is withdrawn
// before anything else is done (L-27.3-1), and nothing is answered before commit().
class Change
{
  public:
    explicit Change(const ServerState& state)
        : state_(&state)
        , rights(state)
        , records(state.allocator)
        , now(state.clock->unix_seconds())
        , lists_(state.allocator)
        , added_(state.allocator)
        , missing_(state.allocator)
    {
    }

    // Reads what is kept, without comparing it with anything.
    [[nodiscard]] std::optional<ProblemError> read()
    {
        auto kept = state_->offline->records(state_->allocator);
        if (!kept)
            return detail::internal_error(*state_);
        records = std::move(*kept);
        return std::nullopt;
    }

    // Reads it, and withdraws what the devices may no longer read.
    [[nodiscard]] std::optional<ProblemError> open(const Caller& caller)
    {
        if (auto wrong = read())
            return wrong;
        std::pmr::set<std::string_view> users(state_->allocator);
        users.insert(caller.name);
        for (const FollowedPermit& one : records.permits)
            users.insert(one.user);
        if (auto wrong = rights.read(users, now))
            return wrong;
        return sweep();
    }

    // The list of this root; null when the store has it no more.
    [[nodiscard]] std::expected<const Vector<Digest>*, ProblemError> list(const Digest& root)
    {
        auto found = lists_.find(root);
        if (found == lists_.end())
        {
            auto kept = state_->offline->list(root, state_->allocator);
            if (!kept)
                return std::unexpected(detail::internal_error(*state_));
            found = lists_.emplace(root, std::move(*kept)).first;
        }
        return found->second ? &*found->second : nullptr;
    }

    // Has the store keep a list with the permits that name it.
    void add(const Digest& root, std::span<const Digest> files)
    {
        lists_.insert_or_assign(root,
            std::optional<Vector<Digest>>(std::in_place, files.begin(), files.end(), state_->allocator));
        added_.insert(root);
    }

    // Says that these keys and files no longer count. The permits that this ends are followed no more.
    void withdraw(const Times<Keyid>& keys, const Times<Digest>& files)
    {
        merge(records.withdrawn.keys, keys);
        merge(records.withdrawn.files, files);
        grow();
        std::erase_if(records.permits,
            [&](const FollowedPermit& one)
            {
                const auto ended = keys.find(one.key);
                return ended != keys.end() && ended->second >= one.iat;
            });
    }

    [[nodiscard]] std::optional<ProblemError> commit()
    {
        if (!changed)
            return std::nullopt;
        Vector<PermitList> added(state_->allocator);
        for (const Digest& root : added_)
        {
            const auto& files = lists_.at(root);
            if (files && std::ranges::contains(records.permits, root, &FollowedPermit::root))
                added.push_back({ .root = root, .files = *files });
        }
        if (!state_->offline->keep(records, added))
            return detail::internal_error(*state_);
        return std::nullopt;
    }

  private:
    // The list of what was withdrawn changed: its time grows (L-27.3-4).
    void grow()
    {
        records.withdrawn.iat = std::max(records.withdrawn.iat + 1, now);
        changed               = true;
    }

    // What is missing of a permit's list among the files its device may read.
    [[nodiscard]] std::expected<const Vector<Digest>*, ProblemError> missing_of(
        const FollowedPermit& one, const Readable& allowed, const Vector<Digest>& listed)
    {
        const auto [place, fresh]
            = missing_.try_emplace(std::pair(one.root, &allowed), Vector<Digest>(state_->allocator));
        Vector<Digest>& missing = place->second;
        if (fresh)
        {
            std::ranges::set_difference(listed, allowed.every, std::back_inserter(missing));
            if (missing.empty() && allowed.whole())
            {
                auto& complete = state_->offline_runtime.complete;
                if (complete.size() >= detail::OfflineRuntime::complete_kept)
                    complete.clear();
                complete.emplace(one.root, allowed.root);
            }
        }
        return &missing;
    }

    [[nodiscard]] std::optional<ProblemError> sweep()
    {
        Times<Keyid> keys(state_->allocator);
        Times<Digest> files(state_->allocator);
        // How many files would be listed as withdrawn
        std::size_t total    = records.withdrawn.files.size();
        const auto& complete = state_->offline_runtime.complete;
        const auto is_new    = [&](const Digest& file)
        { return !files.contains(file) && time_of(records.withdrawn.files, file) == nullptr; };
        Vector<FollowedPermit> followed(state_->allocator);
        for (FollowedPermit& one : records.permits)
        {
            if (one.exp < now)
            {
                changed = true;
                continue;
            }
            const Readable* allowed = rights.of(one.device, one.key, one.platform);
            const std::int64_t at   = std::max(now, one.iat);
            if (allowed == nullptr)
            {
                later(keys, one.key, at);
                continue;
            }
            // Each list is compared once with what is read now
            if (allowed->root == one.root
                || (allowed->whole() && complete.contains(std::pair(one.root, allowed->root))))
            {
                followed.push_back(std::move(one));
                continue;
            }
            const auto listed = list(one.root);
            if (!listed)
                return listed.error();
            if (*listed == nullptr) // nobody can say what it opens
            {
                later(keys, one.key, at);
                continue;
            }
            const auto missing = missing_of(one, *allowed, **listed);
            if (!missing)
                return missing.error();
            Vector<Digest> gone(state_->allocator);
            std::ranges::copy_if(
                **missing, std::back_inserter(gone), [&](const Digest& file) { return !rights.away(file); });
            if (gone.empty())
            {
                followed.push_back(std::move(one));
                continue;
            }
            // Held still, for others: it is this device's right that went
            const bool another
                = std::ranges::any_of(gone, [&](const Digest& file) { return rights.held(file); });
            const auto fresh = static_cast<std::size_t>(std::ranges::count_if(gone, is_new));
            if (another || total + fresh > offline_withdrawn_limit)
            {
                later(keys, one.key, at);
                continue;
            }
            total += fresh;
            for (const Digest& file : gone)
                later(files, file, at);
            Vector<Digest> rest(state_->allocator);
            std::ranges::set_difference(**listed, gone, std::back_inserter(rest));
            changed = true;
            if (rest.empty())
                continue;
            one.root = root_of(*state_, rest);
            add(one.root, rest);
            followed.push_back(std::move(one));
        }
        records.permits = std::move(followed);
        if (!keys.empty() || !files.empty())
            withdraw(keys, files);
        // An entry stays until the permits that it ends have all expired (L-27.3-2)
        const std::int64_t before = now - offline_lifetime_most;
        const auto old            = [before](const auto& entry) { return entry.second < before; };
        if (std::erase_if(records.withdrawn.keys, old) + std::erase_if(records.withdrawn.files, old) != 0)
            grow();
        if (std::erase_if(records.cards, [&](const KeptCard& card) { return card.exp < now; }) != 0)
            changed = true;
        return std::nullopt;
    }

    const ServerState* state_;

  public:
    Rights rights;
    OfflineRecords records;
    std::int64_t now;
    bool changed = false; // commit() has something to keep

  private:
    std::pmr::map<Digest, std::optional<Vector<Digest>>> lists_;
    std::pmr::set<Digest> added_;
    std::pmr::map<std::pair<Digest, const Readable*>, Vector<Digest>> missing_;
};

// The value of an account in a permit: drawn the first time, the same after (L-27.1-4).
std::expected<String, ProblemError> account_value(
    const ServerState& state, OfflineRecords& records, std::string_view user)
{
    const auto known = std::ranges::find(records.accounts, user, &PermitAccount::user);
    if (known != records.accounts.end())
        return known->value;
    std::array<std::uint8_t, 16> raw {};
    if (!state.random->fill(raw))
        return std::unexpected(detail::internal_error(state));
    PermitAccount& made = records.accounts.emplace_back();
    made.user.assign(user);
    made.value.assign("a_");
    base64url_encode(raw, made.value);
    return made.value;
}

// Whether the server could still take back a permit of `key`, each device with one having its place in the
// list of what was withdrawn.
bool room_for(const OfflineRecords& records, const Keyid& key, const Allocator& allocator)
{
    if (records.withdrawn.keys.size() + records.permits.size() < offline_withdrawn_limit)
        return true;
    std::pmr::set<Keyid> keys(allocator);
    keys.insert(key);
    for (const auto& entry : records.withdrawn.keys)
        keys.insert(entry.first);
    for (const FollowedPermit& one : records.permits)
        keys.insert(one.key);
    return keys.size() <= offline_withdrawn_limit;
}

// A permit for this caller, and what it states.
std::expected<std::pair<String, PermitClaims>, ProblemError> permit_for(
    const ServerState& state, const Caller& caller, std::string_view platform)
{
    const PublicKey bound        = caller.key.value_or(PublicKey {}); // check_bound() saw one
    const Keyid key              = key_thumbprint(bound);
    const std::uint32_t lifetime = detail::offline_now(state).lifetime;
    const std::scoped_lock lock(state.offline_mutex);
    Change change(state);
    if (auto wrong = change.open(caller))
        return std::unexpected(std::move(*wrong));
    OfflineRecords& records = change.records;
    const Readable none { .every = Vector<Digest>(state.allocator), .root = files_root({}) };
    const Readable* found   = change.rights.of(caller.device_id, key, platform);
    const Readable& allowed = found != nullptr ? *found : none;
    const auto files        = allowed.files();

    // The new one stands for those whose list it holds: it is followed until the last of them ends
    std::int64_t exp   = change.now;
    std::int64_t iat   = change.now;
    std::size_t still  = 0;
    std::int64_t first = std::numeric_limits<std::int64_t>::max(); // the first of those still followed
    Vector<FollowedPermit> followed(state.allocator);
    for (FollowedPermit& one : records.permits)
    {
        bool replaced = one.device == caller.device_id && one.platform == platform;
        if (replaced && one.root != allowed.root)
        {
            const auto listed = change.list(one.root);
            if (!listed)
                return std::unexpected(listed.error());
            replaced = *listed != nullptr && std::ranges::includes(files, **listed);
            if (!replaced)
            {
                ++still;
                first = std::min(first, one.iat);
            }
        }
        if (replaced)
            exp = std::max(exp, one.exp);
        else
            followed.push_back(std::move(one));
    }
    records.permits = std::move(followed);
    if (still >= permits_followed)
    {
        Times<Keyid> keys(state.allocator);
        keys.emplace(key, first);
        change.withdraw(keys, Times<Digest>(state.allocator));
    }
    if (!room_for(records, key, state.allocator))
        return std::unexpected(detail::make_problem(
            state, 503, Code::unavailable, "Too many devices have a permit; try again later."));
    // Later than what ended others, of this device or of these files (L-27.3-3)
    if (const std::int64_t* at = time_of(records.withdrawn.keys, key))
        iat = std::max(iat, *at + 1);
    for (const auto& [file, at] : records.withdrawn.files)
    {
        if (at >= iat && std::ranges::binary_search(files, file))
            iat = at + 1;
    }
    const auto account = account_value(state, records, caller.name);
    if (!account)
        return std::unexpected(account.error());
    PermitClaims claims;
    std::ranges::copy(*account, claims.account_text.begin());
    claims.account_size = account->size();
    claims.count        = files.size();
    claims.iat          = iat;
    claims.exp          = iat + lifetime;
    claims.key          = bound;
    claims.root         = allowed.root;
    if (!files.empty()) // one that lists nothing opens nothing
    {
        change.add(allowed.root, files);
        FollowedPermit& made = records.permits.emplace_back();
        made.device          = caller.device_id;
        made.user            = caller.name;
        made.platform        = platform;
        made.key             = key;
        made.iat             = iat;
        made.exp             = std::max(exp, claims.exp);
        made.root            = allowed.root;
    }
    change.changed = true;
    if (auto wrong = change.commit())
        return std::unexpected(std::move(*wrong));
    auto permit = sign_permit(state.grant_seed, state.uid, claims, state.allocator);
    if (!permit)
        return std::unexpected(detail::internal_error(state));
    return std::pair(std::move(*permit), claims);
}

// The mirrors to name (§ 27.1): those the app gives that a client may ask (L-27.1-5), one at a private
// address for a caller of a private network alone (L-19.7-4), which a proxy's address does not say, 8 at
// most.
Vector<OfflineMirror> mirrors_for(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view platform)
{
    Vector<OfflineMirror> out(state.allocator);
    if (state.offline_app == nullptr)
        return out;
    const String address = detail::plain_address(request.remote, state.allocator);
    const auto named     = state.offline_app->mirrors(
        { .platform = platform, .address = address, .account = caller.name, .device_id = caller.device_id },
        state.allocator);
    if (!named)
        return out;
    const bool near = !request.remote_shared && detail::on_private_network(address);
    for (const OfflineMirror& mirror : *named)
    {
        if (out.size() == offline_mirrors_limit)
            break;
        const std::string_view url = detail::permit_mirror_url(mirror.url);
        if (url.empty())
        {
            state.offline_app->left_out(mirror);
            continue;
        }
        if (const auto parts = split_url(url); near || !detail::on_private_network(parts->host))
        {
            OfflineMirror& one = out.emplace_back();
            one.url.assign(url);
            one.spki = mirror.spki;
        }
    }
    return out;
}

ServerResponse of_the_moment(const ServerState& state, const ServerRequest& request, String&& body)
{
    ServerResponse response = detail::json_response(state, request, std::move(body), 200, false);
    response.headers.set("Cache-Control", "no-store");
    return response;
}

} // namespace

namespace detail
{

OfflineSettings offline_now(const ServerState& state)
{
    if (state.offline == nullptr)
        return { .off = true };
    const std::scoped_lock lock(state.offline_settings_mutex);
    return state.offline_settings;
}

std::string_view offline_settings_problem(const OfflineSettings& settings) noexcept
{
    if (settings.lifetime < offline_lifetime_least || settings.lifetime > offline_lifetime_most)
        return "offline_settings.lifetime is 3600 to 2592000 seconds (SPEC.md 27)";
    return {};
}

bool may_have_permit(const Caller& caller) noexcept
{
    return caller.state == Caller::State::active && caller.key && !caller.device_id.empty();
}

std::optional<ProblemError> check_bound(const ServerState& state, const Caller& caller)
{
    if (caller.state == Caller::State::anonymous)
        return token_problem(state, "A permit is for a paired device: send its token.", false);
    if (!may_have_permit(caller))
        return make_problem(state, 403, Code::forbidden,
            "A permit is for a device whose token is bound to a key: pair this device again, with a key.");
    return std::nullopt;
}

Answer offline_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const std::string_view asked = platform->value_or(std::string_view {});
    const auto made              = permit_for(state, caller, asked);
    if (!made)
        return std::unexpected(made.error());
    const auto& [permit, claims] = *made;
    const auto mirrors           = mirrors_for(state, request, caller, asked);
    String url(state.base, state.allocator);
    url.append("/v1/offline/files/");
    url.append(view(to_hex(claims.root)));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("permit");
    w.string(permit);
    w.key("expires");
    w.string(utc_text(claims.exp, state.allocator));
    w.key("files");
    w.begin_object();
    w.key("url");
    w.string(url);
    w.key("count");
    w.number(claims.count);
    w.end_object();
    if (!mirrors.empty())
    {
        w.key("mirrors");
        w.begin_array();
        for (const OfflineMirror& mirror : mirrors)
        {
            w.begin_object();
            w.key("url");
            w.string(mirror.url);
            if (mirror.spki)
            {
                w.key("spki");
                w.string(view(to_hex(*mirror.spki)));
            }
            w.end_object();
        }
        w.end_array();
    }
    w.end_object();
    return of_the_moment(state, request, std::move(out)); // and of one device (L-27.1-6)
}

Answer offline_files_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view root)
{
    const auto platform = platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const auto digest = digest_from_hex(root);
    std::optional<Vector<Digest>> files;
    if (digest && view(to_hex(*digest)) == root)
    {
        // The list that a permit made now for this caller would have, for this platform or for one that it
        // asked a permit for (L-27.2-1)
        const Keyid key = key_thumbprint(caller.key.value_or(PublicKey {}));
        const std::scoped_lock lock(state.offline_mutex);
        Change change(state);
        if (auto wrong = change.open(caller))
            return std::unexpected(std::move(*wrong));
        std::pmr::set<std::string_view> wanted(state.allocator);
        wanted.insert(platform->value_or(std::string_view {}));
        for (const FollowedPermit& one : change.records.permits)
        {
            if (one.device == caller.device_id)
                wanted.insert(one.platform);
        }
        for (const std::string_view name : wanted)
        {
            const Readable* allowed = change.rights.of(caller.device_id, key, name);
            if (allowed == nullptr || allowed->root != *digest)
                continue;
            const auto list = allowed->files();
            files.emplace(list.begin(), list.end(), state.allocator);
            break;
        }
        if (auto wrong = change.commit())
            return std::unexpected(std::move(*wrong));
    }
    if (!files)
        return std::unexpected(
            not_found(state, "Not the list that a permit of this device would have now: ask for a new one."));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("files");
    w.begin_array();
    for (const Digest& file : *files)
        w.string(view(to_hex(file)));
    w.end_array();
    w.end_object();
    ServerResponse response = json_response(state, request, std::move(out));
    response.headers.set("Cache-Control", "private, max-age=31536000, immutable"); // its address names it
    return response;
}

Answer offline_withdrawn_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const std::scoped_lock lock(state.offline_mutex);
    Change change(state);
    if (auto wrong = change.open(caller))
        return std::unexpected(std::move(*wrong));
    if (auto wrong = change.commit())
        return std::unexpected(std::move(*wrong));
    OfflineRuntime& runtime    = state.offline_runtime;
    const Withdrawn& withdrawn = change.records.withdrawn;
    if (runtime.signed_iat != withdrawn.iat)
    {
        auto text = sign_withdrawn(state.grant_seed, state.uid, withdrawn, state.allocator);
        if (!text)
            return std::unexpected(internal_error(state));
        runtime.signed_text = std::move(*text);
        runtime.signed_iat  = withdrawn.iat;
    }
    return json_response(state, request, String(runtime.signed_text, state.allocator));
}

Answer offline_card_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method == "DELETE") // the console shares no more (L-27.5-3)
    {
        const std::scoped_lock lock(state.offline_mutex);
        Change change(state);
        if (auto wrong = change.read())
            return std::unexpected(std::move(*wrong));
        change.changed = std::erase_if(change.records.cards,
                             [&](const KeptCard& card) { return card.device == caller.device_id; })
            != 0;
        if (auto wrong = change.commit())
            return std::unexpected(std::move(*wrong));
        return no_content(state, request);
    }
    const OfflineSettings settings = offline_now(state);
    if (!settings.peers) // L-27.5-1
        return std::unexpected(
            make_problem(state, 403, Code::forbidden, "This server does not let consoles give files."));
    const auto prepared = request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto document = json::parse(prepared->text, prepared->options.limits, state.allocator.resource());
    if (!document)
        return std::unexpected(bad_request(state, "The body is not a document this server can read."));
    const auto text = [&](std::string_view key)
    {
        const json::Value* value = document->root().find(key);
        return value != nullptr && value->is_string() ? value->text() : std::string_view {};
    };
    const std::string_view peer = text("peer");
    const auto spki             = digest_from_hex(text("spki"));
    if (!is_peer_uid(peer) || !spki || view(to_hex(*spki)) != text("spki"))
        return std::unexpected(bad_request(
            state, "peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits."));
    CardClaims claims;
    {
        const std::scoped_lock lock(state.offline_mutex);
        Change change(state);
        if (auto wrong = change.read())
            return std::unexpected(std::move(*wrong));
        claims.iat              = change.now;
        claims.exp              = change.now + settings.lifetime;
        std::int64_t kept       = claims.exp;
        std::size_t mine        = 0;
        bool taken              = false;
        Vector<KeptCard>& cards = change.records.cards;
        std::erase_if(cards, [&](const KeptCard& card) { return card.exp < change.now; });
        for (const KeptCard& card : cards)
        {
            const bool own = card.device == caller.device_id;
            if (card.peer != peer)
                mine += own ? 1 : 0;
            else if (own)
                kept = std::max(kept, card.exp);
            else
                taken = true;
        }
        if (taken || mine >= cards_kept) // L-27.5-2, without a word of whose it is (L-27.5-4)
            return std::unexpected(make_problem(state, 409, Code::conflict,
                "Another device has a card for this peer, or this one has too many."));
        std::erase_if(cards, [&](const KeptCard& card) { return card.peer == peer; });
        KeptCard& made = cards.emplace_back();
        made.peer.assign(peer);
        made.device    = caller.device_id;
        made.exp       = kept;
        change.changed = true;
        if (auto wrong = change.commit())
            return std::unexpected(std::move(*wrong));
    }
    std::ranges::copy(peer, claims.peer.begin());
    claims.spki     = *spki;
    const auto card = sign_card(state.grant_seed, state.uid, claims, state.allocator);
    if (!card)
        return std::unexpected(internal_error(state));
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("card");
    w.string(*card);
    w.key("expires");
    w.string(utc_text(claims.exp, state.allocator));
    w.end_object();
    return of_the_moment(state, request, std::move(out));
}

Result<void> forget_offline(const ServerState& state, std::string_view user)
{
    if (state.offline == nullptr)
        return {};
    const std::scoped_lock lock(state.offline_mutex);
    auto records = state.offline->records(state.allocator);
    if (!records)
        return std::unexpected(records.error());
    if (std::erase_if(records->accounts, [&](const PermitAccount& one) { return one.user == user; }) == 0)
        return {};
    return state.offline->keep(*records, {});
}

} // namespace detail

OfflineSettings Server::offline_settings() const
{
    return detail::offline_now(*state_);
}

Result<void> Server::set_offline_settings(const OfflineSettings& settings) const
{
    if (state_->offline == nullptr)
        return fail(Category::usage, "this server signs no permit: it has no ServerOptions::offline");
    if (const auto problem = detail::offline_settings_problem(settings); !problem.empty())
        return fail(Category::usage, problem);
    const std::scoped_lock lock(state_->offline_settings_mutex);
    state_->offline_settings = settings;
    return {};
}

} // namespace lantern
