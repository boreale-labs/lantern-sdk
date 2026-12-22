// Messages between an account and the administrators (SPEC.md § 5.9).
#include <algorithm>

#include <lantern/encoding.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"
#include "text_internal.hpp"

namespace lantern
{

namespace
{

using detail::Answer;
using detail::Caller;
using detail::ProblemError;
using detail::ServerState;

constexpr std::int64_t day_seconds       = 86400;
constexpr std::uint32_t minute_seconds   = 60;
constexpr std::size_t message_id_bytes   = 9;
constexpr std::size_t client_id_bytes    = 18;
constexpr std::string_view server_level  = "info";
constexpr std::string_view urgent_level  = "important";
constexpr std::string_view title_kind    = "title";
constexpr std::string_view homebrew_kind = "homebrew";
// The parts of an administrator's message that this toolkit does not take yet, so does not announce, and what
// no administrator writes (L-5.9-49): refused, never dropped in silence (L-5.9-26).
constexpr std::array<std::string_view, 6> untaken { "display", "rich", "image", "actions", "targeted",
    "targets" };

constexpr bool is_letter(char c) noexcept
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

constexpr bool is_digit(char c) noexcept
{
    return c >= '0' && c <= '9';
}

// `^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`
bool is_language_tag(std::string_view tag) noexcept
{
    for (bool first = true;; first = false)
    {
        const std::size_t end       = std::min(tag.find('-'), tag.size());
        const std::string_view part = tag.substr(0, end);
        if (part.size() < (first ? 2U : 1U) || part.size() > 8
            || !std::ranges::all_of(part, [&](char c) { return is_letter(c) || (!first && is_digit(c)); }))
            return false;
        if (end == tag.size())
            return true;
        tag.remove_prefix(end + 1);
    }
}

// `^[a-z][a-z0-9_]{0,31}$`: a word of a vocabulary that later versions extend.
bool is_word(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32 && text[0] >= 'a' && text[0] <= 'z'
        && std::ranges::all_of(
            text, [](char c) { return (c >= 'a' && c <= 'z') || is_digit(c) || c == '_'; });
}

bool is_title_of(std::string_view platform, std::string_view title_id)
{
    const Profile* profile = find_profile(platform);
    return is_core_id(title_id)
        && (profile == nullptr || profile->title_id == nullptr || profile->title_id(title_id));
}

// A message's text members as a document gives them: absent, or a view of the document.
struct Written
{
    std::optional<std::string_view> client_id;
    std::optional<std::string_view> body;
    std::optional<std::string_view> language;
    std::optional<std::string_view> reply_to;
    std::optional<StoredSubject> subject;
    // The administrators' alone
    std::optional<std::string_view> user;
    bool everyone = false;
    std::string_view level;
    std::optional<std::string_view> author;
    std::optional<std::int64_t> expires;
};

using Problem = std::optional<ProblemError>;

// A member, or nothing: `null` is as absent.
const json::Value* member(const json::Value& root, std::string_view key)
{
    const json::Value* value = root.find(key);
    return value != nullptr && value->kind() != json::Kind::null ? value : nullptr;
}

Problem read_text(const ServerState& state, const json::Value& root, std::string_view key,
    std::optional<std::string_view>& out)
{
    const json::Value* value = member(root, key);
    if (value == nullptr)
        return std::nullopt;
    if (!value->is_string())
    {
        String why(key, state.allocator);
        why.append(" is a text.");
        return detail::bad_request(state, why);
    }
    out = value->text();
    return std::nullopt;
}

// The subject a message is given: its form alone is checked, never whether the library has it (L-5.9-12). A
// kind of a later version is left out while the message goes; one not of its form is a 400.
Problem read_subject(const ServerState& state, const json::Value& root, std::optional<StoredSubject>& out)
{
    const json::Value* value = member(root, "subject");
    if (value == nullptr)
        return std::nullopt;
    const auto text = [&](std::string_view key) -> std::string_view
    {
        const json::Value* found = value->is_object() ? value->find(key) : nullptr;
        return found != nullptr && found->is_string() ? found->text() : std::string_view {};
    };
    const std::string_view kind     = text("kind");
    const std::string_view platform = text("platform");
    if (is_platform_name(platform))
    {
        const std::string_view title_id = text("title_id");
        const std::string_view homebrew = text("homebrew");
        const bool title                = kind == title_kind && is_title_of(platform, title_id);
        if (title || (kind == homebrew_kind && is_homebrew_id(homebrew)))
        {
            StoredSubject& subject = out.emplace(state.allocator);
            subject.kind           = kind;
            subject.platform       = platform;
            subject.ident          = title ? title_id : homebrew;
            return std::nullopt;
        }
    }
    if (is_word(kind) && kind != title_kind && kind != homebrew_kind)
        return std::nullopt;
    return detail::bad_request(
        state, "subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.");
}

// What a writer gives; the texts are the document's.
Problem read_written(const ServerState& state, const json::Value& root, Written& out)
{
    for (const auto& [key, text] : { std::pair { std::string_view("client_id"), &out.client_id },
             std::pair { std::string_view("body"), &out.body },
             std::pair { std::string_view("language"), &out.language },
             std::pair { std::string_view("reply_to"), &out.reply_to } })
    {
        if (auto wrong = read_text(state, root, key, *text))
            return wrong;
    }
    return read_subject(state, root, out.subject);
}

// What the administrators give besides.
Problem read_administered(const ServerState& state, const json::Value& root, Written& out)
{
    for (const auto key : untaken)
    {
        if (const json::Value* part = member(root, key); part != nullptr && part->kind() != json::Kind::null)
            return detail::bad_request(state,
                "This server takes no display, rich, image, actions, targeted or targets in a message "
                "(SPEC.md § 5.9).");
    }
    std::optional<std::string_view> level;
    std::optional<std::string_view> expires;
    for (const auto& [key, text] :
        { std::pair { std::string_view("user"), &out.user }, std::pair { std::string_view("level"), &level },
            std::pair { std::string_view("author"), &out.author },
            std::pair { std::string_view("expires"), &expires } })
    {
        if (auto wrong = read_text(state, root, key, *text))
            return wrong;
    }
    if (const json::Value* everyone = member(root, "everyone"); everyone != nullptr)
    {
        if (everyone->kind() != json::Kind::boolean || !everyone->boolean())
            return detail::bad_request(state, "everyone is true, or left out.");
        out.everyone = true;
    }
    out.level = level.value_or(server_level);
    if (expires)
    {
        out.expires = detail::parse_time(*expires);
        if (!out.expires)
            return detail::bad_request(state, "expires is an RFC 3339 time in the future.");
    }
    return std::nullopt;
}

// A message as its writer gives it; 400 or 413 when its text is not one (L-5.9-6).
std::expected<StoredMessage, ProblemError> draft_of(const ServerState& state, const Written& written)
{
    if (!written.client_id || !is_client_id(*written.client_id))
        return std::unexpected(detail::bad_request(
            state, "client_id is 16 to 64 letters, digits, _ and -, drawn for this message."));
    if (!written.body || !is_message_text(*written.body))
        return std::unexpected(detail::bad_request(
            state, "body is a plain text, not blank, its only control character the line feed."));
    if (written.body->size() > state.message_limits.size)
    {
        String why("A message is ", state.allocator);
        why.append(detail::number_text(state.message_limits.size, state.allocator));
        why.append(" bytes of UTF-8 at most.");
        return std::unexpected(detail::make_problem(state, 413, Code::too_large, why));
    }
    if (written.language && !is_language_tag(*written.language))
        return std::unexpected(
            detail::bad_request(state, "language is a language tag, such as fr or pt-BR."));
    if (written.reply_to && written.reply_to->empty())
        return std::unexpected(
            detail::bad_request(state, "reply_to is a message of this conversation (SPEC.md § 5.9)."));
    std::array<std::uint8_t, message_id_bytes> raw {};
    if (!state.random->fill(raw))
        return std::unexpected(detail::internal_error(state));
    StoredMessage draft(state.allocator);
    draft.id.assign("m_");
    base64url_encode(raw, draft.id);
    draft.client_id = *written.client_id;
    draft.created   = state.clock->unix_seconds();
    draft.body      = *written.body;
    draft.language  = written.language.value_or(std::string_view {});
    draft.reply_to  = written.reply_to.value_or(std::string_view {});
    draft.subject   = with_allocator(written.subject, state.allocator);
    return draft;
}

// Without what is past its time, whether it was erased yet or not (L-5.9-19).
void keep_live(const ServerState& state, Vector<StoredMessage>& messages)
{
    const std::int64_t now   = state.clock->unix_seconds();
    const std::int64_t since = now - state.message_limits.days * day_seconds;
    std::erase_if(messages, [&](const StoredMessage& message)
        { return message.created <= since || (message.expires && *message.expires <= now); });
}

// Erases what is past its time, once a minute at most unless `now`. The caller holds the messages' mutex.
Result<void> purge(const ServerState& state, bool at_once)
{
    const std::int64_t now              = state.clock->unix_seconds();
    std::optional<std::int64_t>& purged = state.message_runtime.purged;
    if (!at_once && purged && now >= *purged && now - *purged < minute_seconds)
        return {};
    if (auto done = state.messages->purge(now - state.message_limits.days * day_seconds, now); !done)
        return done;
    purged = now;
    return {};
}

// What an account sees, the oldest first. The caller holds the messages' mutex.
Result<Vector<StoredMessage>> view_of(const ServerState& state, std::string_view user)
{
    if (auto done = purge(state, false); !done)
        return std::unexpected(done.error());
    auto found = state.messages->view(user, state.allocator);
    if (found)
        keep_live(state, *found);
    return found;
}

// What the administrators see, the oldest first. The caller holds the messages' mutex.
Result<Vector<StoredMessage>> every_of(const ServerState& state, std::string_view user)
{
    if (auto done = purge(state, false); !done)
        return std::unexpected(done.error());
    auto found = state.messages->every(user, state.allocator);
    if (found)
        keep_live(state, *found);
    return found;
}

struct Kept
{
    StoredMessage message;
    bool made = false;
};

// Keeps a draft. The same `client_id` again gives the message already kept, and counts for nothing
// (L-5.9-9); with another content, it is a 409 (L-5.9-10). `to`: an announcement's accounts.
std::expected<Kept, ProblemError> keep(
    const ServerState& state, const StoredMessage& draft, std::span<const String> to)
{
    const auto replayed = [&](StoredMessage&& old) -> std::expected<Kept, ProblemError>
    {
        if (!old.same_content(draft))
            return std::unexpected(detail::make_problem(
                state, 409, Code::conflict, "This client_id is another message's (SPEC.md § 5.9)."));
        return Kept { std::move(old), false };
    };
    const std::scoped_lock lock(state.messages_mutex);
    if (!purge(state, true))
        return std::unexpected(detail::internal_error(state));
    auto old = state.messages->find(draft.from_server, draft.by, draft.client_id, state.allocator);
    if (!old)
        return std::unexpected(detail::internal_error(state));
    if (*old)
        return replayed(std::move(**old));
    if (!draft.reply_to.empty())
    {
        const auto conversation
            = draft.from_server ? every_of(state, draft.user) : view_of(state, draft.user);
        if (!conversation)
            return std::unexpected(detail::internal_error(state));
        if (!std::ranges::contains(*conversation, draft.reply_to, &StoredMessage::id))
            return std::unexpected(
                detail::bad_request(state, "reply_to is a message of this conversation (SPEC.md § 5.9)."));
    }
    if (!draft.from_server) // all its devices together (L-5.9-13)
    {
        const MessageLimits& limits     = state.message_limits;
        detail::MessageRuntime& runtime = state.message_runtime;
        const std::int64_t now          = state.clock->unix_seconds();
        const auto wait                 = [&](bool record)
        {
            return std::max(detail::rate_wait(runtime.minute_hits, runtime.minute_swept, draft.by,
                                limits.per_minute, minute_seconds, now, record, state.allocator),
                detail::rate_wait(runtime.day_hits, runtime.day_swept, draft.by, limits.per_day,
                    static_cast<std::uint32_t>(day_seconds), now, record, state.allocator));
        };
        if (const std::int64_t seconds = wait(false); seconds > 0)
        {
            String why("At most ", state.allocator);
            why.append(detail::number_text(limits.per_minute, state.allocator));
            why.append(" messages a minute and ");
            why.append(detail::number_text(limits.per_day, state.allocator));
            why.append(" a day.");
            return std::unexpected(detail::slow_problem(state, seconds, why));
        }
        (void)wait(true);
    }
    auto kept = state.messages->add(draft, to, state.allocator);
    if (!kept)
        return std::unexpected(detail::internal_error(state));
    if (kept->id != draft.id) // another process kept it meanwhile
        return replayed(std::move(*kept));
    if (!state.messages->trim(draft.user, state.message_limits.kept))
        return std::unexpected(detail::internal_error(state));
    return Kept { std::move(*kept), true };
}

// The event `message` (§ 18.2), never with the text. A count that cannot be read leaves its account out: the
// message itself is kept.
void tell(const ServerState& state, std::span<const String> users, const StoredMessage* message)
{
    if (!state.events)
        return;
    Vector<detail::UnreadCount> counts(state.allocator);
    for (const String& user : users)
    {
        const auto found = detail::message_counts(state, user);
        if (!found)
            continue;
        detail::UnreadCount& count = counts.emplace_back();
        count.user                 = user;
        count.unread               = found->unread;
    }
    detail::record_message_event(state, message, counts);
}

std::expected<Kept, ProblemError> write_as_server(
    const ServerState& state, const Written& written, std::string_view by)
{
    if (written.user.has_value() == written.everyone)
        return std::unexpected(detail::bad_request(
            state, "Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9)."));
    Vector<String> to(state.allocator);
    if (written.user)
    {
        const auto account = state.accounts->account(*written.user, state.allocator);
        if (!account)
            return std::unexpected(detail::internal_error(state));
        if (!*account)
        {
            String why("No account named ", state.allocator);
            why.append(is_account_name(*written.user) ? *written.user : std::string_view("that"));
            why.push_back('.');
            return std::unexpected(detail::bad_request(state, why));
        }
        to.emplace_back(*written.user);
    }
    if (written.level != server_level && written.level != urgent_level)
        return std::unexpected(detail::bad_request(state, "level is info or important."));
    const std::string_view author = detail::stripped(written.author.value_or(std::string_view {}));
    if (written.author && !detail::is_name_text(author))
        return std::unexpected(detail::bad_request(
            state, "author is the name to sign with, 512 bytes at most, without control characters."));
    if (written.expires && *written.expires <= state.clock->unix_seconds())
        return std::unexpected(detail::bad_request(state, "expires is an RFC 3339 time in the future."));
    auto draft = draft_of(state, written);
    if (!draft)
        return std::unexpected(std::move(draft.error()));
    if (written.everyone && written.reply_to)
        return std::unexpected(detail::bad_request(
            state, "An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9)."));
    draft->from_server = true;
    draft->by          = by;
    draft->user        = written.user.value_or(std::string_view {});
    draft->level       = written.level;
    draft->author      = author;
    draft->expires     = written.expires;
    if (written.everyone)
    {
        // The accounts that exist now (L-5.9-17)
        const auto accounts = state.accounts->accounts(state.allocator);
        if (!accounts)
            return std::unexpected(detail::internal_error(state));
        for (const StoredAccount& account : *accounts)
            to.push_back(account.name);
    }
    auto kept
        = keep(state, *draft, written.everyone ? std::span<const String>(to) : std::span<const String> {});
    if (kept && kept->made)
        tell(state, to, &kept->message);
    return kept;
}

// What the subjects of messages are for one caller: read from the library once, when a message has one.
class Subjects
{
  public:
    static std::expected<Subjects, ProblemError> of(
        const ServerState& state, const Caller& caller, std::span<const StoredMessage> messages)
    {
        Subjects out(state.allocator);
        out.named_   = !detail::check_scope(state, caller, "library").has_value();
        bool title   = false;
        bool package = false;
        for (const StoredMessage& message : messages)
        {
            title   = title || (message.subject && message.subject->kind == title_kind);
            package = package || (message.subject && message.subject->kind == homebrew_kind);
        }
        if (!title && !package)
            return out;
        auto filter = detail::CapFilter::of(state, caller);
        if (!filter)
            return std::unexpected(std::move(filter.error()));
        out.filter_ = std::move(*filter);
        if (title && state.library->offers_titles())
        {
            auto titles = state.library->titles({}, state.allocator);
            if (!titles)
                return std::unexpected(detail::internal_error(state));
            out.titles_ = std::move(*titles);
        }
        if (title)
        {
            auto apps = state.library->apps(AppsFilter {}, state.allocator);
            if (!apps)
                return std::unexpected(detail::internal_error(state));
            out.apps_ = std::move(*apps);
        }
        if (package && state.library->offers_homebrew())
        {
            auto entries = state.library->homebrew({}, state.allocator);
            if (!entries)
                return std::unexpected(detail::internal_error(state));
            out.homebrew_ = std::move(*entries);
        }
        return out;
    }

    // `subject` of a message, with its name when the library has it and the caller may read it (L-5.9-12);
    // nothing when a rating cap would hide it, or would if the library had it (L-5.9-20).
    void write(json::Writer& w, const StoredSubject& subject) const
    {
        const bool title = subject.kind == title_kind;
        std::string_view name;
        bool hidden = false;
        if (title)
        {
            name   = title_name(subject);
            hidden = filter_.hides_title(subject.platform, subject.ident);
        }
        else
        {
            const auto entry = std::ranges::find_if(homebrew_,
                [&](const Homebrew& h) { return h.platform == subject.platform && h.id == subject.ident; });
            if (entry != homebrew_.end())
            {
                name   = entry->name;
                hidden = filter_.hides(entry->ratings);
            }
        }
        if (filter_.active() && (hidden || name.empty()))
            return;
        w.key("subject");
        w.begin_object();
        w.key("kind");
        w.string(subject.kind);
        w.key("platform");
        w.string(subject.platform);
        w.key(title ? "title_id" : "homebrew");
        w.string(subject.ident);
        if (named_ && !name.empty())
        {
            w.key("name");
            w.string(name);
        }
        w.end_object();
    }

  private:
    explicit Subjects(const Allocator& allocator)
        : filter_(allocator)
        , titles_(allocator)
        , apps_(allocator)
        , homebrew_(allocator)
    {
    }

    [[nodiscard]] std::string_view title_name(const StoredSubject& subject) const
    {
        for (const Title& title : titles_)
        {
            if (title.platform == subject.platform && title.title_id == subject.ident)
                return title.name;
        }
        for (const App& app : apps_)
        {
            if (app.platform == subject.platform && app.title_id == subject.ident && !app.name.empty())
                return app.name;
        }
        return {};
    }

    bool named_ = false;
    detail::CapFilter filter_;
    Vector<Title> titles_;
    Vector<App> apps_;
    Vector<Homebrew> homebrew_;
};

// A message as its account sees it, or, `admin`, as the administrators do: with whose conversation it is, and
// without what the account read.
void write_message_members(json::Writer& w, const StoredMessage& message, const Subjects& subjects,
    bool admin, std::uint64_t read, const Allocator& allocator)
{
    const auto text = [&](std::string_view key, std::string_view value)
    {
        if (value.empty())
            return;
        w.key(key);
        w.string(value);
    };
    text("id", message.id);
    text("from", message.from_server ? "server" : "account");
    text("created", detail::utc_text(message.created, allocator));
    text("body", message.body);
    text("author", message.author);
    text("language", message.language);
    text("reply_to", message.reply_to);
    if (message.expires)
        text("expires", detail::utc_text(*message.expires, allocator));
    text("device", message.device);
    if (message.user.empty())
    {
        w.key("announcement");
        w.boolean(true);
    }
    else if (admin)
    {
        text("user", message.user);
    }
    if (message.from_server)
    {
        text("level", message.level.empty() ? server_level : std::string_view(message.level));
        if (!admin)
        {
            w.key("read");
            w.boolean(message.seq <= read);
        }
    }
    if (message.subject)
        subjects.write(w, *message.subject);
}

// The newest first; `unread` for an account alone.
Answer messages_page(const ServerState& state, const ServerRequest& request, const Caller& caller,
    const Vector<StoredMessage>& found, std::string_view user, bool admin)
{
    const auto subjects = Subjects::of(state, caller, found);
    if (!subjects)
        return std::unexpected(subjects.error());
    std::uint64_t read = 0;
    if (!admin)
    {
        const auto mark = state.messages->read_up_to(user);
        if (!mark)
            return std::unexpected(detail::internal_error(state));
        read = *mark;
    }
    Vector<detail::SortKey> keys(state.allocator);
    for (const StoredMessage& message : found)
        keys.push_back(detail::key_of(-static_cast<std::int64_t>(message.seq), message.id, state.allocator));
    const auto unread = static_cast<std::uint64_t>(std::ranges::count_if(
        found, [&](const StoredMessage& message) { return message.from_server && message.seq > read; }));
    const std::array<std::string_view, 2> parts { admin ? "admin-messages" : "messages", user };
    return detail::page_of(
        state, request, keys, detail::scope_of(parts, state.allocator), [&](json::Writer& w, std::size_t i)
        { write_message_members(w, found[i], *subjects, admin, read, state.allocator); },
        [&](json::Writer& w)
        {
            if (admin)
                return;
            w.key("unread");
            w.number(unread);
        });
}

Answer message_answer(const ServerState& state, const ServerRequest& request, const Caller& caller,
    const Kept& kept, bool admin)
{
    const auto subjects = Subjects::of(state, caller, std::span(&kept.message, 1));
    if (!subjects)
        return std::unexpected(subjects.error());
    std::uint64_t read = 0;
    if (!admin && kept.message.from_server)
    {
        const auto mark = state.messages->read_up_to(caller.name);
        if (!mark)
            return std::unexpected(detail::internal_error(state));
        read = *mark;
    }
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    write_message_members(w, kept.message, *subjects, admin, read, state.allocator);
    w.end_object();
    const std::uint16_t status = kept.made ? 201 : 200;
    return detail::json_response(state, request, std::move(out), status, false);
}

// A message the account sees, or a 404. The caller holds the messages' mutex.
std::expected<StoredMessage, ProblemError> in_view(
    const ServerState& state, std::string_view user, std::string_view id)
{
    auto seen = view_of(state, user);
    if (!seen)
        return std::unexpected(detail::internal_error(state));
    const auto found = std::ranges::find(*seen, id, &StoredMessage::id);
    if (found == seen->end())
        return std::unexpected(detail::not_found(state, "No such message."));
    return std::move(*found);
}

} // namespace

namespace detail
{

Result<MessageCounts> message_counts(const ServerState& state, std::string_view user)
{
    const std::scoped_lock lock(state.messages_mutex);
    const auto seen = view_of(state, user);
    if (!seen)
        return std::unexpected(seen.error());
    const auto read = state.messages->read_up_to(user);
    if (!read)
        return std::unexpected(read.error());
    MessageCounts counts;
    counts.seen   = seen->size();
    counts.unread = static_cast<std::uint64_t>(std::ranges::count_if(
        *seen, [&](const StoredMessage& message) { return message.from_server && message.seq > *read; }));
    return counts;
}

Answer messages_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method != "POST")
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto found = view_of(state, caller.name);
        if (!found)
            return std::unexpected(internal_error(state));
        return messages_page(state, request, caller, *found, caller.name, false);
    }
    const auto prepared = request_document(state, request, 0, true);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto document = json::parse(prepared->text, prepared->options.limits, state.allocator.resource());
    if (!document)
        return std::unexpected(bad_request(state, "The body is not a document this server can read."));
    // level, expires, author, announcement and device are not the account's to give (L-5.9-4, L-5.9-11)
    Written written;
    if (auto wrong = read_written(state, document->root(), written))
        return std::unexpected(std::move(*wrong));
    auto draft = draft_of(state, written);
    if (!draft)
        return std::unexpected(std::move(draft.error()));
    draft->by       = caller.name;
    draft->user     = caller.name;
    draft->device   = caller.device;
    const auto kept = keep(state, *draft, {});
    if (!kept)
        return std::unexpected(kept.error());
    if (kept->made)
        tell(state, std::span(&caller.name, 1), &kept->message);
    return message_answer(state, request, caller, *kept, false);
}

Answer messages_read_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    const auto prepared = request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    auto bound = read_document<MessageRead>(prepared->text, known_schema, prepared->options,
        [](BindContext& c, MessageRead& value) { return bind(c, value); });
    if (!bound || !*bound || (*bound)->up_to.empty())
        return std::unexpected(bad_request(state, "up_to is the id of the last message read."));
    bool changed = false;
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto message = in_view(state, caller.name, (*bound)->up_to);
        if (!message)
            return std::unexpected(message.error());
        const auto marked = state.messages->mark_read(caller.name, message->seq);
        if (!marked)
            return std::unexpected(internal_error(state));
        changed = *marked;
    }
    if (changed)
        tell(state, std::span(&caller.name, 1), nullptr);
    return no_content(state, request);
}

Answer message_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id)
{
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto message = in_view(state, caller.name, id);
        if (!message)
            return std::unexpected(message.error());
        if (!state.messages->hide(caller.name, message->id))
            return std::unexpected(internal_error(state));
    }
    tell(state, std::span(&caller.name, 1), nullptr);
    return no_content(state, request);
}

Answer admin_messages_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method != "POST")
    {
        const std::string_view user = request.param("user").value_or(std::string_view {});
        const std::scoped_lock lock(state.messages_mutex);
        const auto found = every_of(state, user);
        if (!found)
            return std::unexpected(internal_error(state));
        return messages_page(state, request, caller, *found, user, true);
    }
    const auto prepared = request_document(state, request, 0, true);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto document = json::parse(prepared->text, prepared->options.limits, state.allocator.resource());
    if (!document)
        return std::unexpected(bad_request(state, "The body is not a document this server can read."));
    Written written;
    if (auto wrong = read_written(state, document->root(), written))
        return std::unexpected(std::move(*wrong));
    if (auto wrong = read_administered(state, document->root(), written))
        return std::unexpected(std::move(*wrong));
    const auto kept = write_as_server(state, written, caller.name);
    if (!kept)
        return std::unexpected(kept.error());
    return message_answer(state, request, caller, *kept, true);
}

} // namespace detail

Result<StoredMessage> Server::write_message(const ServerMessage& message, const Allocator& allocator) const
{
    const ServerState& state = *state_;
    if (state.messages == nullptr)
        return fail(Category::usage, "the server keeps no messages");
    const auto given = [](std::string_view text)
    { return text.empty() ? std::nullopt : std::optional<std::string_view>(text); };
    String drawn(state.allocator);
    if (message.client_id.empty())
    {
        std::array<std::uint8_t, client_id_bytes> raw {};
        if (auto filled = state.random->fill(raw); !filled)
            return std::unexpected(filled.error());
        base64url_encode(raw, drawn);
    }
    if (const auto& subject = message.subject; subject
        && (!is_platform_name(subject->platform)
            || !(subject->kind == title_kind
                    ? is_title_of(subject->platform, subject->ident)
                    : subject->kind == homebrew_kind && is_homebrew_id(subject->ident))))
        return fail(Category::usage, "a subject is a title's or a homebrew's id on a platform");
    Written written;
    written.client_id = drawn.empty() ? message.client_id : std::string_view(drawn);
    written.body      = message.body;
    written.language  = given(message.language);
    written.reply_to  = given(message.reply_to);
    written.subject   = with_allocator(message.subject, state.allocator);
    written.user      = given(message.user);
    written.everyone  = message.everyone;
    written.level     = message.level;
    written.author    = given(message.author);
    written.expires   = message.expires;
    auto kept         = write_as_server(state, written, message.by);
    if (!kept)
        return fail(kept.error().status >= 500 ? Category::storage : Category::usage, kept.error().detail);
    return StoredMessage(std::move(kept->message), allocator);
}

Result<Vector<StoredMessage>> Server::messages(std::string_view user, const Allocator& allocator) const
{
    if (state_->messages == nullptr)
        return fail(Category::usage, "the server keeps no messages");
    const std::scoped_lock lock(state_->messages_mutex);
    auto found = every_of(*state_, user);
    if (!found)
        return found;
    return Vector<StoredMessage>(std::move(*found), allocator);
}

} // namespace lantern
