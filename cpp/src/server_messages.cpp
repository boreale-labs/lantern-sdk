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

constexpr std::int64_t day_seconds        = 86400;
constexpr std::uint32_t minute_seconds    = 60;
constexpr std::size_t message_id_bytes    = 9;
constexpr std::size_t client_id_bytes     = 18;
constexpr std::size_t targets_limit       = 64; // the most consoles a message's document names
constexpr std::string_view server_level   = "info";
constexpr std::string_view title_kind     = "title";
constexpr std::string_view homebrew_kind  = "homebrew";
constexpr std::string_view unknown_choice = "choice is the id of one of the message's choices.";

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

// The time of an answer or of a view: to the minute.
constexpr std::int64_t minute_of(std::int64_t now) noexcept
{
    return now - now % minute_seconds;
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
    detail::GivenParts parts;
    // The consoles telemetry chose, which no document gives (L-5.9-49); null for a message it did not choose
    const Vector<StoredTarget>* targets = nullptr;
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
        const bool title                = kind == title_kind && is_title_id(platform, title_id);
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
    if (root.find("targeted") != nullptr || root.find("targets") != nullptr) // L-5.9-49
        return detail::bad_request(
            state, "A message says that telemetry chose it when this server chose by it (SPEC.md § 5.9).");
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
    if (const auto why = detail::read_parts(root, out.parts, state.allocator))
        return detail::bad_request(state, *why);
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
    if (auto done = detail::sweep_message_images(state); !done)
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
    if (!kept && draft.image && kept.error().category() == Category::usage)
        return std::unexpected(detail::bad_request(
            state, "image names an image sent before: send its bytes first (SPEC.md § 5.9)."));
    if (!kept)
        return std::unexpected(detail::internal_error(state));
    if (kept->id != draft.id) // another process kept it meanwhile
        return replayed(std::move(*kept));
    if (!state.messages->trim(draft.user, state.message_limits.kept) || !detail::sweep_message_images(state))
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
        count.quiet                = found->quiet;
    }
    detail::record_message_event(state, message, counts);
}

// A message of the server once kept, and the accounts to tell of it when it is new.
struct Posted
{
    Kept kept;
    Vector<String> to;
};

std::expected<Posted, ProblemError> post_as_server(
    const ServerState& state, Written& written, std::string_view by)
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
    const detail::OfferedParts offered = detail::parts_now(state);
    if (!offered.has_level(written.level))
        return std::unexpected(detail::bad_request(
            state, offered.quiet ? "level is quiet, info or important." : "level is info or important."));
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
    detail::GivenParts& parts = written.parts;
    if (const auto why = detail::check_parts(
            parts, offered, draft->body, written.level, written.expires.has_value(), state.allocator))
        return std::unexpected(detail::bad_request(state, *why));
    draft->display = parts.display.value_or(std::string_view {});
    draft->image   = parts.image;
    if (parts.rich)
        draft->rich = std::move(*parts.rich);
    if (parts.actions)
        draft->actions = std::move(*parts.actions);
    draft->from_server = true;
    draft->by          = by;
    draft->user        = written.user.value_or(std::string_view {});
    draft->level       = written.level;
    draft->author      = author;
    draft->expires     = written.expires;
    if (written.targets != nullptr)
    {
        draft->targeted = true;
        draft->targets  = *written.targets;
    }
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
    if (!kept)
        return std::unexpected(std::move(kept.error()));
    return Posted { std::move(*kept), std::move(to) };
}

std::expected<Kept, ProblemError> write_as_server(
    const ServerState& state, Written& written, std::string_view by)
{
    auto posted = post_as_server(state, written, by);
    if (!posted)
        return std::unexpected(std::move(posted.error()));
    if (posted->kept.made)
        tell(state, posted->to, &posted->kept.message);
    return std::move(posted->kept);
}

// A message of the server's own pages; the texts are `message`'s.
Result<Written> written_of(const ServerState& state, const ServerMessage& message)
{
    const auto given = [](std::string_view text)
    { return text.empty() ? std::nullopt : std::optional<std::string_view>(text); };
    if (const auto& subject = message.subject; subject
        && (!is_platform_name(subject->platform)
            || !(subject->kind == title_kind
                    ? is_title_id(subject->platform, subject->ident)
                    : subject->kind == homebrew_kind && is_homebrew_id(subject->ident))))
        return fail(Category::usage, "a subject is a title's or a homebrew's id on a platform");
    Written written;
    written.client_id = message.client_id;
    written.body      = message.body;
    written.language  = given(message.language);
    written.reply_to  = given(message.reply_to);
    written.subject   = with_allocator(message.subject, state.allocator);
    written.user      = given(message.user);
    written.everyone  = message.everyone;
    written.level     = message.level;
    written.author    = given(message.author);
    written.expires   = message.expires;
    if (!message.display.empty())
        written.parts.display = message.display;
    if (!message.rich.empty())
        written.parts.rich.emplace(message.rich.begin(), message.rich.end(), state.allocator);
    written.parts.image = message.image;
    if (!message.actions.empty())
        written.parts.actions.emplace(message.actions.begin(), message.actions.end(), state.allocator);
    return written;
}

// The `client_id` of a message of the server's own pages: the one given, or one drawn now.
Result<String> own_client_id(const ServerState& state, std::string_view given)
{
    String out(given, state.allocator);
    if (!out.empty())
        return out;
    std::array<std::uint8_t, client_id_bytes> raw {};
    if (auto filled = state.random->fill(raw); !filled)
        return std::unexpected(filled.error());
    base64url_encode(raw, out);
    return out;
}

// What a button opens, as a subject has it; nothing for one that opens neither a title nor a homebrew.
std::optional<StoredSubject> opened_by(const MessageAction& action, const Allocator& allocator)
{
    if (action.title_id.empty() && action.homebrew.empty())
        return std::nullopt;
    StoredSubject subject(allocator);
    subject.kind     = action.homebrew.empty() ? title_kind : homebrew_kind;
    subject.platform = action.platform;
    subject.ident    = action.homebrew.empty() ? action.title_id : action.homebrew;
    return subject;
}

// What the subjects of messages and what their buttons open are for one caller: read from the library once,
// when a message has one.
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
            for (const MessageAction& action : message.actions)
            {
                title   = title || !action.title_id.empty();
                package = package || !action.homebrew.empty();
            }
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

    // The name of a subject, empty when the library has none or the caller may not read it (L-5.9-12);
    // nothing when a rating cap would hide the subject, or would if the library had it (L-5.9-20).
    [[nodiscard]] std::optional<std::string_view> name_of(const StoredSubject& subject) const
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
            return std::nullopt;
        return named_ ? name : std::string_view {};
    }

    // `subject` of a message, when the caller may see it.
    void write(json::Writer& w, const StoredSubject& subject) const
    {
        const auto name = name_of(subject);
        if (!name)
            return;
        w.key("subject");
        w.begin_object();
        w.key("kind");
        w.string(subject.kind);
        w.key("platform");
        w.string(subject.platform);
        w.key(subject.kind == title_kind ? "title_id" : "homebrew");
        w.string(subject.ident);
        if (!name->empty())
        {
            w.key("name");
            w.string(*name);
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

// Whom messages are written for: an account, or, `admin`, the administrators.
struct Reader
{
    const ServerState& state;
    Subjects subjects;
    bool admin         = false;
    bool suspended     = false; // no button but `answer` and `link` (L-5.11-10)
    std::uint64_t read = 0;
    detail::OfferedParts parts;
    Vector<std::pair<String, String>> chosen; // the account's own answers, by message

    static std::expected<Reader, ProblemError> of(
        const ServerState& state, const Caller& caller, std::span<const StoredMessage> messages, bool admin)
    {
        auto subjects = Subjects::of(state, caller, messages);
        if (!subjects)
            return std::unexpected(std::move(subjects.error()));
        Reader out { state, std::move(*subjects), admin, !admin && caller.state == Caller::State::frozen, 0,
            detail::parts_now(state), Vector<std::pair<String, String>>(state.allocator) };
        if (admin)
            return out;
        const auto mark = state.messages->read_up_to(caller.name);
        auto chosen     = state.messages->answers(caller.name, state.allocator);
        if (!mark || !chosen)
            return std::unexpected(detail::internal_error(state));
        out.read   = *mark;
        out.chosen = std::move(*chosen);
        return out;
    }
};

// What a message holds beyond its text, of what this server announces now (L-5.9-25).
bool write_parts(json::Writer& w, const StoredMessage& message, const Reader& reader)
{
    const ServerState& state = reader.state;
    if (reader.parts.has_display(message.display))
    {
        w.key("display");
        w.string(message.display);
    }
    if (!message.rich.empty() && message.rich.size() <= reader.parts.rich)
    {
        w.key("rich");
        w.begin_array();
        for (const MessageBlock& block : message.rich)
            lantern::write(w, block);
        w.end_array();
    }
    if (message.image && reader.parts.image > 0)
    {
        auto image = state.messages->image(*message.image, state.allocator);
        if (!image)
            return false;
        if (*image)
        {
            const auto hex = to_hex(*message.image);
            w.key("image");
            w.begin_object();
            w.key("url");
            String url(state.base, state.allocator);
            url.append("/v1/messages/images/");
            url.append(hex.data(), hex.size());
            w.string(url);
            w.key("sha256");
            w.string(std::string_view(hex.data(), hex.size()));
            w.key("type");
            w.string((*image)->type);
            w.key("width");
            w.number((*image)->width);
            w.key("height");
            w.number((*image)->height);
            w.key("size");
            w.number((*image)->size);
            w.end_object();
        }
    }
    bool begun = false;
    for (const MessageAction& action : message.actions)
    {
        if (!reader.parts.has_action(action.kind)
            || (reader.suspended && action.kind != "answer" && action.kind != "link"))
            continue;
        MessageAction shown(action, state.allocator);
        if (const auto opened = opened_by(action, state.allocator))
        {
            const auto name = reader.subjects.name_of(*opened);
            if (!name) // a rating cap hides what it opens (L-5.9-20)
                continue;
            shown.name = *name;
        }
        const auto chosen = std::ranges::find(reader.chosen, message.id, &std::pair<String, String>::first);
        if (action.kind == "answer" && chosen != reader.chosen.end())
            shown.chosen = chosen->second;
        if (!begun)
        {
            w.key("actions");
            w.begin_array();
            begun = true;
        }
        lantern::write(w, shown);
    }
    if (begun)
        w.end_array();
    return true;
}

// That telemetry chose a message, and for which consoles: each once, whichever of its apps it was chosen by
// (L-5.9-48).
void write_targets(json::Writer& w, const StoredMessage& message)
{
    if (!message.targeted)
        return;
    w.key("targeted");
    w.boolean(true);
    if (message.targets.empty())
        return;
    w.key("targets");
    w.begin_array();
    std::size_t count = 0;
    for (auto target = message.targets.begin(); target != message.targets.end(); ++target)
    {
        const auto before = std::ranges::subrange(message.targets.begin(), target);
        if (count == targets_limit || std::ranges::contains(before, target->console, &StoredTarget::console))
            continue;
        ++count;
        w.begin_object();
        w.key("console");
        w.string(target->console);
        w.key("device");
        w.string(target->device);
        w.end_object();
    }
    w.end_array();
}

// A message as its account sees it, or as the administrators do: with whose conversation it is, and without
// what the account read. False when the store failed.
bool write_message_members(json::Writer& w, const StoredMessage& message, const Reader& reader)
{
    const Allocator& allocator = reader.state.allocator;
    const bool admin           = reader.admin;
    const auto text            = [&](std::string_view key, std::string_view value)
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
        // One that is not announced is `info` (L-5.9-25)
        text("level", reader.parts.has_level(message.level) ? std::string_view(message.level) : server_level);
        if (!admin)
        {
            w.key("read");
            w.boolean(message.seq <= reader.read);
        }
    }
    if (message.subject)
        reader.subjects.write(w, *message.subject);
    if (!message.from_server)
        return true;
    write_targets(w, message);
    return write_parts(w, message, reader);
}

// How many of the server's an account that read up to `read` has not read.
detail::MessageCounts counts_of(const Vector<StoredMessage>& seen, std::uint64_t read, bool quiet)
{
    detail::MessageCounts counts;
    counts.seen = seen.size();
    if (quiet)
        counts.quiet = 0;
    for (const StoredMessage& message : seen)
    {
        if (!message.from_server || message.seq <= read)
            continue;
        ++counts.unread;
        if (quiet && message.level == "quiet")
            ++*counts.quiet;
    }
    return counts;
}

// The newest first; `unread` for an account alone.
Answer messages_page(const ServerState& state, const ServerRequest& request, const Caller& caller,
    const Vector<StoredMessage>& found, std::string_view user, bool admin)
{
    const auto reader = Reader::of(state, caller, found, admin);
    if (!reader)
        return std::unexpected(reader.error());
    Vector<detail::SortKey> keys(state.allocator);
    for (const StoredMessage& message : found)
        keys.push_back(detail::key_of(-static_cast<std::int64_t>(message.seq), message.id, state.allocator));
    const std::array<std::string_view, 2> parts { admin ? "admin-messages" : "messages", user };
    bool written = true;
    auto page    = detail::page_of(
        state, request, keys, detail::scope_of(parts, state.allocator), [&](json::Writer& w, std::size_t i)
        { written = write_message_members(w, found[i], *reader) && written; },
        [&](json::Writer& w)
        {
            if (admin)
                return;
            const detail::MessageCounts counts = counts_of(found, reader->read, reader->parts.quiet);
            w.key("unread");
            w.number(counts.unread);
            if (counts.quiet)
            {
                w.key("unread_quiet");
                w.number(*counts.quiet);
            }
        });
    if (!written)
        return std::unexpected(detail::internal_error(state));
    return page;
}

Answer message_answer(const ServerState& state, const ServerRequest& request, const Caller& caller,
    const Kept& kept, bool admin)
{
    const auto reader = Reader::of(state, caller, std::span(&kept.message, 1), admin);
    if (!reader)
        return std::unexpected(reader.error());
    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    if (!write_message_members(w, kept.message, *reader))
        return std::unexpected(detail::internal_error(state));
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

// Keeps an image for the messages to come, and gives its SHA-256 (L-5.9-36). `named`: what its sender says it
// is.
std::expected<Digest, ProblemError> keep_image(
    const ServerState& state, std::span<const std::byte> data, const std::optional<Digest>& named)
{
    const std::uint32_t most = detail::parts_now(state).image;
    if (most == 0)
        return std::unexpected(detail::not_found(state, "This server takes no image in a message."));
    if (data.size() > most)
    {
        String why("An image is ", state.allocator);
        why.append(detail::number_text(most, state.allocator));
        why.append(" bytes at most here.");
        return std::unexpected(detail::make_problem(state, 413, Code::too_large, why));
    }
    if (named && Sha256::of(data) != *named)
        return std::unexpected(detail::bad_request(state, "These bytes have another SHA-256."));
    const auto image = detail::describe_message_image(data, state.allocator);
    if (!image)
    {
        String why("Not an image a message may hold: ", state.allocator);
        why.append(image.error());
        why.push_back('.');
        return std::unexpected(detail::bad_request(state, why));
    }
    const std::scoped_lock lock(state.messages_mutex);
    if (!state.messages->keep_image(*image, data, state.clock->unix_seconds()))
        return std::unexpected(detail::internal_error(state));
    return image->sha256;
}

// Whom a message of the server was written to, of the accounts there still are, by name.
std::expected<Vector<StoredRecipient>, ProblemError> recipients_of(
    const ServerState& state, std::string_view id)
{
    if (!state.messages->keeps_parts())
        return std::unexpected(detail::not_found(state, "This server does not offer it."));
    auto found = [&]() -> std::expected<Vector<StoredRecipient>, ProblemError>
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto all = every_of(state, {});
        if (!all)
            return std::unexpected(detail::internal_error(state));
        if (std::ranges::none_of(
                *all, [&](const StoredMessage& message) { return message.id == id && message.from_server; }))
            return std::unexpected(detail::not_found(state, "No such message of the server."));
        auto recipients = state.messages->recipients(id, state.allocator);
        if (!recipients)
            return std::unexpected(detail::internal_error(state));
        return std::move(*recipients);
    }();
    if (!found)
        return found;
    const auto accounts = state.accounts->accounts(state.allocator);
    if (!accounts)
        return std::unexpected(detail::internal_error(state));
    std::erase_if(*found, [&](const StoredRecipient& recipient)
        { return !std::ranges::contains(*accounts, recipient.user, &StoredAccount::name); });
    return found;
}

Error error_of(const ProblemError& problem)
{
    return Error::make(problem.status >= 500 ? Category::storage : Category::usage, problem.detail);
}

} // namespace

namespace detail
{

OfferedParts parts_now(const ServerState& state)
{
    const std::scoped_lock lock(state.parts_mutex);
    return state.message_parts;
}

Result<void> sweep_message_images(const ServerState& state)
{
    return state.messages->sweep_images(state.clock->unix_seconds() - day_seconds);
}

Result<std::optional<bool>> shares_views(const ServerState& state, std::string_view user)
{
    const std::scoped_lock lock(state.messages_mutex);
    if (!parts_now(state).views)
        return std::optional<bool> {};
    const auto shares = state.messages->shares_views(user);
    if (!shares)
        return std::unexpected(shares.error());
    return std::optional<bool>(*shares);
}

std::optional<ProblemError> share_views(const ServerState& state, std::string_view user, bool share)
{
    const std::scoped_lock lock(state.messages_mutex);
    if (share && !parts_now(state).views)
        return make_problem(
            state, 403, Code::forbidden, "This server does not keep which messages were seen.");
    if (!state.messages->share_views(user, share))
        return internal_error(state);
    return std::nullopt;
}

Result<MessageCounts> message_counts(const ServerState& state, std::string_view user)
{
    const std::scoped_lock lock(state.messages_mutex);
    const auto seen = view_of(state, user);
    if (!seen)
        return std::unexpected(seen.error());
    const auto read = state.messages->read_up_to(user);
    if (!read)
        return std::unexpected(read.error());
    return counts_of(*seen, *read, parts_now(state).quiet);
}

Answer messages_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method != "POST")
    {
        if (!settle_telemetry(state, caller.name)) // what stopped names no console (L-5.9-51)
            return std::unexpected(internal_error(state));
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
    if (!bound || !*bound || ((*bound)->up_to.empty() && !(*bound)->seen)
        || ((*bound)->seen && (*bound)->seen->empty()))
        return std::unexpected(bad_request(state,
            "Give up_to, the id of the last message read, seen, the ids of the 1 to 100 seen, or both."));
    const MessageRead& read = **bound;
    bool changed            = false;
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto view = view_of(state, caller.name);
        if (!view)
            return std::unexpected(internal_error(state));
        if (!read.up_to.empty())
        {
            const auto last = std::ranges::find(*view, read.up_to, &StoredMessage::id);
            if (last == view->end())
                return std::unexpected(not_found(state, "No such message."));
            const auto marked = state.messages->mark_read(caller.name, last->seq);
            if (!marked)
                return std::unexpected(internal_error(state));
            changed = *marked;
        }
        if (read.seen && parts_now(state).views)
        {
            // An id that is not of a message of the server in the view is ignored: it may have gone since
            Vector<String> ids(state.allocator);
            for (const StoredMessage& message : *view)
            {
                if (message.from_server && std::ranges::contains(*read.seen, message.id))
                    ids.push_back(message.id);
            }
            // The store keeps nothing for an account that did not agree (L-5.9-57)
            if (!state.messages->saw(caller.name, ids, minute_of(state.clock->unix_seconds())))
                return std::unexpected(internal_error(state));
        }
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

// The account's answer, the last one for all its devices (L-5.9-46).
Answer message_answer_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view id)
{
    const auto prepared = request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    const auto answer = read_document<MessageAnswer>(prepared->text, known_schema, prepared->options,
        [](BindContext& c, MessageAnswer& value) { return bind(c, value); });
    if (!answer || !*answer)
        return std::unexpected(bad_request(state, unknown_choice));
    const String& choice = (*answer)->choice;
    bool changed         = false;
    {
        const std::scoped_lock lock(state.messages_mutex);
        const auto message = in_view(state, caller.name, id);
        if (!message)
            return std::unexpected(message.error());
        const auto asked = std::ranges::find(message->actions, "answer", &MessageAction::kind);
        if (asked == message->actions.end() || !parts_now(state).has_action("answer"))
            return std::unexpected(bad_request(state, "This message asks for no answer."));
        if (!std::ranges::contains(asked->choices, choice, &MessageChoice::id))
            return std::unexpected(bad_request(state, unknown_choice));
        const auto kept
            = state.messages->answer(caller.name, id, choice, minute_of(state.clock->unix_seconds()));
        if (!kept)
            return std::unexpected(internal_error(state));
        changed = *kept;
    }
    if (changed) // `chosen`, for its other devices
        tell(state, std::span(&caller.name, 1), nullptr);
    return no_content(state, request);
}

// For an account whose view holds a message with it, and for an administrator (L-5.9-37). Reading it is no
// view, and nothing is kept of it (L-5.9-39).
Answer message_image_route(
    const ServerState& state, const ServerRequest& request, const Caller& caller, std::string_view sha256)
{
    const auto digest = digest_of(sha256);
    LibraryFile file(state.allocator);
    if (digest && parts_now(state).image > 0) // turned off, it leaves every message (L-5.9-25)
    {
        const std::scoped_lock lock(state.messages_mutex);
        bool shown = !check_scope(state, caller, "admin").has_value();
        if (!shown)
        {
            const auto view = view_of(state, caller.name);
            if (!view)
                return std::unexpected(internal_error(state));
            shown = std::ranges::any_of(
                *view, [&](const StoredMessage& message) { return message.image == digest; });
        }
        if (shown)
        {
            const auto image = state.messages->image(*digest, state.allocator);
            const auto data  = state.messages->image_data(*digest, state.allocator);
            if (!image || !data)
                return std::unexpected(internal_error(state));
            if (*image && *data)
            {
                file.size         = (*data)->size();
                file.sha256       = *digest;
                file.content_type = (*image)->type;
                file.reader       = std::allocate_shared<MemoryFileReader>(
                    std::pmr::polymorphic_allocator<MemoryFileReader>(state.allocator), **data,
                    state.allocator);
            }
        }
    }
    if (file.reader == nullptr)
        return std::unexpected(not_found(state, "No such image."));
    auto served = serve_library_file(state, request, file);
    if (served)
        served->headers.set("Cache-Control", "private, max-age=31536000, immutable");
    return served;
}

Answer admin_message_image_route(
    const ServerState& state, const ServerRequest& request, std::string_view sha256)
{
    const auto digest = digest_of(sha256);
    if (!digest)
        return std::unexpected(not_found(state, "Not a SHA-256."));
    // Held whole when the adapter did not: nothing above the limit is read
    Vector<std::byte> held(state.allocator);
    if (request.stream != nullptr && request.body_size() <= parts_now(state).image
        && pump(state, request,
               [&](std::span<const std::byte> bytes)
               {
                   held.insert(held.end(), bytes.begin(), bytes.end());
                   return true;
               })
            != Pumped::done)
        return std::unexpected(bad_request(state, "The body ended before its Content-Length."));
    if (request.stream != nullptr && held.empty())
        return std::unexpected(
            make_problem(state, 413, Code::too_large, "That image is larger than this server takes."));
    const auto kept = keep_image(
        state, request.stream != nullptr ? std::span<const std::byte>(held) : request.body, digest);
    if (!kept)
        return std::unexpected(kept.error());
    return no_content(state, request);
}

Answer message_recipients_route(const ServerState& state, const ServerRequest& request, std::string_view id)
{
    const auto found = recipients_of(state, id);
    if (!found)
        return std::unexpected(found.error());
    const bool views = parts_now(state).views;
    Vector<SortKey> keys(state.allocator);
    for (const StoredRecipient& recipient : *found)
        keys.push_back(key_of(0, recipient.user, state.allocator));
    const std::array<std::string_view, 2> parts { "admin-message-recipients", id };
    return page_of(state, request, keys, scope_of(parts, state.allocator),
        [&](json::Writer& w, std::size_t i)
        {
            const StoredRecipient& recipient = (*found)[i];
            w.key("user");
            w.string(recipient.user);
            // Never "not seen" for who does not share it (L-5.9-59)
            if (views)
            {
                w.key("views");
                w.boolean(recipient.views);
            }
            if (views && recipient.views && recipient.seen)
            {
                w.key("seen");
                w.string(utc_text(*recipient.seen, state.allocator));
            }
            if (!recipient.choice.empty())
            {
                w.key("answer");
                w.begin_object();
                w.key("choice");
                w.string(recipient.choice);
                w.key("time");
                w.string(utc_text(recipient.answered, state.allocator));
                w.end_object();
            }
        });
}

Answer admin_messages_route(const ServerState& state, const ServerRequest& request, const Caller& caller)
{
    if (request.method != "POST")
    {
        const std::string_view user = request.param("user").value_or(std::string_view {});
        if (!settle_telemetry(state, {}))
            return std::unexpected(internal_error(state));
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
    const auto client_id = own_client_id(state, message.client_id);
    if (!client_id)
        return std::unexpected(client_id.error());
    auto written = written_of(state, message);
    if (!written)
        return std::unexpected(written.error());
    written->client_id = *client_id;
    const detail::Underway::Work work(state.underway);
    auto kept = write_as_server(state, *written, message.by);
    if (!kept)
        return std::unexpected(error_of(kept.error()));
    return StoredMessage(std::move(kept->message), allocator);
}

Result<Vector<StoredMessage>> Server::write_to_consoles(
    const ServerMessage& message, std::span<const StoredTelemetry> consoles, const Allocator& allocator) const
{
    const ServerState& state = *state_;
    if (state.messages == nullptr || !state.messages->keeps_targets())
        return fail(Category::usage, "writing to consoles needs messages, a store that keeps_targets()");
    if (state.telemetry == nullptr)
        return fail(Category::usage, "writing to consoles needs telemetry, a store");
    if (!message.user.empty() || message.everyone || !message.reply_to.empty())
        return fail(
            Category::usage, "a message to consoles is for their accounts: no user, everyone nor reply_to");
    const auto send = own_client_id(state, message.client_id);
    if (!send)
        return std::unexpected(send.error());
    if (!is_client_id(*send))
        return fail(
            Category::usage, "client_id is 16 to 64 letters, digits, _ and -, drawn for this message");
    Vector<std::string_view> users(state.allocator);
    for (const StoredTelemetry& console : consoles)
    {
        if (!console.user.empty())
            users.push_back(console.user);
    }
    std::ranges::sort(users);
    const auto repeated = std::ranges::unique(users);
    users.erase(repeated.begin(), repeated.end());
    Vector<StoredMessage> out(allocator);
    for (const std::string_view user : users)
    {
        const detail::Underway::Work work(state.underway);
        // The same send gives an account the same message, whatever it gives the others
        String named(*send, state.allocator);
        named.push_back('\n');
        named.append(user);
        const auto client_id = to_hex(Sha256::of(std::string_view(named)));
        auto written         = written_of(state, message);
        if (!written)
            return std::unexpected(written.error());
        written->client_id = std::string_view(client_id.data(), client_id.size());
        written->user      = user;
        auto chosen        = detail::chosen_consoles(state, user, consoles);
        if (!chosen)
            return std::unexpected(chosen.error());
        const auto account = state.accounts->account(user, state.allocator);
        if (!account)
            return std::unexpected(account.error());
        if (chosen->entries.empty() || !*account)
            continue;
        Vector<StoredTarget> targets(state.allocator);
        for (const StoredTelemetry& entry : chosen->entries)
        {
            StoredTarget& target = targets.emplace_back();
            target.console       = entry.console;
            target.homebrew      = entry.homebrew;
            target.device        = entry.device;
        }
        written->targets = &targets;
        auto posted      = post_as_server(state, *written, message.by);
        chosen->lock.unlock();
        if (!posted)
            return std::unexpected(error_of(posted.error()));
        if (posted->kept.made)
            tell(state, posted->to, &posted->kept.message);
        out.emplace_back(std::move(posted->kept.message));
    }
    return out;
}

MessageParts Server::message_parts(const Allocator& allocator) const
{
    return detail::parts_of(detail::parts_now(*state_), allocator);
}

Result<void> Server::set_message_parts(const MessageParts& parts) const
{
    const auto offered = detail::offered_parts(parts);
    if (!offered)
        return std::unexpected(offered.error());
    if (state_->messages == nullptr ? offered->any() : offered->any() && !state_->messages->keeps_parts())
        return fail(Category::usage, "message_parts need messages, a store that keeps them");
    if (state_->messages == nullptr)
        return {};
    const std::scoped_lock lock(state_->messages_mutex);
    {
        const std::scoped_lock parts_lock(state_->parts_mutex);
        state_->message_parts = *offered;
    }
    if (offered->views)
        return {};
    return state_->messages->stop_views(); // L-5.9-58
}

Result<Digest> Server::keep_message_image(std::span<const std::byte> data) const
{
    if (state_->messages == nullptr)
        return fail(Category::usage, "the server keeps no messages");
    const auto kept = keep_image(*state_, data, std::nullopt);
    if (!kept)
        return std::unexpected(error_of(kept.error()));
    return *kept;
}

Result<Vector<StoredRecipient>> Server::message_recipients(
    std::string_view id, const Allocator& allocator) const
{
    if (state_->messages == nullptr)
        return fail(Category::usage, "the server keeps no messages");
    auto found = recipients_of(*state_, id);
    if (!found)
        return std::unexpected(error_of(found.error()));
    return Vector<StoredRecipient>(std::move(*found), allocator);
}

Result<Vector<StoredMessage>> Server::messages(std::string_view user, const Allocator& allocator) const
{
    if (state_->messages == nullptr)
        return fail(Category::usage, "the server keeps no messages");
    if (auto settled = detail::settle_telemetry(*state_, {}); !settled)
        return std::unexpected(settled.error());
    const std::scoped_lock lock(state_->messages_mutex);
    auto found = every_of(*state_, user);
    if (!found)
        return found;
    return Vector<StoredMessage>(std::move(*found), allocator);
}

} // namespace lantern
