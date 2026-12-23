// Messages between an account and the administrators (SPEC.md § 5.9), on the
// server's side: the interface the server core asks, and a complete store
// held in memory.
//
// The server does the protocol's work: the text's form, the limits, a
// `client_id` sent again, the events (§ 18.2), what is read, and erasing what
// is old. The host's own pages write with Server::write_message(). A store
// keeps the messages, what each account removed from its view, and up to
// where it read; one that keeps_parts() also keeps what the administrators'
// messages hold beyond a text, with its images, the answers and the views.
// Every method is atomic; the server makes a check and the change it leads to
// one step itself.
#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/rich_messages.hpp>
#include <lantern/types.hpp>

namespace lantern
{

// `limits.message_size` (the bytes of UTF-8 of a body, 512 to 4096),
// `.messages_per_minute` and `.messages_per_day` (what one account may write,
// all its devices together), `.messages_kept` (per conversation, and as many
// announcements) and `.message_days` (1 to 365).
struct MessageLimits
{
    std::uint32_t size       = 2048;
    std::uint32_t per_minute = 10;
    std::uint32_t per_day    = 100;
    std::uint32_t kept       = 500;
    std::uint32_t days       = 90;
};

// What a server takes in its administrators' messages beyond a text, each part of which its owner turns on
// or off (L-5.9-24): what the handshake's `limits` announce. Nothing by default: a text alone, with the
// levels `info` and `important`.
struct MessageParts
{
    bool quiet = false; // the level `quiet` (`message_levels`)
    Vector<std::string_view> displays; // among message_displays, each once
    std::uint32_t rich  = 0; // the most blocks of a text in blocks, 1 to 64; 0: none
    std::uint32_t image = 0; // the most bytes of an image, 65536 to 524288; 0: none
    Vector<std::string_view> actions; // the kinds of buttons, among message_action_kinds, each once
    bool views = false; // whether the accounts that agree may say which messages they saw

    // Every part, with 32 blocks and images of 512 KiB.
    [[nodiscard]] static MessageParts all(const Allocator& allocator = {});
};

// `^[A-Za-z0-9_-]{16,64}$`: a message's `client_id` (§ 5.9).
[[nodiscard]] bool is_client_id(std::string_view text) noexcept;
// A message's text: not blank, UTF-8, the line feed its only control character.
[[nodiscard]] bool is_message_text(std::string_view text) noexcept;

// What a message is about.
struct StoredSubject
{
    using allocator_type = Allocator;

    String kind; // `title` or `homebrew`
    String platform;
    String ident; // the title's id, or the homebrew's

    StoredSubject()
        : StoredSubject(allocator_type {})
    {
    }
    explicit StoredSubject(const allocator_type& allocator)
        : kind(allocator)
        , platform(allocator)
        , ident(allocator)
    {
    }
    StoredSubject(const StoredSubject& other, const allocator_type& allocator)
        : kind(other.kind, allocator)
        , platform(other.platform, allocator)
        , ident(other.ident, allocator)
    {
    }
    StoredSubject(StoredSubject&& other, const allocator_type& allocator)
        : kind(std::move(other.kind), allocator)
        , platform(std::move(other.platform), allocator)
        , ident(std::move(other.ident), allocator)
    {
    }
    StoredSubject(const StoredSubject&)            = default;
    StoredSubject(StoredSubject&&)                 = default;
    StoredSubject& operator=(const StoredSubject&) = default;
    StoredSubject& operator=(StoredSubject&&)      = default;
    ~StoredSubject()                               = default;

    [[nodiscard]] friend bool operator==(const StoredSubject& a, const StoredSubject& b) noexcept
    {
        return a.kind == b.kind && a.platform == b.platform && a.ident == b.ident;
    }
};

// A console a message was chosen for by the telemetry its account shares (L-5.9-48).
struct StoredTarget
{
    using allocator_type = Allocator;

    String console; // with `homebrew`, those of its entry (telemetry_store.hpp)
    String homebrew;
    String device; // the name of the device that sent it

    StoredTarget()
        : StoredTarget(allocator_type {})
    {
    }
    explicit StoredTarget(const allocator_type& allocator)
        : console(allocator)
        , homebrew(allocator)
        , device(allocator)
    {
    }
    StoredTarget(const StoredTarget& other, const allocator_type& allocator)
        : console(other.console, allocator)
        , homebrew(other.homebrew, allocator)
        , device(other.device, allocator)
    {
    }
    StoredTarget(StoredTarget&& other, const allocator_type& allocator)
        : console(std::move(other.console), allocator)
        , homebrew(std::move(other.homebrew), allocator)
        , device(std::move(other.device), allocator)
    {
    }
    StoredTarget(const StoredTarget&)            = default;
    StoredTarget(StoredTarget&&)                 = default;
    StoredTarget& operator=(const StoredTarget&) = default;
    StoredTarget& operator=(StoredTarget&&)      = default;
    ~StoredTarget()                              = default;

    friend bool operator==(const StoredTarget&, const StoredTarget&) = default;
};

// A message, as kept. An empty text is one it has not.
struct StoredMessage
{
    using allocator_type = Allocator;

    String id; // `m_` and letters, digits, `_` and `-`
    bool from_server = false; // written by the administrators, not by the account
    String by; // the account that wrote it; never shown for the server's
    String user; // the account whose conversation it is in; empty: an announcement
    String client_id;
    std::int64_t created = 0; // Unix seconds
    String body;
    String language;
    String reply_to;
    std::optional<StoredSubject> subject;
    String level; // the server's: `quiet`, `info` or `important`
    std::optional<std::int64_t> expires; // Unix seconds
    String author; // the name the administrators sign with
    String device; // the name of the device that sent it
    std::uint64_t seq = 0; // its order, which the store gives
    // What an administrator's holds beyond its text
    String display; // the most it asks to be shown
    Vector<MessageBlock> rich; // its text in blocks, whose plain text is `body`
    std::optional<Digest> image; // the SHA-256 of its image, one the store keeps
    Vector<MessageAction> actions; // its buttons
    // Whether telemetry chose its account, and for which consoles: none once all of them stopped (L-5.9-51)
    bool targeted = false;
    Vector<StoredTarget> targets;

    StoredMessage()
        : StoredMessage(allocator_type {})
    {
    }
    explicit StoredMessage(const allocator_type& allocator)
        : id(allocator)
        , by(allocator)
        , user(allocator)
        , client_id(allocator)
        , body(allocator)
        , language(allocator)
        , reply_to(allocator)
        , level(allocator)
        , author(allocator)
        , device(allocator)
        , display(allocator)
        , rich(allocator)
        , actions(allocator)
        , targets(allocator)
    {
    }
    StoredMessage(const StoredMessage& other, const allocator_type& allocator)
        : id(other.id, allocator)
        , from_server(other.from_server)
        , by(other.by, allocator)
        , user(other.user, allocator)
        , client_id(other.client_id, allocator)
        , created(other.created)
        , body(other.body, allocator)
        , language(other.language, allocator)
        , reply_to(other.reply_to, allocator)
        , subject(with_allocator(other.subject, allocator))
        , level(other.level, allocator)
        , expires(other.expires)
        , author(other.author, allocator)
        , device(other.device, allocator)
        , seq(other.seq)
        , display(other.display, allocator)
        , rich(other.rich, allocator)
        , image(other.image)
        , actions(other.actions, allocator)
        , targeted(other.targeted)
        , targets(other.targets, allocator)
    {
    }
    StoredMessage(StoredMessage&& other, const allocator_type& allocator)
        : id(std::move(other.id), allocator)
        , from_server(other.from_server)
        , by(std::move(other.by), allocator)
        , user(std::move(other.user), allocator)
        , client_id(std::move(other.client_id), allocator)
        , created(other.created)
        , body(std::move(other.body), allocator)
        , language(std::move(other.language), allocator)
        , reply_to(std::move(other.reply_to), allocator)
        , subject(with_allocator(std::move(other.subject), allocator))
        , level(std::move(other.level), allocator)
        , expires(other.expires)
        , author(std::move(other.author), allocator)
        , device(std::move(other.device), allocator)
        , seq(other.seq)
        , display(std::move(other.display), allocator)
        , rich(std::move(other.rich), allocator)
        , image(other.image)
        , actions(std::move(other.actions), allocator)
        , targeted(other.targeted)
        , targets(std::move(other.targets), allocator)
    {
    }
    StoredMessage(const StoredMessage&)            = default;
    StoredMessage(StoredMessage&&)                 = default;
    StoredMessage& operator=(const StoredMessage&) = default;
    StoredMessage& operator=(StoredMessage&&)      = default;
    ~StoredMessage()                               = default;

    // Whether both say the same thing to the same account: what a `client_id` sent again must do (L-5.9-9).
    // The consoles it was chosen for are not what it says.
    [[nodiscard]] bool same_content(const StoredMessage& other) const noexcept;
};

// An account a message of the server was written to. Times are Unix seconds, to the minute.
struct StoredRecipient
{
    using allocator_type = Allocator;

    String user;
    bool views = false; // whether it says which messages it saw
    std::optional<std::int64_t> seen; // when it first saw this one
    String choice; // that of its last answer; empty: none
    std::int64_t answered = 0; // when it gave it

    StoredRecipient()
        : StoredRecipient(allocator_type {})
    {
    }
    explicit StoredRecipient(const allocator_type& allocator)
        : user(allocator)
        , choice(allocator)
    {
    }
    StoredRecipient(const StoredRecipient& other, const allocator_type& allocator)
        : user(other.user, allocator)
        , views(other.views)
        , seen(other.seen)
        , choice(other.choice, allocator)
        , answered(other.answered)
    {
    }
    StoredRecipient(StoredRecipient&& other, const allocator_type& allocator)
        : user(std::move(other.user), allocator)
        , views(other.views)
        , seen(other.seen)
        , choice(std::move(other.choice), allocator)
        , answered(other.answered)
    {
    }
    StoredRecipient(const StoredRecipient&)            = default;
    StoredRecipient(StoredRecipient&&)                 = default;
    StoredRecipient& operator=(const StoredRecipient&) = default;
    StoredRecipient& operator=(StoredRecipient&&)      = default;
    ~StoredRecipient()                                 = default;
};

// Where a server keeps messages. A method that fails (Category::storage)
// makes the request a 500.
class MessageStore
{
  public:
    MessageStore()                               = default;
    MessageStore(const MessageStore&)            = default;
    MessageStore(MessageStore&&)                 = default;
    MessageStore& operator=(const MessageStore&) = default;
    MessageStore& operator=(MessageStore&&)      = default;
    virtual ~MessageStore()                      = default;

    // Keeps a message as the newest, and gives it with its `seq`. `to`: the accounts an announcement reaches,
    // those that exist now (L-5.9-17). When the same writer (`from_server` and `by`) already has one with
    // this `client_id`, gives that one and keeps nothing. Category::usage, and nothing kept, for an `image`
    // the store does not have.
    [[nodiscard]] virtual Result<StoredMessage> add(
        const StoredMessage& message, std::span<const String> to, const Allocator& allocator)
        = 0;
    // The message a writer wrote with this `client_id`.
    [[nodiscard]] virtual Result<std::optional<StoredMessage>> find(
        bool from_server, std::string_view by, std::string_view client_id, const Allocator& allocator)
        = 0;
    // What an account sees, the oldest first: its conversation without what it removed, and the
    // announcements that reached it.
    [[nodiscard]] virtual Result<Vector<StoredMessage>> view(
        std::string_view user, const Allocator& allocator)
        = 0;
    // What the administrators see, the oldest first: everything when `user` is empty, or that account's
    // conversation (without the announcements), with what it removed from its own view.
    [[nodiscard]] virtual Result<Vector<StoredMessage>> every(
        std::string_view user, const Allocator& allocator)
        = 0;
    // The `seq` up to which an account has read; 0 at first.
    [[nodiscard]] virtual Result<std::uint64_t> read_up_to(std::string_view user) = 0;
    // Read up to `seq`; false, and nothing changed, when the account had read as far (L-5.9-14).
    [[nodiscard]] virtual Result<bool> mark_read(std::string_view user, std::uint64_t seq) = 0;
    // Removes a message from the account's view alone (L-5.9-15): recipients() still gives the account.
    [[nodiscard]] virtual Result<void> hide(std::string_view user, std::string_view id) = 0;
    // Erases the oldest beyond `kept` of an account's conversation, or of the announcements (`user` empty).
    [[nodiscard]] virtual Result<void> trim(std::string_view user, std::size_t kept) = 0;
    // Erases what was created at `until` or before, and what expired at `now` or before (L-5.9-19).
    [[nodiscard]] virtual Result<void> purge(std::int64_t until, std::int64_t now) = 0;
    // Erases an account's conversation, what it read, saw and answered, whether it shares its views, and its
    // place among an announcement's accounts, so that one made later with its name does not see it (§ 5.7).
    [[nodiscard]] virtual Result<void> forget(std::string_view user) = 0;

    // What a message holds beyond its text (MessageParts). A store that keeps none of it leaves these as they
    // are, and its server offers no part. Answers and views go with their message.

    // Whether the store keeps all of what follows.
    [[nodiscard]] virtual bool keeps_parts() const noexcept { return false; }
    // Keeps the account's answer to a message in place of the one before (L-5.9-46); false, and nothing
    // changed, when it is the same choice or there is no such message.
    [[nodiscard]] virtual Result<bool> answer(
        std::string_view user, std::string_view id, std::string_view choice, std::int64_t time);
    // The account's choices: each the id of a message, and that of the choice.
    [[nodiscard]] virtual Result<Vector<std::pair<String, String>>> answers(
        std::string_view user, const Allocator& allocator);
    // The account agrees to say which messages it saw, or stops: every view of it is then erased (L-5.9-58).
    [[nodiscard]] virtual Result<void> share_views(std::string_view user, bool share);
    // Whether it agreed; false at first (L-5.9-53).
    [[nodiscard]] virtual Result<bool> shares_views(std::string_view user);
    // Erases every view, and every agreement to give them (L-5.9-58).
    [[nodiscard]] virtual Result<void> stop_views();
    // Keeps when the account first saw these messages, all of its view; nothing for one that does not share
    // it (L-5.9-57).
    [[nodiscard]] virtual Result<void> saw(
        std::string_view user, std::span<const String> ids, std::int64_t time);
    // The accounts a message was written to, by name, those that removed it included.
    [[nodiscard]] virtual Result<Vector<StoredRecipient>> recipients(
        std::string_view id, const Allocator& allocator);
    // Keeps an image a message may name, `url` left empty; one already kept has just come again (L-5.9-36).
    [[nodiscard]] virtual Result<void> keep_image(
        const MessageImage& image, std::span<const std::byte> data, std::int64_t time);
    // What is kept of an image, and its bytes.
    [[nodiscard]] virtual Result<std::optional<MessageImage>> image(
        const Digest& sha256, const Allocator& allocator);
    [[nodiscard]] virtual Result<std::optional<Vector<std::byte>>> image_data(
        const Digest& sha256, const Allocator& allocator);
    // Erases the images whose last message is gone, and those that came before `before` and that no message
    // ever named.
    [[nodiscard]] virtual Result<void> sweep_images(std::int64_t before);

    // Whether the store keeps `targeted` and `targets`, and untarget() works: without it, no message is
    // chosen by telemetry (Server::write_to_consoles()).
    [[nodiscard]] virtual bool keeps_targets() const noexcept { return false; }
    // Takes a console, by its entry, out of the `targets` of its account's messages, which stay (L-5.9-51);
    // with an empty `user`, every console of everyone's.
    [[nodiscard]] virtual Result<void> untarget(
        std::string_view user, std::string_view console, std::string_view homebrew);
};

// Messages held in memory, behind a mutex (DurableMessageStore keeps them across a restart).
class MemoryMessageStore : public MessageStore
{
  public:
    explicit MemoryMessageStore(const Allocator& allocator = {});

    [[nodiscard]] Result<StoredMessage> add(
        const StoredMessage& message, std::span<const String> to, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<StoredMessage>> find(bool from_server, std::string_view by,
        std::string_view client_id, const Allocator& allocator) override;
    [[nodiscard]] Result<Vector<StoredMessage>> view(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<Vector<StoredMessage>> every(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<std::uint64_t> read_up_to(std::string_view user) override;
    [[nodiscard]] Result<bool> mark_read(std::string_view user, std::uint64_t seq) override;
    [[nodiscard]] Result<void> hide(std::string_view user, std::string_view id) override;
    [[nodiscard]] Result<void> trim(std::string_view user, std::size_t kept) override;
    [[nodiscard]] Result<void> purge(std::int64_t until, std::int64_t now) override;
    [[nodiscard]] Result<void> forget(std::string_view user) override;

    [[nodiscard]] bool keeps_parts() const noexcept override { return true; }
    [[nodiscard]] Result<bool> answer(
        std::string_view user, std::string_view id, std::string_view choice, std::int64_t time) override;
    [[nodiscard]] Result<Vector<std::pair<String, String>>> answers(
        std::string_view user, const Allocator& allocator) override;
    [[nodiscard]] Result<void> share_views(std::string_view user, bool share) override;
    [[nodiscard]] Result<bool> shares_views(std::string_view user) override;
    [[nodiscard]] Result<void> stop_views() override;
    [[nodiscard]] Result<void> saw(
        std::string_view user, std::span<const String> ids, std::int64_t time) override;
    [[nodiscard]] Result<Vector<StoredRecipient>> recipients(
        std::string_view id, const Allocator& allocator) override;
    [[nodiscard]] Result<void> keep_image(
        const MessageImage& image, std::span<const std::byte> data, std::int64_t time) override;
    [[nodiscard]] Result<std::optional<MessageImage>> image(
        const Digest& sha256, const Allocator& allocator) override;
    [[nodiscard]] Result<std::optional<Vector<std::byte>>> image_data(
        const Digest& sha256, const Allocator& allocator) override;
    [[nodiscard]] Result<void> sweep_images(std::int64_t before) override;

    [[nodiscard]] bool keeps_targets() const noexcept override { return true; }
    [[nodiscard]] Result<void> untarget(
        std::string_view user, std::string_view console, std::string_view homebrew) override;

  private:
    friend class DurableMessageStore;

    struct Kept
    {
        using allocator_type = Allocator;

        StoredMessage message;
        Vector<String> to; // an announcement's accounts
        bool hidden = false; // removed from its account's view
        Vector<String> removed; // the accounts that removed an announcement
        Vector<StoredRecipient> known; // those that saw it or answered; `views` is not used here

        Kept()
            : Kept(allocator_type {})
        {
        }
        explicit Kept(const allocator_type& allocator)
            : message(allocator)
            , to(allocator)
            , removed(allocator)
            , known(allocator)
        {
        }
        Kept(const Kept& other, const allocator_type& allocator)
            : message(other.message, allocator)
            , to(other.to, allocator)
            , hidden(other.hidden)
            , removed(other.removed, allocator)
            , known(other.known, allocator)
        {
        }
        Kept(Kept&& other, const allocator_type& allocator)
            : message(std::move(other.message), allocator)
            , to(std::move(other.to), allocator)
            , hidden(other.hidden)
            , removed(std::move(other.removed), allocator)
            , known(std::move(other.known), allocator)
        {
        }
        Kept(const Kept&)            = default;
        Kept(Kept&&)                 = default;
        Kept& operator=(const Kept&) = default;
        Kept& operator=(Kept&&)      = default;
        ~Kept()                      = default;

        // What is known of an account, made when it is not there yet.
        [[nodiscard]] StoredRecipient& of(std::string_view user);
        // Forgets the views of an account (every one's when `user` is empty), and what then says nothing.
        void unsee(std::string_view user);
    };
    struct ReadMark
    {
        String user;
        std::uint64_t seq = 0;
    };
    // An image, its bytes apart (keep_bytes()).
    struct KeptImage
    {
        using allocator_type = Allocator;

        MessageImage image;
        std::int64_t came = 0; // when it came last
        bool used         = false; // whether a message named it

        KeptImage()
            : KeptImage(allocator_type {})
        {
        }
        explicit KeptImage(const allocator_type& allocator)
            : image(allocator)
        {
        }
        KeptImage(const KeptImage& other, const allocator_type& allocator)
            : image(other.image, allocator)
            , came(other.came)
            , used(other.used)
        {
        }
        KeptImage(KeptImage&& other, const allocator_type& allocator)
            : image(std::move(other.image), allocator)
            , came(other.came)
            , used(other.used)
        {
        }
        KeptImage(const KeptImage&)            = default;
        KeptImage(KeptImage&&)                 = default;
        KeptImage& operator=(const KeptImage&) = default;
        KeptImage& operator=(KeptImage&&)      = default;
        ~KeptImage()                           = default;
    };
    struct State
    {
        Vector<Kept> messages; // the oldest first
        Vector<ReadMark> read;
        std::uint64_t seq = 0;
        Vector<String> views; // the accounts that share their views
        Vector<KeptImage> images;
    };

    // Called with the lock held after a change: a durable store saves the messages here; a failure fails the
    // call whose change it was, and the change is undone in memory.
    [[nodiscard]] virtual Result<void> changed() { return {}; }
    // Where the bytes of the images are, with the lock held: a durable store keeps them elsewhere.
    [[nodiscard]] virtual Result<void> keep_bytes(const Digest& sha256, std::span<const std::byte> data);
    [[nodiscard]] virtual Result<std::optional<Vector<std::byte>>> bytes_of(
        const Digest& sha256, const Allocator& allocator);
    virtual void drop_bytes(const Digest& sha256) noexcept;
    // changed(), or `before` again when it fails.
    [[nodiscard]] Result<void> save(State&& before);
    [[nodiscard]] State copy() const;

    Allocator allocator_;
    std::mutex mutex_;
    State state_;
    Vector<std::pair<Digest, Vector<std::byte>>> bytes_;
};

} // namespace lantern
