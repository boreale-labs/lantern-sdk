// What a message holds beyond its text (SPEC.md 5.9): blocks, an image,
// buttons, and that telemetry chose whom it went to. The library draws
// nothing: it says what this app may show, and the app shows it.
package dev.boreale.lantern

/**
 * A message with the administrators (SPEC.md 5.9): `from` is "account" or
 * "server", and `read` is null for the account's own. Show every text as
 * plain text, and open no address it holds unless the user asks. `body` is
 * always the whole text; `Client.show()` says whether to show `blocks`
 * instead, and which of `actions`.
 */
data class Message(
    val id: String,
    val from: String,
    val author: String,
    val body: String,
    val created: String,
    val announcement: Boolean,
    val read: Boolean?,
    /** The administrators chose whom it went to by the telemetry of the consoles. */
    val targeted: Boolean = false,
    /** `Client.messageImage()` gives it. */
    val hasImage: Boolean = false,
    val blocks: List<Block> = emptyList(),
    val actions: List<Action> = emptyList(),
)

/** A page of messages, the newest first; `next` is the next call's cursor, "" on the last page. */
data class MessagesPage(val items: List<Message>, val unread: Long, val next: String)

/** A piece of a block's text. */
data class Run(val text: String, val bold: Boolean)

/** A block of a rich text: a "heading" and a "paragraph" have one item, a "list" some. */
data class Block(val kind: String, val items: List<List<Run>>)

/** A choice of an answer. */
data class Choice(val id: String, val label: String)

/**
 * A button; nothing happens before the user presses it. `kind` is a word of
 * § 5.9 ("open_title", "get_title", "answer", "link"…), and "" stands for what
 * a button of that kind does not have. `host` is to be shown beside a link.
 */
data class Action(
    val kind: String,
    val name: String,
    val platform: String,
    val titleId: String,
    val homebrew: String,
    val appId: String,
    val screen: String,
    val label: String,
    val url: String,
    val host: String,
    /** The id of the choice the account answered, "" before it did. */
    val chosen: String,
    val choices: List<Choice>,
)

/** The kinds of buttons an app has (LANTERN_MESSAGE_*). */
enum class ActionKind(override val bit: Int) : Bit {
    OPEN_TITLE(1),
    OPEN_HOMEBREW(2),
    GET_TITLE(4),
    OPEN_SCREEN(8),
    ANSWER(16),
    LINK(32),
}

/** The screens that the button "open_screen" opens. */
enum class Screen(override val bit: Int) : Bit {
    UPDATES(1),
    DOWNLOADS(2),
    REQUESTS(4),
    ACCOUNT(8),
    TELEMETRY(16),
}

/** The ways to show a message, from the least to the most. */
enum class Display(override val bit: Int) : Bit {
    LIST(1),
    BRIEF(2),
    BANNER(4),
    POSTER(8),
}

/** What this app can do with a message, now. */
data class Abilities(
    val actions: Set<ActionKind> = emptySet(),
    val screens: Set<Screen> = emptySet(),
    /** The most its user lets this server show: a poster only once they allowed it. */
    val most: Display = Display.BANNER,
    /** The app is opening, the only moment for a poster. */
    val opening: Boolean = false,
    /** A game runs: nothing is shown over it. */
    val playing: Boolean = false,
)

/** What to show of a message. */
data class Shown(
    /** "quiet", "info" or "important". */
    val level: String,
    /** It counts among the unread ones. */
    val badge: Boolean,
    /** How to show it, at most. */
    val display: Display,
    /** Show its blocks, and not its `body`. */
    val rich: Boolean,
    /**
     * Say that telemetry chose who got it, and lead to stopping that:
     * `Client.stopTelemetry(…, TelemetryUse.MESSAGES)`.
     */
    val stop: Boolean,
    /** The buttons to show. */
    val actions: List<Action>,
)

/**
 * What to show of a message of the pages read since the first one: never more
 * than it asks, nor than its user allows.
 */
fun Client.show(message: Message, abilities: Abilities): Shown {
    val fields = Fields(
        Native.clientShowMessage(
            open(), message.id, abilities.actions.bits(), abilities.screens.bits(), abilities.most.bit,
            abilities.opening, abilities.playing,
        ),
    )
    return Shown(
        level = fields.text(),
        badge = fields.flag(),
        display = fields.int().let { bit -> Display.entries.first { it.bit == bit } },
        rich = fields.flag(),
        stop = fields.flag(),
        actions = fields.rest { message.actions[int()] },
    )
}

/**
 * The image of a message of the pages read since the first one, a PNG or a
 * JPEG checked before anything decodes it; null when it has none, or a bad
 * one: show the message without it.
 */
fun Client.messageImage(message: Message): ByteArray? = Native.clientMessageImage(open(), message.id)

/** Answers with one of the choices of the button "answer". The administrators see it. */
fun Client.answerMessage(message: Message, choice: Choice) =
    Native.clientAnswerMessage(open(), message.id, choice.id)

/**
 * Agrees, for the whole account, that the administrators know which messages
 * were seen, or takes it back, which erases what was kept. Ask the user first.
 */
fun Client.shareViews(share: Boolean) = Native.clientShareViews(open(), share)

/**
 * Says that the whole text of these messages was read, since the user agreed.
 * False when the account does not share it any more, and nothing was sent.
 */
fun Client.saySeen(messages: List<Message>): Boolean =
    Native.clientSaySeen(open(), texts(*messages.map { it.id }.toTypedArray()))

internal fun Fields.message() = Message(
    id = text(), from = text(), author = text(), body = text(), created = text(),
    announcement = flag(), read = flagOrNull(), targeted = flag(), hasImage = flag(),
    blocks = list { Block(text(), list { list { Run(text(), flag()) } }) },
    actions = list {
        Action(
            kind = text(), name = text(), platform = text(), titleId = text(), homebrew = text(), appId = text(),
            screen = text(), label = text(), url = text(), host = text(), chosen = text(),
            choices = list { Choice(text(), text()) },
        )
    },
)
