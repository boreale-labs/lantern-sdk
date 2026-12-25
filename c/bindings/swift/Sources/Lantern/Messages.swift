// What a message holds beyond its text (SPEC.md 5.9): blocks, an image,
// buttons, and that telemetry chose whom it went to. The library draws
// nothing: it says what this app may show, and the app shows it.
import CLantern
import Foundation

/// What the library gave, freed with the last value that borrows from it.
final class Owned {
    private let free: () -> Void

    init(_ free: @escaping () -> Void) {
        self.free = free
    }

    deinit {
        free()
    }
}

/// The bits of a set of the library's choices.
extension Set where Element: RawRepresentable, Element.RawValue == UInt32 {
    var bits: UInt32 { reduce(0) { $0 | $1.rawValue } }

    init(bits: UInt32) where Element: CaseIterable {
        self = Set(Element.allCases.filter { bits & $0.rawValue != 0 })
    }
}

/// A message with the administrators (SPEC.md 5.9): `from` is "account" or "server", and `read` is nil for
/// the account's own. Show every text as plain text, and open no address it holds unless the user asks.
/// `body` is always the whole text; `shown(_:)` says whether to show `blocks` instead, and which of `actions`.
public struct Message {
    public let id: String
    public let from: String
    public let author: String
    public let body: String
    public let created: String
    public let announcement: Bool
    public let read: Bool?
    /// The administrators chose whom it went to by the telemetry of the consoles.
    public let targeted: Bool
    /// `Client.messageImage(_:)` gives it.
    public let hasImage: Bool
    public let blocks: [Block]
    public let actions: [Action]

    let native: OpaquePointer?
    private let owner: Owned

    /// `owner` keeps `message` alive.
    init(_ message: OpaquePointer?, owner: Owned) {
        var flag = false
        native = message
        self.owner = owner
        id = string(lantern_message_get_id(message))
        from = string(lantern_message_get_from(message))
        author = string(lantern_message_get_author(message))
        body = string(lantern_message_get_body(message))
        created = string(lantern_message_get_created(message))
        announcement = lantern_message_get_announcement(message, &flag) && flag
        read = lantern_message_get_read(message, &flag) ? flag : nil
        targeted = lantern_message_get_targeted(message, &flag) && flag
        hasImage = lantern_message_get_image(message) != nil
        blocks = (0..<lantern_message_get_rich_count(message)).map {
            Block(lantern_message_get_rich_at(message, $0))
        }
        actions = (0..<lantern_message_get_actions_count(message)).map {
            Action(lantern_message_get_actions_at(message, $0))
        }
    }

    /// What to show of it: never more than it asks, nor than its user allows.
    public func shown(_ abilities: Abilities) -> Shown {
        var able = lantern_message_abilities()
        able.struct_size = MemoryLayout<lantern_message_abilities>.size
        able.actions = abilities.actions.bits
        able.screens = abilities.screens.bits
        able.most = abilities.most.rawValue
        able.opening = abilities.opening
        able.playing = abilities.playing
        var shown = lantern_shown_message()
        shown.struct_size = MemoryLayout<lantern_shown_message>.size
        _ = withExtendedLifetime(owner) { lantern_show_message(native, &able, &shown) }
        let places = withUnsafeBytes(of: shown.actions) { Array($0.bindMemory(to: Int.self)) }
        return Shown(level: String(cString: shown.level), badge: shown.badge,
                     display: Display(rawValue: shown.display) ?? .list, rich: shown.rich, stop: shown.stop,
                     actions: places.prefix(shown.action_count).map { actions[$0] })
    }
}

/// A page of messages, the newest first; pass `next` as the next call's cursor, nil on the last page.
public struct MessagesPage {
    public let items: [Message]
    public let unread: UInt64
    public let next: String?
}

/// A piece of a block's text.
public struct Run: Equatable {
    public let text: String
    public let bold: Bool

    public init(text: String, bold: Bool) {
        self.text = text
        self.bold = bold
    }

    init(_ run: OpaquePointer?) {
        var flag = false
        text = string(lantern_message_run_get_text(run))
        bold = lantern_message_run_get_bold(run, &flag) && flag
    }
}

/// A block of a rich text: a "heading" and a "paragraph" have one item, a "list" some.
public struct Block: Equatable {
    public let kind: String
    public let items: [[Run]]

    init(_ block: OpaquePointer?) {
        kind = string(lantern_message_rich_get_kind(block))
        let runs = (0..<lantern_message_rich_get_runs_count(block)).map {
            Run(lantern_message_rich_get_runs_at(block, $0))
        }
        items = (runs.isEmpty ? [] : [runs]) + (0..<lantern_message_rich_get_items_count(block)).map { place in
            let item = lantern_message_rich_get_items_at(block, place)
            return (0..<lantern_message_block_item_get_runs_count(item)).map {
                Run(lantern_message_block_item_get_runs_at(item, $0))
            }
        }
    }
}

/// A choice of an answer.
public struct Choice: Equatable {
    public let id: String
    public let label: String
}

/// A button; nothing happens before the user presses it. `kind` is a word of § 5.9 ("open_title",
/// "get_title", "answer", "link"…), and "" stands for what a button of that kind does not have.
public struct Action: Equatable {
    public let kind: String
    public let name: String
    public let platform: String
    public let titleId: String
    public let homebrew: String
    public let appId: String
    public let screen: String
    public let label: String
    public let url: String
    /// Show it beside a link, before anything opens.
    public let host: String
    /// The id of the choice the account answered, "" before it did.
    public let chosen: String
    public let choices: [Choice]

    init(_ action: OpaquePointer?) {
        kind = string(lantern_message_action_get_kind(action))
        name = string(lantern_message_action_get_name(action))
        platform = string(lantern_message_action_get_platform(action))
        titleId = string(lantern_message_action_get_title_id(action))
        homebrew = string(lantern_message_action_get_homebrew(action))
        appId = string(lantern_message_action_get_app_id(action))
        screen = string(lantern_message_action_get_screen(action))
        label = string(lantern_message_action_get_label(action))
        url = string(lantern_message_action_get_url(action))
        chosen = string(lantern_message_action_get_chosen(action))
        choices = (0..<lantern_message_action_get_choices_count(action)).map {
            let choice = lantern_message_action_get_choices_at(action, $0)
            return Choice(id: string(lantern_message_choice_get_id(choice)),
                          label: string(lantern_message_choice_get_label(choice)))
        }
        // "" for an address that is not to be opened
        var text: OpaquePointer?
        let status = lantern_link_host(lantern_message_action_get_url(action).data, nil, &text, nil)
        host = status == lantern_status(LANTERN_OK) ? string(lantern_string_view(text)) : ""
        lantern_string_free(text)
    }
}

/// The kinds of buttons an app has (LANTERN_MESSAGE_*).
public enum ActionKind: UInt32, CaseIterable {
    case openTitle = 1
    case openHomebrew = 2
    case getTitle = 4
    case openScreen = 8
    case answer = 16
    case link = 32
}

/// The screens that the button "open_screen" opens.
public enum Screen: UInt32, CaseIterable {
    case updates = 1
    case downloads = 2
    case requests = 4
    case account = 8
    case telemetry = 16
}

/// The ways to show a message, from the least to the most.
public enum Display: UInt32 {
    case list = 1
    case brief = 2
    case banner = 4
    case poster = 8
}

/// What this app can do with a message, now.
public struct Abilities {
    public var actions: Set<ActionKind> = []
    public var screens: Set<Screen> = []
    /// The most its user lets this server show: a poster only once they allowed it.
    public var most = Display.banner
    /// The app is opening, the only moment for a poster.
    public var opening = false
    /// A game runs: nothing is shown over it.
    public var playing = false

    public init() {}
}

/// What to show of a message.
public struct Shown {
    /// "quiet", "info" or "important".
    public let level: String
    /// It counts among the unread ones.
    public let badge: Bool
    /// How to show it, at most.
    public let display: Display
    /// Show its blocks, and not its `body`.
    public let rich: Bool
    /// Say that telemetry chose who got it, and lead to stopping that:
    /// `Client.stopTelemetry(_:console:homebrew:_:)` with `.use(.messages)`.
    public let stop: Bool
    /// The buttons to show.
    public let actions: [Action]
}

extension Client {
    /// The image of a message, a PNG or a JPEG checked before anything decodes it; nil when it has none, or a
    /// bad one: show the message without it.
    public func messageImage(_ message: Message) throws -> Data? {
        guard message.hasImage else { return nil }
        var error = newError()
        var bytes: OpaquePointer?
        let status = withExtendedLifetime(message) {
            lantern_client_message_image(client, lantern_message_get_image(message.native), &bytes, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        return take(bytes)
    }

    /// Answers with one of the choices of the button "answer". The administrators see it.
    public func answer(_ message: Message, _ choice: Choice) throws {
        var error = newError()
        try check(lantern_client_answer_message(client, message.id, choice.id, &error), error)
    }

    /// Agrees, for the whole account, that the administrators know which messages were seen, or takes it back,
    /// which erases what was kept. Ask the user first.
    public func shareViews(_ share: Bool) throws {
        var error = newError()
        var account: OpaquePointer?
        let status = lantern_client_share_views(client, share, &account, &error)
        lantern_account_details_free(account)
        try check(status, error)
    }

    /// Says that the whole text of these messages was read, since the user agreed. False when the account does
    /// not share it any more, and nothing was sent.
    public func saySeen(_ messages: [Message]) throws -> Bool {
        var error = newError()
        var shared = false
        let status = withCStrings(messages.map(\.id)) { ids in
            lantern_client_say_seen(client, ids, ids.count, &shared, &error)
        }
        try check(status, error)
        return shared
    }
}

/// The bytes of a lantern_string, which is freed.
func take(_ text: OpaquePointer?) -> Data {
    defer { lantern_string_free(text) }
    let bytes = lantern_string_view(text)
    return Data(bytes: bytes.data, count: bytes.size)
}
