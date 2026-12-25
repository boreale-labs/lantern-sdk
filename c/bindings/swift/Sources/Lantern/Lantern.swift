// A sketch of a Swift binding over the C API: the app's HTTP stack as the
// transport (URLSession, called synchronously from the client's thread),
// errors as Swift errors, a client freed with its object. The rest of the
// API follows the same pattern. This file has the handshake with the server's
// icon, a page of apps with the console each is for, the account and the
// messages; Messages.swift what a message holds beyond its text, Saves.swift the
// encrypted saves, Sections.swift the lists of games, Sources.swift the
// downloads, from the server and its mirrors, Offline.swift those that go on
// while the server is away, Sharing.swift a phone that gives its files to consoles
// then, and Telemetry.swift the telemetry. The CI builds the package and runs its tests.
import CLantern
import Foundation

public enum Lantern {
    /// lantern_version(): the C API version the library was built with.
    public static var version: UInt32 { lantern_version() }
    /// The specification's draft the library follows ("0.11").
    public static var specDraft: String { String(cString: lantern_spec_draft()) }

    /// The SHA-256 of `bytes`.
    public static func sha256(_ bytes: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        bytes.withUnsafeBufferPointer { lantern_sha256($0.baseAddress, $0.count, &out) }
        return out
    }

    /// The short fingerprint of a SHA-256 ("3F9A 1C07 B2E4 55D0"), shown next to a pairing code.
    public static func shortForm(_ sha256: [UInt8]) -> String {
        precondition(sha256.count == 32, "a SHA-256 is 32 bytes")
        var out = [CChar](repeating: 0, count: 20)
        sha256.withUnsafeBufferPointer { lantern_short_form($0.baseAddress, &out) }
        return String(cString: out)
    }
}

/// A lantern_error: its status (LANTERN_ERROR_*), and § 12's problem+json when the server sent one.
public struct LanternError: Error, CustomStringConvertible {
    public let status: Int32
    public let httpStatus: Int
    public let code: String
    public let detail: String
    /// Erase what `Client.permit(_:platform:)` gave, when any call throws this: the token was revoked, or the
    /// account frozen. False when the server is only away (L-27.6-2).
    public let erasesPermit: Bool

    init(_ error: lantern_error) {
        var copy = error
        erasesPermit = lantern_offline_erases(&copy)
        status = error.status
        httpStatus = Int(error.http_status)
        code = withUnsafeBytes(of: &copy.code_text) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
        detail = withUnsafeBytes(of: &copy.detail) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
    }

    public var description: String { "\(String(cString: lantern_status_name(status))): \(detail)" }
}

func newError() -> lantern_error {
    var error = lantern_error()
    error.struct_size = MemoryLayout<lantern_error>.size
    return error
}

func check(_ status: lantern_status, _ error: lantern_error) throws {
    if status < 0 {
        throw LanternError(error)
    }
}

func string(_ text: lantern_str) -> String {
    // Every lantern_str is NUL-terminated as well
    String(cString: text.data)
}

/// What the server answered.
public struct HTTPResponse {
    public var status: Int
    public var headers: [(String, String)]
    public var body: Data
    /// A file's bytes are better given piece by piece, after `body` (empty then): called until it answers nil.
    /// One that throws is a connection that was cut.
    public var next: (() throws -> Data?)?

    public init(status: Int, headers: [(String, String)], body: Data, next: (() throws -> Data?)? = nil) {
        self.status = status
        self.headers = headers
        self.body = body
        self.next = next
    }
}

/// The app's HTTP stack, called on the client's thread, which waits for it.
/// It does TLS (and pins the server's key, SPEC.md 5.3), follows no
/// redirect, and adds no header but Host and the body's framing.
public protocol Transport: AnyObject {
    func send(method: String, url: String, headers: [(String, String)], body: Data) throws -> HTTPResponse
}

/// The C callbacks' `user`: the Swift transports.
final class TransportBox {
    let transport: Transport
    let mirrors: MirrorTransport?

    init(_ transport: Transport, _ mirrors: MirrorTransport?) {
        self.transport = transport
        self.mirrors = mirrors
    }

    private func answer(_ r: lantern_request, _ headers: [(String, String)]) throws -> HTTPResponse {
        if let mirrors, r.by_ca || r.check != nil {
            let request = MirrorRequest(r, headers: headers)
            defer { request.forget() }
            return try mirrors.send(request)
        }
        let body = r.body_size == 0 ? Data() : Data(bytes: r.body, count: r.body_size)
        return try transport.send(method: string(r.method_name), url: string(r.url), headers: headers, body: body)
    }

    func send(_ request: UnsafePointer<lantern_request>, _ response: OpaquePointer,
              _ failure: UnsafeMutablePointer<lantern_error>?) -> lantern_status {
        let r = request.pointee
        var headers: [(String, String)] = []
        for i in 0..<r.header_count {
            headers.append((string(r.headers[i].name), string(r.headers[i].value)))
        }
        do {
            try give(try answer(r, headers), response)
        } catch {
            lantern_error_set(failure, lantern_status(LANTERN_ERROR_TRANSPORT), "\(error)")
            return lantern_status(LANTERN_ERROR_TRANSPORT)
        }
        return lantern_status(LANTERN_OK)
    }

    /// Until the client wants no more of it.
    private func give(_ answer: HTTPResponse, _ response: OpaquePointer) throws {
        if !lantern_response_status(response, UInt16(clamping: answer.status)) {
            return
        }
        for (name, value) in answer.headers {
            let goOn = name.withCString { n in
                value.withCString { v in lantern_response_header(response, n, strlen(n), v, strlen(v)) }
            }
            if !goOn {
                return
            }
        }
        var piece: Data? = answer.body
        while let bytes = piece {
            let goOn = bytes.withUnsafeBytes { raw in
                lantern_response_body(response, raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
            }
            piece = goOn ? try answer.next?() : nil
        }
    }
}

/// What the handshake says of the server.
public struct Server {
    public let uid: String
    public let name: String
    public let base: String
}

/// Whether a package is made for the console that asks (SPEC.md 6.1).
public enum ConsoleCheck: Int32 {
    /// Nothing to say: it names no console, or the app does not know its own.
    case unsaid = 0
    /// Made for this console.
    case listed = 1
    /// Made for another one: say so before downloading it, then refuse it or leave the choice to the user.
    case other = 2
}

/// One app of the library (SPEC.md 6.2); the rest of its fields follow the same pattern.
public struct App: Equatable {
    public let id: String
    public let appId: String
    public let name: String
    public let versionCode: UInt64
    public var console = ConsoleCheck.unsaid
    /// Its file, for `Client.open(_:memory:resume:)`.
    public var file: AppFile?
}

/// A page of apps; pass `next` as the next query's cursor, nil on the last page.
public struct AppsPage {
    public let items: [App]
    public let next: String?
}

/// The filters of `apps(_:)`; nil leaves one out, a page size of 0 is the server's.
public struct AppsQuery {
    public var platform: String?
    public var type: String?
    public var titleId: String?
    public var q: String?
    public var sort: String?
    public var pageSize: UInt32 = 0
    public var cursor: String?
    /// No filter, and not sent: the console the app runs on ("switch1", "switch2"), which `App.console` is
    /// checked against.
    public var console: String?

    public init() {}
}

/// The account this device is of (SPEC.md 5.8); `unread` is nil when the server does not count them.
public struct Account {
    public let name: String
    public let state: String
    public let device: String
    public let unread: UInt64?
    public let scopes: [String]
}

/// `body` with each string as a C string (nil stays NULL), all alive during the call.
func withCStrings<R>(_ strings: [String?], _ body: ([UnsafePointer<CChar>?]) -> R) -> R {
    func go(_ rest: ArraySlice<String?>, _ done: [UnsafePointer<CChar>?]) -> R {
        guard let first = rest.first else { return body(done) }
        if let text = first {
            return text.withCString { go(rest.dropFirst(), done + [$0]) }
        }
        return go(rest.dropFirst(), done + [nil])
    }
    return go(strings[...], [])
}

/// A lantern_client: one thread at a time. `mirrors` asks the mirrors that a grant names (SPEC.md 19.7); without
/// it every file comes from the server. `pace` hears what slows a file (Transfers.swift), and lets a download wait
/// for a server that asks to come back later, `longestWait` seconds in all without a byte; without it such an
/// answer is thrown at once. With a `line` as well, a file may wait for its turn (`ServerLine`).
public final class Client {
    private let box: TransportBox
    private let paceBox: PaceBox?
    private let line: ServerLine?
    private var transport: OpaquePointer?
    private var watch: OpaquePointer?
    /// The native client and its random, for the extensions of the other files.
    private(set) var random: OpaquePointer?
    private(set) var client: OpaquePointer?

    public init(origin: String, userAgent: String, platform: String? = nil, transport: Transport,
                mirrors: MirrorTransport? = nil, pace: PaceWatch? = nil, longestWait: UInt32 = 600,
                line: ServerLine? = nil) throws {
        precondition(longestWait > 0, "a wait lasts a second at least")
        box = TransportBox(transport, mirrors)
        paceBox = pace.map { PaceBox($0) }
        self.line = line
        var callbacks = lantern_transport_callbacks()
        callbacks.struct_size = MemoryLayout<lantern_transport_callbacks>.size
        callbacks.user = Unmanaged.passUnretained(box).toOpaque()
        callbacks.send = { user, request, response, error in
            let box = Unmanaged<TransportBox>.fromOpaque(user!).takeUnretainedValue()
            return box.send(request!, response!, error)
        }
        // Without a MirrorTransport no mirror is asked: files come from the server
        callbacks.checks_peers = mirrors != nil
        callbacks.judges_mirrors = mirrors != nil
        var error = newError()
        try check(lantern_transport_create(&callbacks, nil, &self.transport, &error), error)
        try check(lantern_random_create_system(nil, &random, &error), error)
        if let paceBox {
            watch = try paceBox.create()
        }
        var config = lantern_client_config()
        config.struct_size = MemoryLayout<lantern_client_config>.size
        config.transport = self.transport
        config.random = random
        config.pace = watch
        config.longest_wait_s = longestWait
        config.line = line?.line
        // The client copies the strings
        let status: lantern_status = origin.withCString { o in
            userAgent.withCString { u in
                (platform ?? "").withCString { p in
                    config.origin = o
                    config.user_agent = u
                    config.platform = platform == nil ? nil : p
                    return lantern_client_create(&config, &self.client, &error)
                }
            }
        }
        if status < 0 {
            // Every stored property is set, so deinit runs after this throw:
            // it frees the transport, the watch and the random (and a null client), once
            throw LanternError(error)
        }
    }

    deinit {
        lantern_client_free(client)
        lantern_pace_watch_free(watch)
        lantern_transport_free(transport)
        lantern_random_free(random)
    }

    /// GET /.well-known/lantern; nil for a handshake of a newer schema (SPEC.md 3.2).
    public func handshake() throws -> Server? {
        var error = newError()
        var shake: OpaquePointer?
        let status = lantern_client_handshake(client, &shake, &error)
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_handshake_free(shake) }
        return Server(uid: string(lantern_handshake_get_uid(shake)), name: string(lantern_handshake_get_name(shake)),
                      base: string(lantern_handshake_get_base(shake)))
    }

    /// GET /apps (SPEC.md 6.2): one page, after handshake(); nil for a document of a newer schema.
    public func apps(_ query: AppsQuery = AppsQuery()) throws -> AppsPage? {
        var error = newError()
        var page: OpaquePointer?
        let status: lantern_status = withCStrings(
            [query.platform, query.type, query.titleId, query.q, query.sort, query.cursor]
        ) { texts in
            var request = lantern_apps_query()
            request.struct_size = MemoryLayout<lantern_apps_query>.size
            request.platform = texts[0]
            request.type = texts[1]
            request.title_id = texts[2]
            request.q = texts[3]
            request.sort = texts[4]
            request.page_size = query.pageSize
            request.cursor = texts[5]
            return lantern_client_apps(client, &request, &page, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_apps_page_free(page) }
        var items: [App] = []
        for index in 0..<lantern_apps_page_get_items_count(page) {
            let app = lantern_apps_page_get_items_at(page, index)
            var code: UInt64 = 0
            _ = lantern_app_get_version_code(app, &code)
            items.append(App(id: string(lantern_app_get_id(app)), appId: string(lantern_app_get_app_id(app)),
                             name: string(lantern_app_get_name(app)), versionCode: code,
                             console: ConsoleCheck(rawValue: withCStrings([query.console]) { mine in
                                 lantern_app_console_check(app, mine[0], nil)
                             }) ?? .unsaid, file: AppFile(app)))
        }
        let next = string(lantern_apps_page_get_next(page))
        return AppsPage(items: items, next: next.isEmpty ? nil : next)
    }

    /// The schema the server writes for a family, 0 when it does not offer it.
    public func offers(_ family: lantern_family) -> UInt64 {
        lantern_client_offers(client, family)
    }

    /// The server's icon, a PNG or a JPEG checked before anything decodes it (SPEC.md 4.2); nil when there is
    /// none, or a bad one: show your own. It proves nothing of who the server is.
    public func serverIcon() throws -> Data? {
        var error = newError()
        var icon: OpaquePointer?
        let status = lantern_client_server_icon(client, &icon, &error)
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        return take(icon)
    }

    /// The token of this device, sent to the server's origin alone.
    public func setToken(_ token: String) throws {
        var error = newError()
        try check(lantern_client_set_bearer_token(client, token, &error), error)
    }

    /// A token bound to `key`, the one this device paired with: every request that carries it is signed.
    public func setToken(_ token: String, key: DeviceKey) throws {
        var error = newError()
        let status = key.lend { lantern_client_set_credentials(client, token, $0, &error) }
        try check(status, error)
    }

    /// The account of the token (SPEC.md 5.8); nil for a document of a newer schema.
    public func account() throws -> Account? {
        var error = newError()
        var account: OpaquePointer?
        let status = lantern_client_account(client, &account, &error)
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_account_details_free(account) }
        var unread: UInt64 = 0
        let counted = lantern_account_totals_get_unread(lantern_account_details_get_totals(account), &unread)
        return Account(name: string(lantern_account_details_get_name(account)),
                       state: string(lantern_account_details_get_state(account)),
                       device: string(lantern_account_device_get_device(lantern_account_details_get_device(account))),
                       unread: counted ? unread : nil,
                       scopes: (0..<lantern_account_details_get_scopes_count(account)).map {
                           string(lantern_account_details_get_scopes_at(account, $0))
                       })
    }

    /// Signs this device out. The client forgets the token whatever the server answers; false when the server
    /// did not confirm: tell the user that the access may still exist there. An app that keeps the token
    /// itself (the keychain) erases it too.
    public func signOut() throws -> Bool {
        var error = newError()
        var revoked = false
        try check(lantern_client_sign_out(client, nil, &revoked, &error), error)
        return revoked
    }

    /// A page of the conversation with the administrators; nil for a document of a newer schema.
    public func messages(cursor: String? = nil) throws -> MessagesPage? {
        var error = newError()
        var page: OpaquePointer?
        let status: lantern_status = withCStrings([cursor]) { texts in
            var query = lantern_page_query()
            query.struct_size = MemoryLayout<lantern_page_query>.size
            query.cursor = texts[0]
            return lantern_client_messages(client, &query, &page, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        let list = page
        let owner = Owned { lantern_messages_free(list) }
        var unread: UInt64 = 0
        _ = lantern_messages_get_unread(page, &unread)
        let next = string(lantern_messages_get_next(page))
        return MessagesPage(items: (0..<lantern_messages_get_items_count(page)).map {
            Message(lantern_messages_get_items_at(page, $0), owner: owner)
        }, unread: unread, next: next.isEmpty ? nil : next)
    }

    /// What `sendMessage` sends with a message: draw it once per message, and keep it with the draft.
    public func newClientId() throws -> String {
        var error = newError()
        var id = [CChar](repeating: 0, count: Int(LANTERN_CLIENT_ID_SIZE))
        try check(lantern_client_new_client_id(client, &id, &error), error)
        return String(cString: id)
    }

    /// Writes to the administrators. After a cut, call again with the same `clientId`: the server keeps one
    /// message. Nil when it was sent but the answer is of a newer schema.
    public func sendMessage(clientId: String, body: String, replyTo: String? = nil) throws -> Message? {
        precondition(!body.utf8.contains(0), "a message holds no NUL")
        var error = newError()
        var sent: OpaquePointer?
        let status: lantern_status = withCStrings([clientId, body, replyTo]) { texts in
            var draft = lantern_message_create()
            draft.struct_size = MemoryLayout<lantern_message_create>.size
            draft.client_id = texts[0]
            draft.body = texts[1]
            draft.reply_to = texts[2]
            return lantern_client_send_message(client, &draft, &sent, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        let message = sent
        return Message(message, owner: Owned { lantern_message_free(message) })
    }

    /// Marks as read the message `upTo` and all before it, on every device of the account.
    public func markMessagesRead(upTo: String) throws {
        var error = newError()
        try check(lantern_client_mark_messages_read(client, upTo, &error), error)
    }
}
