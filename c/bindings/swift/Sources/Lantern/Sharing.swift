// This device gives its files to the consoles nearby while their server is away
// (SPEC.md 27.4, 27.5), on the permits that the server signed. Nothing is given
// before its user turned it on. The library opens no port: the app's HTTPS
// server (Network.framework, SwiftNIO) hands each request to `Sharing.answer()`, sends
// what it says and then calls `finish()`; Bonjour says what `announcement()` gives.
import CLantern
import Foundation

/// The files this device holds whole, checked against its server's document: a download that goes on, a save or an
/// update never. Called on the thread of `Sharing.answer()`, one call at a time; what it throws comes out there.
public protocol HeldFiles: AnyObject {
    /// The size of the file of that SHA-256; nil when there is none.
    func size(of sha256: [UInt8]) throws -> UInt64?

    /// The size of its chunk index, as the server gave it (`AppChunks`); nil when none was kept.
    func indexSize(of sha256: [UInt8]) throws -> UInt64?
}

extension HeldFiles {
    public func indexSize(of sha256: [UInt8]) throws -> UInt64? { nil }
}

/// The bytes to send: `length` of them from `offset`, of a file, or of its chunk index.
public struct SharedPart: Equatable, Sendable {
    public let sha256: [UInt8]
    public let isIndex: Bool
    public let offset: UInt64
    public let length: UInt64
}

/// What to send back: `headers` hold the length and the Date, which must be this one and not the HTTP server's
/// (L-27.4-3); then the bytes of `part`, or `body` without one. Call `finish()` once it is sent, or once the
/// connection was cut: it holds one of the downloads that go on at once. Letting go of it does the same.
public final class SharedAnswer: @unchecked Sendable {
    public let status: Int
    public let headers: [(String, String)]
    public let body: Data
    public let part: SharedPart?
    private let lock = NSLock()
    private var gate: SharingGate?

    fileprivate init(_ answer: OpaquePointer?, _ gate: SharingGate) {
        status = Int(lantern_peer_answer_status(answer))
        headers = (0..<lantern_peer_answer_header_count(answer)).compactMap {
            var header = lantern_header()
            return lantern_peer_answer_header_at(answer, $0, &header) ? (string(header.name), string(header.value)) : nil
        }
        let text = lantern_peer_answer_body(answer)
        body = text.size == 0 ? Data() : Data(bytes: text.data, count: text.size)
        if lantern_peer_answer_serve(answer) {
            var sha256 = [UInt8](repeating: 0, count: 32)
            lantern_peer_answer_sha256(answer, &sha256)
            part = SharedPart(sha256: sha256, isIndex: lantern_peer_answer_index(answer),
                              offset: lantern_peer_answer_offset(answer), length: lantern_peer_answer_length(answer))
        } else {
            part = nil
        }
        self.gate = lantern_peer_answer_slot(answer) ? gate : nil
    }

    deinit {
        finish()
    }

    /// It was sent, or cut: its place back, once however often this is called.
    public func finish() {
        let held = lock.withLock {
            defer { gate = nil }
            return gate
        }
        held?.release()
    }
}

/// The app as C calls it. Nothing is thrown through C: `Sharing` throws it once the call returned.
private final class SharingBox {
    let files: HeldFiles
    let keep: (String) throws -> Void
    /// Not the app's any more: one thread at a time in it, that of a request included.
    let client: Client
    let asking = NSLock()
    /// In the gate's lock
    var filesThrew: Error?
    private let saving = NSLock()
    private var keepThrew: Error?

    init(_ files: HeldFiles, _ client: Client, _ keep: @escaping (String) throws -> Void) {
        self.files = files
        self.client = client
        self.keep = keep
    }

    func size(_ ask: ([UInt8]) throws -> UInt64?, _ sha256: UnsafePointer<UInt8>?,
              _ out: UnsafeMutablePointer<UInt64>?) -> Bool {
        do {
            guard let size = try ask([UInt8](UnsafeBufferPointer(start: sha256, count: 32))) else { return false }
            out?.pointee = size
            return true
        } catch {
            filesThrew = error
            return false
        }
    }

    /// An empty one: a newer version of the app kept its own, which stays.
    func save(_ state: String) {
        if state.isEmpty {
            return
        }
        saving.withLock {
            do {
                try keep(state)
            } catch {
                keepThrew = error
            }
        }
    }

    func rethrow() throws {
        let threw = saving.withLock {
            defer { keepThrew = nil }
            return keepThrew
        }
        if let threw {
            throw threw
        }
    }
}

/// The gate and its holder: freed with the last answer that is being sent.
private final class SharingGate: @unchecked Sendable {
    let box: SharingBox
    private(set) var holder: OpaquePointer?
    private var gate: OpaquePointer?
    /// The gate is one thread's at a time. Taken before the client's, never after: a request may ask the server.
    private let lock = NSLock()

    init(_ box: SharingBox, _ permit: KeptPermit, _ spki: [UInt8], everyone: Bool, slots: UInt32, base: String,
         state: String?) throws {
        self.box = box
        let user = Unmanaged.passUnretained(box).toOpaque()
        var home = lantern_offline_home_callbacks()
        home.struct_size = MemoryLayout<lantern_offline_home_callbacks>.size
        home.user = user
        home.ask_withdrawn = { user, answer in
            let box = Unmanaged<SharingBox>.fromOpaque(user!).takeUnretainedValue()
            box.asking.withLock { lantern_client_ask_withdrawn(box.client.client, answer) }
        }
        home.keep = { user, kept in
            Unmanaged<SharingBox>.fromOpaque(user!).takeUnretainedValue().save(string(kept))
        }
        var files = lantern_held_files_callbacks()
        files.struct_size = MemoryLayout<lantern_held_files_callbacks>.size
        files.user = user
        files.size_of = { user, sha256, size in
            let box = Unmanaged<SharingBox>.fromOpaque(user!).takeUnretainedValue()
            return box.size(box.files.size(of:), sha256, size)
        }
        files.index_size_of = { user, sha256, size in
            let box = Unmanaged<SharingBox>.fromOpaque(user!).takeUnretainedValue()
            return box.size(box.files.indexSize(of:), sha256, size)
        }
        var error = newError()
        var server = lantern_grant_key()
        _ = lantern_kept_permit_server(permit.kept, &server)
        let account = string(lantern_kept_permit_account(permit.kept))
        let status: lantern_status = withCStrings([account, state, base]) { texts in
            withUnsafePointer(to: server) { server in
                var options = lantern_offline_holder_options()
                options.struct_size = MemoryLayout<lantern_offline_holder_options>.size
                options.server = server
                options.has_spki = true
                withUnsafeMutableBytes(of: &options.spki) { $0.copyBytes(from: spki) }
                options.account = texts[0]
                options.everyone = everyone
                options.kept = texts[1]
                let made = lantern_offline_holder_create(&options, &home, nil, nil, &holder, &error)
                if made < 0 {
                    return made
                }
                var limits = lantern_peer_limits()
                limits.struct_size = MemoryLayout<lantern_peer_limits>.size
                limits.slots = slots
                limits.base = texts[2]
                // The server's grants do not say whose device asks
                return lantern_peer_gate_create(server, everyone ? 1 : 0, &files, nil, &limits, nil, &gate, &error)
            }
        }
        // Every stored property is set: deinit runs after a throw
        try check(status, error)
        lantern_offline_holder_set_enabled(holder, false) // L-27.5-5
        lantern_peer_gate_set_offline(gate, holder)
    }

    deinit {
        lantern_peer_gate_free(gate)
        lantern_offline_holder_free(holder)
    }

    func handle(_ request: inout lantern_peer_request, on: Bool) throws -> SharedAnswer {
        try lock.withLock {
            var error = newError()
            var answer: OpaquePointer?
            box.filesThrew = nil
            lantern_peer_gate_set_enabled(gate, on)
            try check(lantern_peer_gate_handle(gate, &request, &answer, &error), error)
            defer { lantern_peer_answer_free(answer) }
            if let threw = box.filesThrew {
                // No place was taken: the size of what is given is known by then
                throw threw
            }
            return SharedAnswer(answer, self)
        }
    }

    func release() {
        lock.withLock { lantern_peer_gate_release(gate) }
    }

    /// Nil: none. What changed is then kept.
    func set(card: String?) {
        lantern_offline_holder_set_card(holder, card)
        var error = newError()
        var kept: OpaquePointer?
        if lantern_offline_holder_kept(holder, nil, &kept, &error) >= 0 {
            box.save(String(decoding: take(kept), as: UTF8.self))
        }
    }
}

/// This device, as one that gives the files of one server; off when made. Ask its user, then `start()`. While it is
/// on, call `follow()` every few seconds from one thread, and `answer()` from those of the HTTPS server.
///
/// `permit` is the one of this device: it says which server and which account. `uid` is the one this device gives
/// itself (a UUID in lower case, drawn once), and `certificate`, in DER, the one its HTTPS server shows: keep both,
/// and the certificate's key, from one run to the next, because the card that the server signs names them.
///
/// `client`, with the token and the `DeviceKey`, is used here alone. Its transport must give up after ten seconds.
/// `state` is what `keep` was last given: with it, a device that starts while the server is away gives its files all
/// the same. `keep` is called by `follow()` and `answer()`, once a minute.
///
/// `everyone`: the user lets every device of the server ask, and not those of their own account alone. It takes the
/// server's grants too (SPEC.md 19.3), which do not say whose device asks.
public final class Sharing: @unchecked Sendable {
    private let permit: KeptPermit
    private let uid: String
    private let spki: [UInt8]
    private let slots: UInt32
    private let base: String
    private let box: SharingBox
    private let gate: SharingGate
    private let lock = NSLock()
    private var on = false
    /// In the client's lock; by the wall clock: a device that sleeps counts too.
    private var cardAt = Date.distantPast
    private var triedAt = Date.distantPast

    public init(permit: KeptPermit, uid: String, certificate: Data, files: HeldFiles, client: Client,
                state: String? = nil, everyone: Bool = false, slots: UInt32 = 2, base: String = "/lantern",
                keep: @escaping (String) throws -> Void) throws {
        precondition((1...8).contains(slots), "1 to 8 downloads at once")
        var error = newError()
        var spki = [UInt8](repeating: 0, count: 32)
        try check(lantern_spki_sha256([UInt8](certificate), certificate.count, &spki, &error), error)
        self.permit = permit
        self.uid = uid
        self.spki = spki
        self.slots = slots
        self.base = base
        box = SharingBox(files, client, keep)
        gate = try SharingGate(box, permit, spki, everyone: everyone, slots: slots, base: base, state: state)
    }

    /// Whether it is on: a transfer that goes on once it is off is to be cut.
    public var isOn: Bool { lock.withLock { on } }

    /// The user lets this device give its files (L-27.5-5). False, and nothing starts, when the permit says that the
    /// owner of the server does not let the devices of its users give theirs.
    public func start() -> Bool {
        if !lantern_kept_permit_peers(permit.kept) {
            return false
        }
        box.asking.withLock {
            cardAt = .distantPast
            triedAt = .distantPast
            turn(on: true)
        }
        return true
    }

    /// The user wants it no more: nothing is given from now on, whatever the server answers. It is then told, on this
    /// thread: false when it did not confirm, which changes nothing here.
    @discardableResult
    public func stop() -> Bool {
        turn(on: false)
        return box.asking.withLock {
            gate.set(card: nil)
            var error = newError()
            return (try? box.client.handshake()) != nil && lantern_client_drop_card(box.client.client, &error) >= 0
        }
    }

    /// Asks the server what it withdrew, once a minute, and for the card that says to the others that this device is
    /// one of its own, once a day; returns at once in between. Call it every few seconds while this is on, off the
    /// main thread.
    ///
    /// Whether this device may give now. False while the server is away and nothing is known of it yet. When the
    /// server refuses the card, sharing turns itself off, and the refusal is thrown: tell the user (L-27.5-9). What
    /// `keep` threw is thrown here too.
    public func follow() throws -> Bool {
        if !isOn {
            return false
        }
        let serves = lantern_offline_holder_follow(gate.holder)
        try box.rethrow()
        try renewCard(serves)
        return serves && isOn
    }

    /// What to answer to a request: its method, its target as received ("/lantern/v1/…"), its headers, the address
    /// it comes from, without its port, and whether it came over TLS, by this HTTP server itself. Never guess that
    /// last one: in clear, nothing is given but on the loopback, for tests.
    ///
    /// Without `follow()`, it may wait ten seconds for the server.
    public func answer(method: String, target: String, headers: [(String, String)], remote: String,
                       tls: Bool) throws -> SharedAnswer {
        func value(_ name: String) -> String? {
            let lines = headers.filter { $0.0.lowercased() == name }.map(\.1)
            return lines.isEmpty ? nil : lines.joined(separator: ", ")
        }
        // An address of the link comes with its interface
        let address = remote.split(separator: "%", omittingEmptySubsequences: false).first.map { String($0) }
        let result: Result<SharedAnswer, Error> = withCStrings([
            method, target, address, value("lantern-grant"), value("range"), value("if-range"), value("host"),
            value("lantern-permit"), value("lantern-proof"), value("lantern-holder"), value("signature-input"),
            value("signature"),
        ]) { texts in
            var request = lantern_peer_request()
            request.struct_size = MemoryLayout<lantern_peer_request>.size
            request.method = texts[0]
            request.target = texts[1]
            request.remote_address = texts[2]
            request.grant = texts[3]
            request.range = texts[4]
            request.if_range = texts[5]
            request.host = texts[6]
            request.permit = texts[7]
            request.proof = texts[8]
            request.holder = texts[9]
            request.signature_input = texts[10]
            request.signature = texts[11]
            request.tls = tls
            return Result { try gate.handle(&request, on: isOn) }
        }
        return try result.get()
    }

    /// What to say on the network of this device, `port` being its HTTPS server's: only while this is on.
    public func announcement(name: String, port: UInt16) throws -> SharingAnnouncement {
        try SharingAnnouncement(self, permit, name: name, port: port, uid: uid, base: base, spki: spki, slots: slots)
    }

    private func turn(on value: Bool) {
        lock.withLock {
            on = value
            lantern_offline_holder_set_enabled(gate.holder, value)
        }
    }

    private func renewCard(_ serves: Bool) throws {
        try box.asking.withLock {
            let now = Date()
            func past(_ time: TimeInterval, since then: Date) -> Bool {
                !(0..<time).contains(now.timeIntervalSince(then))
            }
            // A server that refuses to say what it withdrew says why when it is asked for a card
            guard isOn, !serves || past(86400, since: cardAt), past(60, since: triedAt) else { return }
            triedAt = now
            var error = newError()
            var card: OpaquePointer?
            do {
                _ = try box.client.handshake()
                try check(lantern_client_share_card(box.client.client, uid, spki, nil, &card, &error), error)
            } catch let failure as LanternError {
                if !failure.refusesCard {
                    return // away, or busy: in a minute
                }
                turn(on: false)
                gate.set(card: nil)
                throw failure
            }
            cardAt = now
            gate.set(card: String(decoding: take(card), as: UTF8.self))
        }
    }
}

extension LanternError {
    /// Integrity and unsupported: a card that is not this device's, or a server that has none to give.
    fileprivate var refusesCard: Bool {
        status == lantern_status(LANTERN_ERROR_INTEGRITY) || status == lantern_status(LANTERN_ERROR_UNSUPPORTED)
            || ((400..<500).contains(httpStatus) && httpStatus != 408 && httpStatus != 429)
    }
}

/// What says to the consoles of the network that this device gives files. Register `name`, `serviceType`, `port` and
/// `txt` with Bonjour (NWListener.Service, NetService), and, where the app may listen on UDP port 47115, send back
/// what `reply()` gives. Take both away when sharing stops.
public final class SharingAnnouncement: @unchecked Sendable {
    public let serviceType = "_lantern-peer._tcp"
    public let name: String
    public let port: UInt16
    public let txt: [String: String]
    private let sharing: Sharing
    private let lock = NSLock()
    private var responder: OpaquePointer?

    fileprivate init(_ sharing: Sharing, _ permit: KeptPermit, name: String, port: UInt16, uid: String, base: String,
                     spki: [UInt8], slots: UInt32) throws {
        self.sharing = sharing
        self.name = name
        self.port = port
        var error = newError()
        var pairs: OpaquePointer?
        var made: OpaquePointer?
        var server = lantern_grant_key()
        _ = lantern_kept_permit_server(permit.kept, &server)
        let status: lantern_status = withCStrings([uid, name, base]) { texts in
            withUnsafePointer(to: server.uid) { servers in
                var says = lantern_peer_announcement()
                says.struct_size = MemoryLayout<lantern_peer_announcement>.size
                says.uid = texts[0]
                says.name = texts[1]
                says.base = texts[2]
                says.port = port
                says.slots = slots
                says.has_spki = true
                withUnsafeMutableBytes(of: &says.spki) { $0.copyBytes(from: spki) }
                says.servers = servers
                says.server_count = 1
                let status = lantern_peer_txt(&says, nil, &pairs, &error)
                return status < 0 ? status : lantern_peer_responder_create(&says, nil, &made, &error)
            }
        }
        defer { lantern_strings_free(pairs) }
        responder = made
        var txt: [String: String] = [:]
        for index in 0..<lantern_strings_count(pairs) {
            let pair = string(lantern_strings_at(pairs, index)).split(separator: "=", maxSplits: 1)
            txt[String(pair[0])] = pair.count > 1 ? String(pair[1]) : ""
        }
        self.txt = txt
        try withExtendedLifetime(permit) { try check(status, error) }
    }

    deinit {
        lantern_peer_responder_free(responder)
    }

    /// What to send back to `address`, without its port; nil: stay silent, as when sharing is off.
    public func reply(to datagram: Data, from address: String) -> Data? {
        if !sharing.isOn {
            return nil
        }
        return lock.withLock {
            var reply = lantern_str()
            let host = address.split(separator: "%", omittingEmptySubsequences: false).first.map { String($0) }
            let said = datagram.withUnsafeBytes { raw in
                lantern_peer_responder_reply(responder, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, host,
                                             &reply)
            }
            return said ? Data(bytes: reply.data, count: reply.size) : nil
        }
    }
}
