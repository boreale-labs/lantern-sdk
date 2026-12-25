// What slows a download (SPEC.md 5.10, 6.7): what the server and its mirrors
// say of their own pace, the waits they ask for, and what the app measured, for
// its own advice and for the section `transfers` of telemetry (Telemetry.swift).
import CLantern
import Foundation

/// What a server says of the bytes it sends.
public enum Pace: Equatable {
    /// Whose limit it is.
    public enum On: Int32 {
        case account = 1
        case device = 2
    }

    /// The server holds the bytes back. `on`: nil for the server's own limit, or when it is not said; `endsIn`: in
    /// how many seconds it ends, nil when it is not said.
    case limited(on: On?, endsIn: UInt32?)
    /// Others download too.
    case busy
    /// The file comes from a slower place.
    case cold

    init?(_ pace: lantern_pace) {
        switch Int(pace.word) {
        case Int(LANTERN_PACE_LIMITED):
            self = .limited(on: On(rawValue: pace.on), endsIn: pace.ends_in == 0 ? nil : pace.ends_in)
        case Int(LANTERN_PACE_BUSY): self = .busy
        case Int(LANTERN_PACE_COLD): self = .cold
        default: return nil
        }
    }
}

/// A download from a peer is not told in telemetry.
public enum BytesFrom: Int32 {
    case server = 0
    case mirror = 1
    case peer = 2
}

/// What was heard of a file.
public struct PaceHeard: Equatable {
    /// Its SHA-256.
    public let file: [UInt8]
    public let from: BytesFrom
    /// Nil when nothing was said.
    public let pace: Pace?
    /// Nil: its bytes begin. Otherwise it asked to come back later, and this is the time left.
    public let wait: TimeInterval?
}

/// A server's maintenance (SPEC.md 4.4), planned or under way; nil where the server does not say.
public struct Maintenance: Equatable {
    /// Under way; false: planned.
    public let active: Bool
    /// RFC 3339, as `end`, which is no promise.
    public let start: String?
    public let end: String?
    /// Plain, for people.
    public let text: String?
    /// The families that still answer.
    public let open: [String]
    /// In how many seconds to ask again.
    public let retry: TimeInterval?

    init(_ said: OpaquePointer?) {
        func words(_ text: lantern_str) -> String? {
            text.data == nil || text.size == 0 ? nil : string(text)
        }
        var active = false
        _ = lantern_maintenance_get_active(said, &active)
        self.active = active
        start = words(lantern_maintenance_get_start(said))
        end = words(lantern_maintenance_get_end(said))
        text = words(lantern_maintenance_get_text(said))
        self.open = (0..<lantern_maintenance_get_open_count(said)).map {
            string(lantern_maintenance_get_open_at(said, $0))
        }
        var seconds: UInt64 = 0
        retry = lantern_maintenance_get_retry(said, &seconds) ? TimeInterval(seconds) : nil
    }
}

extension Client {
    /// The server's maintenance, as it last said; nil without one. While it is under way the calls it closes throw at
    /// once, without asking the server: keep the library on the screen, and say it.
    public func maintenance() throws -> Maintenance? {
        var error = newError()
        var said: OpaquePointer?
        let status = lantern_client_maintenance(client, &said, &error)
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_maintenance_free(said) }
        return Maintenance(said)
    }

    /// In how long an app that only shows the maintenance calls `handshake()` again, 0 when it is time; nil when
    /// nothing asks for it.
    public var handshakeDue: TimeInterval? {
        var milliseconds: UInt64 = 0
        return lantern_client_handshake_due(client, &milliseconds) ? TimeInterval(milliseconds) / 1000 : nil
    }
}

/// Where this device stands in the line for a server's files (SPEC.md 25).
public struct QueuePlace: Equatable {
    /// "free", "full" (a file asked now would wait), "waiting" or "turn".
    public let state: String
    /// Hints, which may grow; nil when the server does not say.
    public let position: UInt64?
    public let wait: TimeInterval?
    /// A pass was used.
    public let priority: Bool
    /// How many the account has left.
    public let passes: UInt64?

    init(_ place: OpaquePointer?) {
        func number(_ read: (OpaquePointer?, UnsafeMutablePointer<UInt64>?) -> Bool) -> UInt64? {
            var value: UInt64 = 0
            return read(place, &value) ? value : nil
        }
        var priority = false
        _ = lantern_queue_place_get_priority(place, &priority)
        self.priority = priority
        state = string(lantern_queue_place_get_state(place))
        position = number(lantern_queue_place_get_position)
        wait = number(lantern_queue_place_get_wait).map { TimeInterval($0) }
        passes = number(lantern_queue_place_get_passes)
    }
}

/// The line for the files of a server that sends as many as it can. Given to a client with a `PaceWatch`, it has a
/// file wait for its turn and then begin by itself; without it, the server's files come slowly. One for all the
/// clients of a server and a token, on any thread: one of them asks for the others.
public final class ServerLine: @unchecked Sendable {
    let line: OpaquePointer

    public init() throws {
        var error = newError()
        var made: OpaquePointer?
        try check(lantern_server_line_create(nil, &made, &error), error)
        line = made!
    }

    deinit {
        lantern_server_line_free(line)
    }
}

extension Client {
    private func place(_ status: lantern_status, _ place: OpaquePointer?, _ error: lantern_error) throws -> QueuePlace? {
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_queue_place_free(place) }
        return QueuePlace(place)
    }

    /// Where this device stands in the line for the server's files, before a download or during one; it takes no
    /// place. Nil for a state this library does not know.
    public func queuePlace() throws -> QueuePlace? {
        var error = newError()
        var said: OpaquePointer?
        let status = lantern_client_queue_place(client, &said, &error)
        return try place(status, said, error)
    }

    /// Has it go before the others, for one of the account's passes: only when its user just asked for it, for this
    /// wait. Throws (`code` is "conflict") without a place, or without a pass left.
    @discardableResult
    public func useQueuePass() throws -> QueuePlace? {
        var error = newError()
        var said: OpaquePointer?
        let status = lantern_client_use_queue_pass(client, &said, &error)
        return try place(status, said, error)
    }

    /// Gives its place, or its turn, back: its downloads were cancelled, or came from elsewhere.
    public func leaveQueue() throws {
        var error = newError()
        try check(lantern_client_leave_queue(client, &error), error)
    }
}

/// Hears what slows the files that a client reads, on the thread that reads them. It is a hint for people: show it
/// only once the app saw for itself that it waits for the network. Do not call the client from here.
public protocol PaceWatch: AnyObject {
    /// As the bytes of each request begin, and once a second while a wait goes on.
    func heard(_ said: PaceHeard)
    /// Lets this time pass, a fifth of a second at most, in a wait that was asked for; false gives the download up.
    /// By default it sleeps: `FileSources.cancel()` ends the wait too.
    func pause(_ time: TimeInterval) -> Bool
    /// The server is in maintenance and stopped a file: asked then, and each time it still is. True waits for its end,
    /// however long, and goes on from where the file stopped; false, the default, throws the error (`code` is
    /// "maintenance").
    func maintenance(_ said: Maintenance) -> Bool
    /// A file waits for its turn, with a `ServerLine`: asked each time the server says where this device stands. True,
    /// the default, waits, however long; false gives the place back and throws the error (`code` is "queued"): what
    /// came is kept.
    func queued(_ place: QueuePlace) -> Bool
}

extension PaceWatch {
    public func pause(_ time: TimeInterval) -> Bool {
        Thread.sleep(forTimeInterval: time)
        return true
    }

    public func maintenance(_ said: Maintenance) -> Bool {
        false
    }

    public func queued(_ place: QueuePlace) -> Bool {
        true
    }
}

/// The C callbacks' `user`, held by the client.
final class PaceBox {
    private let watch: PaceWatch

    init(_ watch: PaceWatch) {
        self.watch = watch
    }

    /// The native watch, which does not retain this object.
    func create() throws -> OpaquePointer? {
        var callbacks = lantern_pace_callbacks()
        callbacks.struct_size = MemoryLayout<lantern_pace_callbacks>.size
        callbacks.user = Unmanaged.passUnretained(self).toOpaque()
        callbacks.heard = { user, said in
            let said = said!.pointee
            let heard = PaceHeard(file: withUnsafeBytes(of: said.file) { [UInt8]($0) },
                                  from: BytesFrom(rawValue: said.from) ?? .server, pace: Pace(said.pace),
                                  wait: said.wait_ms == 0 ? nil : TimeInterval(said.wait_ms) / 1000)
            Unmanaged<PaceBox>.fromOpaque(user!).takeUnretainedValue().watch.heard(heard)
        }
        callbacks.pause = { user, milliseconds in
            Unmanaged<PaceBox>.fromOpaque(user!).takeUnretainedValue().watch.pause(TimeInterval(milliseconds) / 1000)
        }
        callbacks.maintenance = { user, said in
            Unmanaged<PaceBox>.fromOpaque(user!).takeUnretainedValue().watch.maintenance(Maintenance(said))
        }
        callbacks.queued = { user, place in
            Unmanaged<PaceBox>.fromOpaque(user!).takeUnretainedValue().watch.queued(QueuePlace(place))
        }
        var error = newError()
        var made: OpaquePointer?
        try check(lantern_pace_watch_create(&callbacks, nil, &made, &error), error)
        return made
    }
}

/// What slowed a download.
public enum SlowCause: Int32, CaseIterable {
    /// It waited for bytes, and the server said nothing of itself.
    case network = 0
    case limited = 1
    case busy = 2
    case cold = 3
    /// It decrypted, decompressed or checked.
    case processing = 4
    /// It wrote.
    case storage = 5

    /// What the time spent waiting for bytes counts as, after what was heard last.
    public init(waitingWith pace: Pace?) {
        switch pace {
        case nil: self = .network
        case .limited: self = .limited
        case .busy: self = .busy
        case .cold: self = .cold
        }
    }
}

/// `unknown` too when it changed during the download.
public enum TransferLink: Int32 {
    case unknown = 0
    case wifi = 1
    case wired = 2
}

/// `unknown` too when it changed during the download.
public enum TransferStorage: Int32 {
    case unknown = 0
    /// The device's own.
    case `internal` = 1
    case card = 2
}

/// A download that ended, as the app measured it.
public struct MeasuredDownload: Equatable {
    /// What this server and the mirrors it names gave, never a peer.
    public var bytes: UInt64
    /// In seconds, from its first request to its last byte written, without the pauses, the device's sleep and the
    /// waits that the server asked for.
    public var lasted: TimeInterval
    /// The part of it that went to each cause.
    public var spent: [SlowCause: TimeInterval]
    /// The week it ended (`Lantern.isoWeek`): keep no more of the day.
    public var week: String
    public var link: TransferLink
    public var storage: TransferStorage
    /// The Wi-Fi's, 0 to 3; nil when it is not known.
    public var bars: UInt8?

    public init(bytes: UInt64, lasted: TimeInterval, spent: [SlowCause: TimeInterval], week: String,
                link: TransferLink = .unknown, storage: TransferStorage = .unknown, bars: UInt8? = nil) {
        self.bytes = bytes
        self.lasted = lasted
        self.spent = spent
        self.week = week
        self.link = link
        self.storage = storage
        self.bars = bars
    }

    /// Whether it is long enough to say something, 200 MB and 60 s: keep those, on the device, for four weeks.
    public var counts: Bool {
        withUnsafePointer(to: native) { lantern_download_counts($0) }
    }

    /// What took 70 % of the time or more; nil when nothing did.
    public var slowedBy: SlowCause? {
        var cause: lantern_slow_cause = 0
        let slowed = withUnsafePointer(to: native) { lantern_download_slowed_by($0, &cause) }
        return slowed ? SlowCause(rawValue: cause) : nil
    }

    /// Without its week, a string to keep alive.
    var native: lantern_measured_download {
        func milliseconds(_ time: TimeInterval?) -> UInt64 {
            let time = (time ?? 0) * 1000
            return time > 0 ? UInt64(min(time.rounded(), 1e15)) : 0
        }
        var out = lantern_measured_download()
        out.bytes = bytes
        out.lasted_ms = milliseconds(lasted)
        withUnsafeMutableBytes(of: &out.spent_ms) { raw in
            let times = raw.bindMemory(to: UInt64.self)
            for cause in SlowCause.allCases {
                times[Int(cause.rawValue)] = milliseconds(spent[cause])
            }
        }
        out.link = link.rawValue
        out.storage = storage.rawValue
        out.has_bars = bars != nil
        out.bars = bars ?? 0
        return out
    }
}

/// For `Telemetry.transfers`: this week (`Lantern.isoWeek`), and what the app kept of it and of the three before. The
/// downloads that do not count, or of other weeks, are left out.
public struct Transfers {
    public var week: String
    public var downloads: [MeasuredDownload]

    public init(week: String, downloads: [MeasuredDownload]) {
        self.week = week
        self.downloads = downloads
    }
}
