// A file from the server and the mirrors its grant names (SPEC.md 19.7), whole
// or by the chunks an installer needs (SPEC.md 22.5). A mirror is trusted for
// nothing: it gets the grant alone, each chunk is checked before the sink sees
// it, and the server is always the last source.
import CLantern
import Foundation

/// The index that a file is checked by as it comes (SPEC.md 22.1), as the document names it.
public struct AppChunks: Equatable {
    public var url: String
    public var size: UInt64
    public var sha256: [UInt8]

    public init(url: String, size: UInt64, sha256: [UInt8]) {
        self.url = url
        self.size = size
        self.sha256 = sha256
    }
}

/// Where a file is: `App.file`, or the same kept by the app for its queue of downloads.
public struct AppFile: Equatable {
    public var url: String
    public var size: UInt64
    public var sha256: [UInt8]
    public var chunks: AppChunks?
    /// The public mirrors of the document (SPEC.md 19.2), tried after those the grant names.
    public var mirrors: [String]

    public init(url: String, size: UInt64, sha256: [UInt8], chunks: AppChunks? = nil, mirrors: [String] = []) {
        self.url = url
        self.size = size
        self.sha256 = sha256
        self.chunks = chunks
        self.mirrors = mirrors
    }

    /// A lantern_app's; nil when it names no file.
    init?(_ app: OpaquePointer?) {
        let url = string(lantern_app_get_file(app))
        var size: UInt64 = 0
        var digest = [UInt8](repeating: 0, count: 32)
        guard !url.isEmpty, lantern_app_get_size(app, &size), lantern_app_get_sha256(app, &digest) else {
            return nil
        }
        self.init(url: url, size: size, sha256: digest)
        let index = lantern_app_get_chunks(app)
        if lantern_app_chunks_get_size(index, &size), lantern_app_chunks_get_sha256(index, &digest) {
            chunks = AppChunks(url: string(lantern_app_chunks_get_url(index)), size: size, sha256: digest)
        }
        mirrors = (0..<lantern_app_get_mirrors_count(app)).map {
            string(lantern_mirror_get_url(lantern_app_get_mirrors_at(app, $0)))
        }
    }
}

/// A GET to a mirror, or to a console nearby (Offline.swift), for `MirrorTransport`.
public final class MirrorRequest {
    public let url: String
    /// As `Transport.send`'s: send these and no other of the server's, no cookie nor token above all.
    public let headers: [(String, String)]
    /// Give up once no byte came for this long; nil: your own timeout.
    public let patience: TimeInterval?
    /// How the mirror proves itself. True: its certificate is given to `accepts(certificate:)`, whatever its name,
    /// its dates and its chain. False: the system's certificate authorities and the host's name, as any site.
    public let pinned: Bool
    /// True: once the system's authorities vouched for the mirror, its certificate is given to
    /// `accepts(certificate:)` too, which signs the permit for it (SPEC.md 27.4). Never with `pinned`.
    public let witnessed: Bool
    /// Give up once the whole exchange, its connection included, took this long; nil: no limit.
    public let limit: TimeInterval?
    private var check: OpaquePointer?

    init(_ request: lantern_request, headers: [(String, String)]) {
        func seconds(_ milliseconds: UInt32) -> TimeInterval? {
            milliseconds == 0 ? nil : TimeInterval(milliseconds) / 1000
        }
        url = string(request.url)
        self.headers = headers
        patience = seconds(request.patience_ms)
        limit = seconds(request.within_ms)
        check = request.check ?? request.witness
        pinned = request.check != nil
        witnessed = request.check == nil && request.witness != nil
    }

    /// Whether the certificate (in DER, `SecCertificateCopyData`) is the mirror's, when `pinned` or `witnessed`:
    /// ask once the TLS handshake is done, on each connection, before anything is sent; close it on false. Only
    /// until `send` returns: false after.
    public func accepts(certificate: Data) -> Bool {
        guard let check else { return false }
        return certificate.withUnsafeBytes { raw in
            lantern_connection_check_accept_certificate(check, raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
    }

    func forget() {
        check = nil
    }
}

/// The app's HTTP stack for the mirrors, apart from `Transport`, whose pinned key is the server's own: HTTPS
/// alone, no redirect followed. Give the file by `HTTPResponse.next`. Throw when the connection failed, or was
/// refused by `MirrorRequest.accepts(certificate:)`: the next source is asked.
public protocol MirrorTransport: AnyObject {
    func send(_ request: MirrorRequest) throws -> HTTPResponse
}

/// Where a download goes. What a function throws ends the download, and comes out of the call that reads.
public protocol DownloadSink: AnyObject {
    /// Appends the next bytes.
    func write(_ bytes: Data) throws
    /// The file comes from its start again: drop what was written.
    func restart() throws
}

/// What the app learnt of a server's mirrors, for an hour, told to nobody: which one lied, how fast each was.
/// Keep one per server, for all its files and clients, on any thread.
public final class SourceMemory: @unchecked Sendable {
    let memory: OpaquePointer

    public init() throws {
        var error = newError()
        var made: OpaquePointer?
        try check(lantern_source_memory_create(nil, &made, &error), error)
        memory = made!
    }

    deinit {
        lantern_source_memory_free(memory)
    }
}

/// One file and where it is read: a `FileSources`, or a `NearbyFile`. Several clients of the same server, each on
/// its thread, may `readChunks` of the same one at once; `cancel()` and what it tells, from any thread.
public class OpenFile: @unchecked Sendable {
    /// A download is running on another thread.
    public struct Busy: Error {}

    fileprivate private(set) var state: OpaquePointer?
    fileprivate private(set) var stop: OpaquePointer?
    private let downloading = NSLock()

    init(_ file: AppFile) throws {
        precondition(file.sha256.count == 32 && file.chunks?.sha256.count ?? 32 == 32, "a SHA-256 is 32 bytes")
        var error = newError()
        try check(lantern_download_state_create(nil, &state, &error), error)
        try check(lantern_stop_create(nil, &stop, &error), error)
    }

    deinit {
        lantern_download_state_free(state)
        lantern_stop_free(stop)
    }

    /// The index of the file, nil without one.
    fileprivate var index: OpaquePointer? { nil }

    /// How many chunks the index has; 0 without one: the file is then downloaded whole.
    public var chunkCount: Int { index.map { lantern_chunk_index_count($0) } ?? 0 }

    /// How many others than the server may still be tried.
    public var sourcesLeft: Int { 0 }

    fileprivate func start(of chunk: Int) -> UInt64 { 0 }

    fileprivate func find(_ first: UInt64, _ last: UInt64, _ at: inout Int, _ count: inout Int) -> Bool { false }

    fileprivate func download(_ client: OpaquePointer?, _ sink: OpaquePointer?,
                              _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_status(LANTERN_ERROR_USAGE)
    }

    fileprivate func read(_ client: OpaquePointer?, _ chunks: Range<Int>, _ sink: OpaquePointer?,
                          _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_status(LANTERN_ERROR_USAGE)
    }

    /// Where a chunk begins in the file.
    public func offset(of chunk: Int) -> UInt64 {
        precondition(chunk >= 0, "chunks are counted from 0")
        return start(of: chunk)
    }

    /// The chunks that hold these bytes of the file; nil without an index, or past the file's end.
    public func chunks(of bytes: ClosedRange<UInt64>) -> Range<Int>? {
        var first = 0
        var count = 0
        return find(bytes.lowerBound, bytes.upperBound, &first, &count) ? first..<first + count : nil
    }

    /// What `Client.download` wrote so far. Throws `Busy` while it runs: the sink knows then.
    public func received() throws -> UInt64 {
        try alone { lantern_download_state_received(state) }
    }

    /// Where `Client.download` stopped, to keep beside the partial file and give to `Client.open(_:memory:resume:)`
    /// or `openNearby`; nil when a newer version of the app wrote what it was given: leave that one as it is.
    /// Throws `Busy` while it runs.
    public func saveState() throws -> Data? {
        try alone {
            var error = newError()
            var json: OpaquePointer?
            let status = lantern_download_state_save(state, &json, &error)
            if status == lantern_status(LANTERN_ABSENT) {
                return nil
            }
            try check(status, error)
            return take(json)
        }
    }

    /// Stops the calls that read this file, and those to come: they throw a LanternError.
    public func cancel() {
        lantern_stop_set(stop, true)
    }

    /// With the state of the download, which one call at a time uses.
    fileprivate func alone<T>(_ body: () throws -> T) throws -> T {
        guard downloading.try() else { throw Busy() }
        defer { downloading.unlock() }
        return try body()
    }

    /// An earlier `saveState()`.
    fileprivate func load(_ resume: Data?) throws {
        guard let resume else { return }
        var error = newError()
        // LANTERN_ABSENT, no error: a state of a newer version of the app; the file starts over
        let status = resume.withUnsafeBytes { raw in
            lantern_download_state_load(state, raw.bindMemory(to: CChar.self).baseAddress, raw.count, &error)
        }
        try check(status, error)
    }
}

extension AppFile {
    /// Its url, size and SHA-256 as C reads them, during the call.
    fileprivate func withTarget(_ body: (inout lantern_download_target) -> lantern_status) -> lantern_status {
        url.withCString { url in
            var target = lantern_download_target()
            target.struct_size = MemoryLayout<lantern_download_target>.size
            target.url = url
            target.size = size
            withUnsafeMutableBytes(of: &target.sha256) { $0.copyBytes(from: sha256) }
            return body(&target)
        }
    }

    /// Where its index is, during the call; nil without one.
    fileprivate func withChunks(_ body: (OpaquePointer?) throws -> Void) throws {
        var error = newError()
        var native: OpaquePointer?
        if let index = chunks {
            try check(lantern_app_chunks_create(index.url, index.size, index.sha256, nil, &native, &error), error)
        }
        defer { lantern_app_chunks_free(native) }
        try body(native)
    }
}

/// A file read from the server and the mirrors its grant names, from `Client.open(_:memory:resume:)`.
public final class FileSources: OpenFile, @unchecked Sendable {
    fileprivate private(set) var sources: OpaquePointer?
    private let memory: SourceMemory

    fileprivate init(_ file: AppFile, memory: SourceMemory) throws {
        self.memory = memory
        try super.init(file)
        var error = newError()
        let status = file.withTarget { lantern_file_sources_create(memory.memory, &$0, nil, &sources, &error) }
        try check(status, error)
    }

    deinit {
        lantern_file_sources_free(sources)
    }

    fileprivate override var index: OpaquePointer? { lantern_file_sources_index(sources) }

    public override var sourcesLeft: Int { lantern_file_sources_left(sources) }

    /// The bytes that came so far from the mirrors, and from the server.
    public var read: (fromMirrors: UInt64, fromServer: UInt64) {
        var mirrors: UInt64 = 0
        var server: UInt64 = 0
        lantern_file_sources_read(sources, &mirrors, &server)
        return (mirrors, server)
    }

    fileprivate override func start(of chunk: Int) -> UInt64 { lantern_file_sources_offset_of(sources, chunk) }

    fileprivate override func find(_ first: UInt64, _ last: UInt64, _ at: inout Int, _ count: inout Int) -> Bool {
        lantern_file_sources_chunks_of(sources, first, last, &at, &count)
    }

    fileprivate override func download(_ client: OpaquePointer?, _ sink: OpaquePointer?,
                                       _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_client_download_with_sources(client, sources, state, sink, stop, error)
    }

    fileprivate override func read(_ client: OpaquePointer?, _ chunks: Range<Int>, _ sink: OpaquePointer?,
                                   _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_client_read_chunks(client, sources, chunks.lowerBound, chunks.count, sink, stop, error)
    }
}

/// A file read while its server may be away, from `Client.openNearby(_:permit:memory:consoles:resume:)`.
public final class NearbyFile: OpenFile, @unchecked Sendable {
    fileprivate private(set) var nearby: OpaquePointer?
    private let memory: SourceMemory
    private let permit: KeptPermit?

    fileprivate init(_ file: AppFile, permit: KeptPermit?, memory: SourceMemory, consoles: [NearbyConsole],
                     now: Int64) throws {
        self.memory = memory
        self.permit = permit
        try super.init(file)
        var error = newError()
        let status = file.withTarget { target in
            withConsoles(consoles) { peers, identities in
                lantern_nearby_file_create(memory.memory, &target, permit?.kept, peers, identities, peers.count,
                                           now, nil, &nearby, &error)
            }
        }
        try check(status, error)
    }

    deinit {
        // Before its permit, which it still holds
        lantern_nearby_file_free(nearby)
    }

    fileprivate override var index: OpaquePointer? { lantern_nearby_file_index(nearby) }

    public override var sourcesLeft: Int { lantern_nearby_file_left(nearby) }

    /// Whether the server was away the last time it was asked.
    public var serverAway: Bool { lantern_nearby_file_away(nearby) }

    /// The bytes that came so far from the mirrors, from consoles, and from the server.
    public var read: (fromMirrors: UInt64, fromConsoles: UInt64, fromServer: UInt64) {
        var mirrors: UInt64 = 0
        var consoles: UInt64 = 0
        var server: UInt64 = 0
        lantern_nearby_file_read(nearby, &mirrors, &consoles, &server)
        return (mirrors, consoles, server)
    }

    fileprivate override func start(of chunk: Int) -> UInt64 { lantern_nearby_file_offset_of(nearby, chunk) }

    fileprivate override func find(_ first: UInt64, _ last: UInt64, _ at: inout Int, _ count: inout Int) -> Bool {
        lantern_nearby_file_chunks_of(nearby, first, last, &at, &count)
    }

    fileprivate override func download(_ client: OpaquePointer?, _ sink: OpaquePointer?,
                                       _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_client_download_without_server(client, nearby, state, sink, stop, error)
    }

    fileprivate override func read(_ client: OpaquePointer?, _ chunks: Range<Int>, _ sink: OpaquePointer?,
                                   _ error: UnsafeMutablePointer<lantern_error>) -> lantern_status {
        lantern_client_read_nearby_chunks(client, nearby, chunks.lowerBound, chunks.count, sink, stop, error)
    }
}

/// The C callbacks' `user` during one call: the app's sink, and what it threw.
private final class SinkBox {
    let sink: DownloadSink
    var thrown: Error?

    init(_ sink: DownloadSink) {
        self.sink = sink
    }

    func run(_ body: (DownloadSink) throws -> Void) -> lantern_status {
        do {
            try body(sink)
            return lantern_status(LANTERN_OK)
        } catch {
            thrown = error
            return lantern_status(LANTERN_ERROR_STORAGE)
        }
    }
}

extension Client {
    /// Asks where `file` may be read: its index, a grant, the mirrors that the server names. What the server does
    /// not give is passed by, and the file then comes from the server alone. `resume` is an earlier
    /// `FileSources.saveState()`.
    public func open(_ file: AppFile, memory: SourceMemory, resume: Data? = nil) throws -> FileSources {
        let found = try FileSources(file, memory: memory)
        var error = newError()
        try file.withChunks { try check(lantern_client_find_sources(client, found.sources, $0, &error), error) }
        let added: lantern_status = withCStrings(file.mirrors) { urls in
            lantern_file_sources_add_mirrors(found.sources, urls, urls.count, &error)
        }
        try check(added, error)
        try found.load(resume)
        return found
    }

    /// Asks for the index of a file of the catalogue kept, whether the server answers or not; then `download` or
    /// `readChunks` read it. The server is asked first, and again each minute. While it is away the permit's
    /// mirrors give the file, then the consoles, two at most: the app's `MirrorTransport` asks them. Without
    /// `permit`, past its end or without this file, the server is alone.
    public func openNearby(_ file: AppFile, permit: KeptPermit?, memory: SourceMemory,
                           consoles: [NearbyConsole] = [], resume: Data? = nil) throws -> NearbyFile {
        let found = try NearbyFile(file, permit: permit, memory: memory, consoles: consoles,
                                   now: lantern_client_server_time(client))
        var error = newError()
        try file.withChunks { try check(lantern_client_find_index(client, found.nearby, $0, &error), error) }
        try found.load(resume)
        return found
    }

    /// The file whole into `sink`, from what `file` has received on: from the mirrors, then from the server, or the
    /// other way round for a `NearbyFile`. The error is the server's. Its SHA-256 is checked. After a cut, call
    /// again: it goes on from there.
    public func download(_ file: OpenFile, to sink: DownloadSink) throws {
        try file.alone {
            try reading(into: sink) { file.download(client, $0, $1) }
        }
    }

    /// These chunks of the file, in their order, each checked before `sink` gets it whole: for an installer that
    /// reads as it installs. One that read them all still checks the file's SHA-256 before it makes anything final
    /// (L-22.5-3).
    public func readChunks(_ chunks: Range<Int>, of file: OpenFile, to sink: DownloadSink) throws {
        precondition(!chunks.isEmpty && chunks.lowerBound >= 0, "no chunk to read")
        try reading(into: sink) { file.read(client, chunks, $0, $1) }
    }

    private func reading(
        into sink: DownloadSink, _ body: (OpaquePointer?, UnsafeMutablePointer<lantern_error>) -> lantern_status
    ) throws {
        let box = SinkBox(sink)
        var callbacks = lantern_download_callbacks()
        callbacks.struct_size = MemoryLayout<lantern_download_callbacks>.size
        callbacks.user = Unmanaged.passUnretained(box).toOpaque()
        callbacks.write = { user, bytes, size in
            guard let bytes, size > 0 else { return lantern_status(LANTERN_OK) }
            return Unmanaged<SinkBox>.fromOpaque(user!).takeUnretainedValue().run {
                try $0.write(Data(bytes: bytes, count: size))
            }
        }
        callbacks.restart = { user in
            Unmanaged<SinkBox>.fromOpaque(user!).takeUnretainedValue().run { try $0.restart() }
        }
        var error = newError()
        var native: OpaquePointer?
        try check(lantern_download_sink_create(&callbacks, nil, &native, &error), error)
        let status = withExtendedLifetime(box) { body(native, &error) }
        lantern_download_sink_free(native)
        if let thrown = box.thrown {
            throw thrown
        }
        try check(status, error)
    }
}
