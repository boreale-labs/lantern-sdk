// A file read from the mirrors its grant names (SPEC.md 19.7): a server that
// signs its grants, and mirrors that serve, lie, stop or show another key.
import CLantern
import Foundation
import XCTest

@testable import Lantern

private let chunk = 65536
private let uid = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"

private struct Cut: Error {}
private struct Full: Error {}

private final class Memory: DownloadSink {
    var bytes = Data()
    var restarts = 0
    var most = Int.max

    func write(_ piece: Data) throws {
        if bytes.count + piece.count > most {
            throw Full()
        }
        bytes.append(piece)
    }

    func restart() {
        bytes.removeAll()
        restarts += 1
    }
}

private func text(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private final class Fleet: MirrorTransport {
    let file: Data
    let app: AppFile
    let index: String
    /// Who was asked for bytes, and from which.
    var asked: [String] = []
    var requests: [MirrorRequest] = []
    var liesAt: [String: Int] = [:]
    var cutsAt: [String: Int] = [:]
    /// What the mirrors say of themselves.
    var pace: String?
    private let mirrors: [(host: String, spki: String?)]
    private let lock = NSLock()

    init(_ mirrors: (host: String, spki: String?)...) {
        self.mirrors = mirrors
        file = Data((0..<5 * chunk + 1234).map { UInt8(truncatingIfNeeded: $0 * 31 + $0 / 251) })
        let sha256 = Lantern.sha256([UInt8](file))
        let list = stride(from: 0, to: file.count, by: chunk).map { [file] at in
            let part = file[at..<min(at + chunk, file.count)]
            return "[\(part.count),\"\(hex(part))\"]"
        }.joined(separator: ",")
        index = #"{"chunker":{"alg":"lantern-fixed-1","size":\#(chunk)},"chunks":[\#(list)],"schema":1,"#
            + #""sha256":"\#(text(sha256))","size":\#(file.count)}"#
        app = AppFile(url: "/api/lantern/v1/files/f_frost", size: UInt64(file.count), sha256: sha256,
                      chunks: AppChunks(url: "/api/lantern/v1/chunks/sha256/\(text(sha256))",
                                        size: UInt64(index.utf8.count), sha256: Lantern.sha256([UInt8](index.utf8))))
    }

    /// The range asked for, in pieces, wrong or cut where this host is
    private func part(_ host: String, _ headers: [(String, String)]) -> HTTPResponse {
        let range = headers.first { $0.0 == "Range" }?.1.dropFirst("bytes=".count).split(separator: "-") ?? []
        let first = range.first.flatMap { Int($0) } ?? 0
        let last = range.count > 1 ? Int(range[1]) ?? file.count - 1 : file.count - 1
        lock.withLock { asked.append("\(host) \(first)") }
        var bytes = Data(file[first...last])
        if let lie = liesAt[host], lie >= first, lie <= last {
            bytes[lie - first] ^= 1
        }
        let end = cutsAt[host].map { max(0, min($0, bytes.count)) } ?? bytes.count
        var at = 0
        var lines = range.isEmpty ? [] : [("Content-Range", "bytes \(first)-\(last)/\(file.count)")]
        if let pace, host != "shelf" {
            lines.append(("Lantern-Pace", pace))
        }
        return HTTPResponse(status: range.isEmpty ? 200 : 206, headers: lines,
                            body: Data()) { [cut = cutsAt[host] != nil] in
            if at == end {
                if cut {
                    throw Cut()
                }
                return nil
            }
            let next = min(at + 10000, end)
            defer { at = next }
            return bytes[at..<next]
        }
    }

    func send(_ request: MirrorRequest) throws -> HTTPResponse {
        lock.withLock { requests.append(request) }
        XCTAssertEqual(Set(request.headers.map(\.0)), ["Lantern-Grant", "Range", "User-Agent"])
        if request.pinned && !request.accepts(certificate: Data("not a certificate".utf8)) {
            throw Cut()
        }
        return part(URL(string: request.url)!.host!, request.headers)
    }

    /// Signed in, after the handshake; `alone`: without a MirrorTransport.
    func client(alone: Bool = false, pace: PaceWatch? = nil) throws -> Client {
        var key: OpaquePointer?
        XCTAssertEqual(lantern_device_key_from_seed([UInt8](repeating: 7, count: 32), nil, &key, nil), 0)
        defer { lantern_device_key_free(key) }
        var publicKey = [UInt8](repeating: 0, count: 32)
        lantern_device_key_public_key(key, &publicKey)
        let end = Int(Date().timeIntervalSince1970) + 600
        let payload = #"{"exp":\#(end),"purpose":"lantern-grant-1","sha256":"\#(text(app.sha256))","#
            + #""size":\#(file.count),"uid":"\#(uid)"}"#
        var signature = [UInt8](repeating: 0, count: 64)
        lantern_device_key_sign(key, [UInt8](payload.utf8), payload.utf8.count, &signature)
        func url64(_ bytes: Data) -> String {
            bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let sources = mirrors.map { mirror in
            #"{"url":"https://\#(mirror.host)/blobs/sha256/\#(text(app.sha256))""#
                + (mirror.spki.map { #","spki":"\#($0)"}"# } ?? "}")
        }.joined(separator: ",")
        let grant = #"{"schema":1,"sha256":"\#(text(app.sha256))","size":\#(file.count),"#
            + #""grant":"\#(url64(Data(payload.utf8))).\#(url64(Data(signature)))","#
            + #""expires":"2027-01-01T00:00:00Z","sources":[\#(sources)]}"#
        let hello = #"{"schema":1,"uid":"\#(uid)","name":"Fleet shelf","base":"/api/lantern","versions":[1],"#
            + #""platforms":["switch"],"account":{"state":"active","scopes":["library"],"bound":false},"#
            + #""features":{"library":1,"peers":1,"deltas":1},"auth":{"bearer_only":true,"skew":300},"#
            + #""peers":{"key":"\#(Data(publicKey).base64EncodedString())","grant_lifetime":600},"#
            + #""limits":{"page_size":500}}"#
        let server = try ScriptedServer(hello: hello) { [self] asked in
            if asked.path.hasPrefix("/chunks/") {
                return answer(index)
            }
            if asked.path.hasPrefix("/grants/") {
                return answer(grant)
            }
            return asked.path == "/files/f_frost" ? part("shelf", asked.headers) : refuse(404, "not_found")
        }
        return try server.client(mirrors: alone ? nil : self, pace: pace)
    }

    /// The whole file, checked, and who was asked for it.
    func downloads(alone: Bool = false, memory: SourceMemory? = nil) throws -> [String] {
        asked = []
        let sink = Memory()
        let client = try client(alone: alone)
        try client.download(try client.open(app, memory: try memory ?? SourceMemory()), to: sink)
        XCTAssertEqual(sink.bytes, file)
        return asked
    }
}

final class SourcesTests: XCTestCase {
    func testAnAppSaysWhereItsFileIs() throws {
        let apps = try example("apps.json")
        let page = try XCTUnwrap(ScriptedServer { _ in answer(apps) }.client().apps())
        let file = try XCTUnwrap(page.items.compactMap(\.file).first { $0.chunks != nil })
        XCTAssertFalse(file.url.isEmpty)
        XCTAssertGreaterThan(file.size, 0)
        XCTAssertEqual(file.chunks?.size, 1064)
        XCTAssertTrue(page.items.contains { $0.file?.mirrors.first?.hasPrefix("https://") ?? false })
    }

    func testAFileComesFromTheMirrorsThenTheServer() throws {
        let fleet = Fleet(("north.example.org", nil), ("south.example.org", nil))
        XCTAssertEqual(try fleet.downloads(), ["north.example.org 0"])
        XCTAssertEqual(fleet.requests.map(\.pinned), [false])
        XCTAssertNotNil(fleet.requests[0].patience)
        // An app that gives no MirrorTransport
        XCTAssertEqual(try fleet.downloads(alone: true), ["shelf 0"])
    }

    func testAMirrorThatLiesOrStopsCostsNoError() throws {
        let fleet = Fleet(("north.example.org", nil), ("south.example.org", nil))
        fleet.liesAt = ["north.example.org": chunk + 5]
        fleet.cutsAt = ["south.example.org": chunk + 5]
        let memory = try SourceMemory()
        XCTAssertEqual(try fleet.downloads(memory: memory),
                       ["north.example.org 0", "south.example.org \(chunk)", "shelf \(2 * chunk)"])
        // The one that lied is not asked again, whatever the file
        XCTAssertEqual(try fleet.downloads(memory: memory).first, "south.example.org 0")
    }

    func testAPinnedMirrorShowsItsKey() throws {
        let fleet = Fleet(("north.example.org", String(repeating: "4", count: 64)), ("south.example.org", nil))
        XCTAssertEqual(try fleet.downloads(), ["south.example.org 0"])
        XCTAssertEqual(fleet.requests.map(\.pinned), [true, false])
        // Its question went with the connection
        XCTAssertFalse(fleet.requests[0].accepts(certificate: Data([1])))
    }

    func testAnInstallerReadsItsChunksFromSeveralThreads() throws {
        let fleet = Fleet(("north.example.org", nil))
        let file = try fleet.client().open(fleet.app, memory: try SourceMemory())
        XCTAssertEqual(file.chunkCount, 6)
        XCTAssertEqual(file.sourcesLeft, 1)
        XCTAssertEqual(file.chunks(of: UInt64(2 * chunk + 5)...UInt64(3 * chunk)), 2..<4)
        XCTAssertNil(file.chunks(of: 0...UInt64(fleet.file.count)))
        XCTAssertEqual(file.offset(of: 3), UInt64(3 * chunk))
        let clients = try [fleet.client(), fleet.client()]
        let halves = [Memory(), Memory()]
        DispatchQueue.concurrentPerform(iterations: 2) { half in
            do {
                try clients[half].readChunks(half * 3..<half * 3 + 3, of: file, to: halves[half])
            } catch {
                XCTFail("\(error)")
            }
        }
        XCTAssertEqual(halves[0].bytes + halves[1].bytes, fleet.file)
        XCTAssertEqual(file.read.fromMirrors, UInt64(fleet.file.count))
        XCTAssertEqual(file.read.fromServer, 0)
    }

    /// L-6.7-6: a mirror knows no account.
    func testAMirrorSaysItsPace() throws {
        final class Watch: PaceWatch {
            var said: [PaceHeard] = []
            func heard(_ said: PaceHeard) { self.said.append(said) }
        }
        let fleet = Fleet(("north.example.org", nil))
        fleet.pace = "limited;on=account;for=60"
        let watch = Watch()
        let client = try fleet.client(pace: watch)
        try client.download(try client.open(fleet.app, memory: try SourceMemory()), to: Memory())
        XCTAssertEqual(watch.said, [PaceHeard(file: fleet.app.sha256, from: .mirror,
                                              pace: .limited(on: nil, endsIn: 60), wait: nil)])
    }

    func testADownloadStopsAndGoesOn() throws {
        let fleet = Fleet(("north.example.org", nil))
        let client = try fleet.client()
        let memory = try SourceMemory()
        let sink = Memory()
        sink.most = 3 * chunk
        let first = try client.open(fleet.app, memory: memory)
        XCTAssertThrowsError(try client.download(first, to: sink)) { XCTAssertTrue($0 is Full) }
        XCTAssertGreaterThan(sink.bytes.count, 0)
        XCTAssertEqual(try first.received(), UInt64(sink.bytes.count))
        let state = try first.saveState()
        XCTAssertNotNil(state)
        sink.most = .max
        let stopped = try client.open(fleet.app, memory: memory, resume: state)
        stopped.cancel()
        XCTAssertThrowsError(try client.download(stopped, to: sink)) { XCTAssertTrue($0 is LanternError) }
        let from = sink.bytes.count
        fleet.asked = []
        try client.download(try client.open(fleet.app, memory: memory, resume: state), to: sink)
        XCTAssertEqual(fleet.asked, ["north.example.org \(from)"])
        XCTAssertEqual(sink.bytes, fleet.file)
        XCTAssertEqual(sink.restarts, 0)
        XCTAssertThrowsError(try client.open(fleet.app, memory: memory, resume: Data("[".utf8)))
    }
}
