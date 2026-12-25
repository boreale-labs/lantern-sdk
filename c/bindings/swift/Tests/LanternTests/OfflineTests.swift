// A server that signs in advance, then goes away (SPEC.md 27), and a mirror and a
// console that give its files on the permit it signed.
import CLantern
import Foundation
import XCTest

@testable import Lantern

private let chunk = 65536
private let day = 86400
private let shelf = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
private let console = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"

struct Refused: Error {}

private func text(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// `body` as DER writes it.
private func der(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    precondition(body.count < 128)
    return [tag, UInt8(body.count)] + body
}

/// The key the holders show, and the least certificate that holds it: no other field of it is read.
private let shownKey = der(0x30, der(0x30, der(0x06, [0x2B, 0x65, 0x70])) + der(0x03, [0] + [UInt8](1...32)))
let shown: Data = {
    let name = der(0x30, [])
    let fields = der(0x02, [1]) + name + name + name + name + shownKey
    return Data(der(0x30, der(0x30, fields) + name + der(0x03, [0])))
}()
let shownDigest = Lantern.sha256(shownKey)

func url64(_ bytes: Data) -> String {
    bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

extension DeviceKey {
    func sign(_ text: String) -> Data {
        var signature = [UInt8](repeating: 0, count: 64)
        lend { lantern_device_key_sign($0, [UInt8](text.utf8), text.utf8.count, &signature) }
        return Data(signature)
    }
}

private final class Memory: DownloadSink {
    var bytes = Data()

    func write(_ piece: Data) throws { bytes.append(piece) }

    func restart() { bytes.removeAll() }
}

final class Attic: MirrorTransport {
    let file: Data
    let app: AppFile
    let index: Data
    var offers = true
    var refusal: HTTPResponse?
    /// What the permit's answer says of the mirror's key; nil: the authorities decide.
    var named: [UInt8]?
    /// A transport that shows the certificate to nobody.
    var forgets = false
    /// The console's card, as its server signed it.
    var card: String?
    /// What the server answers before the rest; nil: nothing of its own.
    var more: (Asked) -> HTTPResponse? = { _ in nil }
    /// A console of the test's own, in place of the one below.
    var gives: ((MirrorRequest) throws -> HTTPResponse)?
    /// Who was asked for what.
    var asked: [String] = []
    var requests: [MirrorRequest] = []
    private(set) var server: ScriptedServer!
    let device = DeviceKey()
    private let signer = DeviceKey(seed: [UInt8](repeating: 9, count: 32))
    let now = Int(Date().timeIntervalSince1970)
    private let root: String

    init() throws {
        file = Data((0..<3 * chunk + 1234).map { UInt8(truncatingIfNeeded: $0 * 31 + $0 / 251) })
        let sha256 = Lantern.sha256([UInt8](file))
        root = text(Lantern.sha256([0] + sha256))
        let list = stride(from: 0, to: file.count, by: chunk).map { [file] at in
            let part = file[at..<min(at + chunk, file.count)]
            return "[\(part.count),\"\(hex(part))\"]"
        }.joined(separator: ",")
        index = Data((#"{"chunker":{"alg":"lantern-fixed-1","size":\#(chunk)},"chunks":[\#(list)],"schema":1,"#
            + #""sha256":"\#(text(sha256))","size":\#(file.count)}"#).utf8)
        app = AppFile(url: "/api/lantern/v1/files/f_attic", size: UInt64(file.count), sha256: sha256,
                      chunks: AppChunks(url: "/api/lantern/v1/chunks/sha256/\(text(sha256))",
                                        size: UInt64(index.count), sha256: Lantern.sha256([UInt8](index))))
    }

    private func signed(_ payload: String) -> String {
        url64(Data(payload.utf8)) + "." + url64(signer.sign(payload))
    }

    func card(for key: [UInt8]) -> String {
        signed(#"{"exp":\#(now + day),"iat":\#(now),"peer":"\#(console)","purpose":"lantern-card-1","#
            + #""spki":"\#(text(key))","uid":"\#(shelf)"}"#)
    }

    func permit(of device: DeviceKey, account: String = "a_leas-account", ends: Int? = nil) -> String {
        let key = Data(device.publicKey).base64EncodedString()
        let end = ends ?? now + 7 * day
        return signed(#"{"account":"\#(account)","count":1,"exp":\#(end),"iat":\#(end - 7 * day),"#
            + #""key":"\#(key)","purpose":"lantern-permit-1","root":"\#(root)","uid":"\#(shelf)"}"#)
    }

    /// What was withdrawn, the permits of `keys` above all, as the server signs it.
    func withdrawn(_ keys: String...) -> String {
        let list = keys.map { #"["\#($0)",\#(now + 1)]"# }.joined(separator: ",")
        func text(_ signature: String) -> String {
            #"{"files":[],"iat":\#(now),"keys":[\#(list)],"purpose":"lantern-withdrawn-1","schema":1,"#
                + #"\#(signature)"uid":"\#(shelf)"}"#
        }
        return text(#""signature":"\#(signer.sign(text("")).base64EncodedString())","#)
    }

    private func permit() -> String {
        let permit = permit(of: device)
        let spki = named.map { #","spki":"\#(text($0))""# } ?? ""
        return #"{"schema":1,"permit":"\#(permit)","expires":"2030-01-01T00:00:00Z","#
            + #""files":{"url":"/api/lantern/v1/offline/files/\#(root)"},"#
            + #""mirrors":[{"url":"https://north.example.org/lantern"\#(spki)}]}"#
    }

    private func give(_ headers: [(String, String)], _ bytes: Data) -> HTTPResponse {
        guard let range = headers.first(where: { $0.0 == "Range" })?.1.dropFirst("bytes=".count)
            .split(separator: "-") else {
            return HTTPResponse(status: 200, headers: [], body: bytes)
        }
        let first = Int(range[0])!
        let last = range.count > 1 ? Int(range[1])! : bytes.count - 1
        return HTTPResponse(status: 206, headers: [("Content-Range", "bytes \(first)-\(last)/\(bytes.count)")],
                            body: Data(bytes[first...last]))
    }

    func send(_ request: MirrorRequest) throws -> HTTPResponse {
        if let gives {
            return try gives(request)
        }
        requests.append(request)
        XCTAssertTrue(request.limit != nil || request.patience != nil)
        if !forgets && !request.accepts(certificate: shown) {
            throw Refused()
        }
        let url = URL(string: request.url)!
        let host = url.host!
        let path = url.path.replacingOccurrences(of: "/lantern/v1/", with: "")
        let names = Set(request.headers.map(\.0))
        if path.hasPrefix("offline/cards/") {
            // Nothing says who asks before the server vouched for this console
            XCTAssertTrue(names.isDisjoint(with: ["Lantern-Permit", "Signature"]))
            asked.append("\(host) card")
            return card.map { answer(#"{"schema":1,"card":"\#($0)"}"#) } ?? refuse(404, "not_found")
        }
        if forgets {
            XCTAssertEqual(names.subtracting(["Range", "Accept-Encoding"]), ["User-Agent"])
            return give(request.headers, path.hasPrefix("chunks/") ? index : file)
        }
        XCTAssertEqual(names.subtracting(["Range", "Accept-Encoding"]),
                       ["Lantern-Permit", "Lantern-Proof", "Lantern-Holder", "Signature", "Signature-Input",
                        "User-Agent"])
        XCTAssertEqual(request.headers.first { $0.0 == "Lantern-Holder" }?.1, text(shownDigest))
        asked.append("\(host) \(path.split(separator: "/")[0])")
        return give(request.headers, path.hasPrefix("chunks/") ? index : file)
    }

    /// An app that starts, with its token and its key; `bound` false: a token of no key.
    func client(bound: Bool = true) throws -> Client {
        if server == nil {
            let key = Data(signer.publicKey).base64EncodedString()
            let hello = #"{"schema":1,"uid":"\#(shelf)","name":"Attic shelf","base":"/api/lantern","versions":[1],"#
                + #""platforms":["switch"],"account":{"state":"active","scopes":["library"],"bound":true},"#
                + #""features":{"library":1,"peers":1,"deltas":1\#(offers ? #","offline":1"# : "")},"#
                + #""auth":{"bearer_only":true,"skew":300},"peers":{"key":"\#(key)","grant_lifetime":600},"#
                + #""offline":{"lifetime":604800,"peers":true},"limits":{"page_size":500}}"#
            server = try ScriptedServer(hello: hello) { [unowned self] asked in
                if let refusal {
                    return refusal
                }
                if let own = more(asked) {
                    return own
                }
                if asked.path.hasPrefix("/offline/files/") {
                    return answer(#"{"schema":1,"files":["\#(text(app.sha256))"]}"#)
                }
                if asked.path.hasPrefix("/offline") {
                    return answer(permit())
                }
                if asked.path.hasPrefix("/chunks/") {
                    return answer(String(decoding: index, as: UTF8.self))
                }
                return asked.path == "/files/f_attic" ? give(asked.headers, file) : refuse(404, "not_found")
            }
        }
        let client = try Client(origin: "https://shelf.example.org", userAgent: "LanternSwift/0.7",
                                platform: "switch", transport: server, mirrors: self)
        let token = "lt_example-token-of-the-tests"
        try bound ? client.setToken(token, key: device) : client.setToken(token)
        return client
    }

    func kept() throws -> KeptPermit {
        try XCTUnwrap(client().permit(nil))
    }

    /// The file whole, and who gave it.
    func downloads(_ kept: KeptPermit?, _ consoles: NearbyConsole...) throws -> [String] {
        asked = []
        requests = []
        let sink = Memory()
        let client = try client()
        let opened = try client.openNearby(app, permit: kept, memory: SourceMemory(), consoles: consoles)
        try client.download(opened, to: sink)
        XCTAssertEqual(sink.bytes, file)
        XCTAssertEqual(opened.serverAway, !server.reachable)
        let read = opened.read
        XCTAssertEqual(read.fromMirrors + read.fromConsoles + read.fromServer, UInt64(file.count))
        return asked
    }
}

final class OfflineTests: XCTestCase {
    private let other = [UInt8](repeating: 0x44, count: 32)

    /// L-27.2-2, L-27.6-2
    func testAPermitIsKeptADay() throws {
        let attic = try Attic()
        let client = try attic.client()
        let kept = try XCTUnwrap(client.permit(nil))
        XCTAssertTrue(kept.lists(attic.app))
        XCTAssertFalse(kept.lists(attic.app, now: kept.ends))
        var unknown = attic.app
        unknown.sha256 = other
        XCTAssertFalse(kept.lists(unknown))
        unknown.sha256 = [1]
        XCTAssertFalse(kept.lists(unknown))
        let json = try kept.json()
        XCTAssertEqual(try XCTUnwrap(KeptPermit(json: json)).json(), json)
        XCTAssertNil(KeptPermit(json: json.dropLast()))
        XCTAssertNil(KeptPermit(json: Data()))
        // Nothing is asked again the same day, the server away or not
        attic.server.reachable = false
        attic.server.asked = []
        XCTAssertNotNil(try client.permit(kept))
        XCTAssertTrue(attic.server.asked.isEmpty)
    }

    /// L-27.6-2
    func testWhatErasesAPermit() throws {
        let attic = try Attic()
        func erases(_ refusal: HTTPResponse) throws -> Bool {
            attic.refusal = refusal
            var erases: Bool?
            XCTAssertThrowsError(try attic.client().permit(nil)) { erases = ($0 as? LanternError)?.erasesPermit }
            return try XCTUnwrap(erases)
        }
        XCTAssertTrue(try erases(refuse(401, "unauthorized")))
        XCTAssertTrue(try erases(refuse(403, "account_frozen")))
        XCTAssertFalse(try erases(refuse(403, "forbidden")))
        XCTAssertFalse(try erases(refuse(500, "internal")))
        attic.server.reachable = false
        XCTAssertFalse(try erases(nothing))
        // A server that gives none, and a token bound to no key, which has none to ask for
        let none = try Attic()
        none.offers = false
        XCTAssertNil(try none.client().permit(nil))
        XCTAssertThrowsError(try Attic().client(bound: false).permit(nil)) {
            XCTAssertEqual(($0 as? LanternError)?.erasesPermit, false)
        }
    }

    /// L-27.6-1, L-27.6-3
    func testAMirrorGivesWhileTheServerIsAway() throws {
        for key in [nil, shownDigest] {
            let attic = try Attic()
            attic.named = key
            let kept = try attic.kept()
            XCTAssertEqual(try attic.downloads(kept), []) // the server is asked first
            attic.server.reachable = false
            XCTAssertEqual(Set(try attic.downloads(kept)), ["north.example.org chunks", "north.example.org blobs"])
            XCTAssertTrue(attic.requests.allSatisfy { $0.pinned == (key != nil) && $0.witnessed == (key == nil) })
            // The error is the server's own
            XCTAssertThrowsError(try attic.downloads(nil)) { error in
                XCTAssertEqual((error as? LanternError)?.detail.contains("Unreachable"), true)
                XCTAssertEqual((error as? LanternError)?.erasesPermit, false)
            }
        }
    }

    /// L-27.6-3
    func testAMirrorThatShowsAnotherKeyIsSentNoPermit() throws {
        let attic = try Attic()
        attic.named = other
        let kept = try attic.kept()
        attic.server.reachable = false
        XCTAssertThrowsError(try attic.downloads(kept))
        XCTAssertEqual(attic.asked, [])
        // A transport that shows the certificate to nobody gets nothing of it
        let careless = try Attic()
        careless.forgets = true
        let permit = try careless.kept()
        careless.server.reachable = false
        XCTAssertThrowsError(try careless.downloads(permit))
    }

    /// L-27.5-7, L-27.6-8
    func testAConsoleGivesOnceItsServerVouchesForIt() throws {
        let attic = try Attic()
        attic.named = other // the mirror is out of the way
        let kept = try attic.kept()
        attic.server.reachable = false
        var near = NearbyConsole(host: "192.168.1.20", port: 47116, uid: console)
        for card in [nil, attic.card(for: other)] {
            attic.card = card
            XCTAssertThrowsError(try attic.downloads(kept, near))
            XCTAssertEqual(Set(attic.asked), ["192.168.1.20 card"])
        }
        attic.card = attic.card(for: shownDigest)
        XCTAssertEqual(try attic.downloads(kept, near).last, "192.168.1.20 blobs")
        // What it announces is not what decides
        near.spki = other
        XCTAssertEqual(try attic.downloads(kept, near).last, "192.168.1.20 blobs")
    }

    func testAnInstallerReadsItsChunksAndADownloadGoesOn() throws {
        let attic = try Attic()
        var kept: KeptPermit? = try attic.kept()
        attic.server.reachable = false
        let client = try attic.client()
        let opened = try client.openNearby(attic.app, permit: kept, memory: SourceMemory())
        kept = nil // the file still holds it
        XCTAssertEqual(opened.chunkCount, 4)
        XCTAssertEqual(opened.sourcesLeft, 1)
        XCTAssertEqual(opened.chunks(of: UInt64(chunk + 5)...UInt64(2 * chunk)), 1..<3)
        XCTAssertEqual(opened.offset(of: 2), UInt64(2 * chunk))
        let sink = Memory()
        try client.readChunks(1..<3, of: opened, to: sink)
        XCTAssertEqual(sink.bytes, attic.file[chunk..<3 * chunk])
        XCTAssertEqual(opened.read.fromMirrors, UInt64(2 * chunk))
        let state = try opened.saveState()
        XCTAssertNotNil(state)
        opened.cancel()
        XCTAssertThrowsError(try client.download(opened, to: sink))
        attic.server.reachable = true
        let again = try client.openNearby(attic.app, permit: nil, memory: SourceMemory(), resume: state)
        try client.download(again, to: Memory())
    }
}
