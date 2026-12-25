// A phone that gives its files to consoles while the server is away (SPEC.md 27.4,
// 27.5): what it answers to requests signed by hand, then a download by the library,
// whose requests a transport in memory hands to `Sharing`, as the app's HTTPS server does.
import CLantern
import Foundation
import XCTest

@testable import Lantern

private let shelf = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
private let console = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
private let host = "192.168.1.31:47116"

private struct Broken: Error {}

private func text(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// The phone of someone of that shelf, and what it keeps.
private final class Phone: HeldFiles {
    let attic: Attic
    let kept: KeptPermit
    var saved: String?
    var cannotKeep = false
    var broken = false
    /// What the server answers for the card; nil: a good one.
    var cardRefused: HTTPResponse?
    var withdrawn: String
    private var nonces: UInt8 = 0

    init() throws {
        let attic = try Attic()
        self.attic = attic
        kept = try attic.kept()
        withdrawn = attic.withdrawn()
        attic.more = { [unowned self] asked in
            if asked.path == "/offline/withdrawn" {
                return answer(withdrawn)
            }
            if asked.path != "/offline/card" {
                return nil
            }
            return asked.method == "DELETE" ? nothing : cardRefused
                ?? answer(#"{"schema":1,"card":"\#(attic.card(for: shownDigest))","expires":"2030-01-01T00:00:00Z"}"#)
        }
    }

    func size(of sha256: [UInt8]) throws -> UInt64? {
        if broken {
            throw Broken()
        }
        return sha256 == attic.app.sha256 ? UInt64(attic.file.count) : nil
    }

    func indexSize(of sha256: [UInt8]) throws -> UInt64? {
        sha256 == attic.app.sha256 ? UInt64(attic.index.count) : nil
    }

    func open(_ part: SharedPart) -> Data {
        let from = part.isIndex ? attic.index : attic.file
        return Data(from[Int(part.offset)..<Int(part.offset + part.length)])
    }

    /// The app when it starts: `on`, its user had turned sharing on.
    func sharing(on: Bool = true, everyone: Bool = false, slots: UInt32 = 2) throws -> Sharing {
        let sharing = try Sharing(permit: kept, uid: console, certificate: shown, files: self, client: attic.client(),
                                  state: saved, everyone: everyone, slots: slots) { [unowned self] in
            if cannotKeep {
                throw Broken()
            }
            saved = $0
        }
        if on {
            XCTAssertTrue(sharing.start())
        }
        return sharing
    }

    /// The headers of a console that signs with `signer` (SPEC.md 27.4).
    func request(permit: String? = nil, signer: DeviceKey? = nil, holder: String? = nil, kind: String = "blobs",
                 created: Int? = nil, method: String = "GET") -> [(String, String)] {
        let permit = permit ?? attic.permit(of: attic.device)
        let signer = signer ?? attic.device
        let holder = holder ?? text(shownDigest)
        nonces += 1
        let id = url64(Data(Lantern.sha256(signer.publicKey)))
        let nonce = url64(Data(repeating: nonces, count: 16))
        let parameters = #"("@method" "@target-uri" "lantern-permit" "lantern-proof" "lantern-holder")"#
            + #";created=\#(created ?? Int(Date().timeIntervalSince1970));nonce="\#(nonce)";keyid="\#(id)";alg="ed25519""#
        let base = #"""
            "@method": \#(method)
            "@target-uri": https://\#(host)\#(target(kind))
            "lantern-permit": \#(permit)
            "lantern-proof": 0;path=::
            "lantern-holder": \#(holder)
            "@signature-params": \#(parameters)
            """#
        return [("host", host), ("Lantern-Permit", permit), ("Lantern-Proof", "0;path=::"), ("Lantern-Holder", holder),
                ("Signature-Input", "lantern=\(parameters)"),
                ("Signature", "lantern=:\(signer.sign(base).base64EncodedString()):")]
    }

    func target(_ kind: String = "blobs") -> String { "/lantern/v1/\(kind)/sha256/\(text(attic.app.sha256))" }

    func ask(_ sharing: Sharing, _ headers: [(String, String)]? = nil, kind: String = "blobs",
             method: String = "GET") throws -> SharedAnswer {
        try sharing.answer(method: method, target: target(kind), headers: headers ?? request(), remote: "192.168.1.40",
                           tls: true)
    }

    func card(_ sharing: Sharing) throws -> SharedAnswer {
        try sharing.answer(method: "GET", target: "/lantern/v1/offline/cards/\(shelf)", headers: [("Host", host)],
                           remote: "192.168.1.40", tls: true)
    }
}

extension SharedAnswer {
    fileprivate func header(_ name: String) -> String? {
        headers.first { $0.0.lowercased() == name.lowercased() }?.1
    }
}

final class SharingTests: XCTestCase {
    func testAFileIsGivenOnAPermit() throws {
        let phone = try Phone()
        let sharing = try phone.sharing()
        XCTAssertTrue(try sharing.follow())
        let whole = try phone.ask(sharing)
        XCTAssertEqual(whole.status, 200)
        XCTAssertEqual(phone.open(try XCTUnwrap(whole.part)), phone.attic.file)
        XCTAssertEqual(whole.header("Content-Length"), String(phone.attic.file.count))
        XCTAssertNotNil(whole.header("Date"))
        whole.finish()
        let part = try phone.ask(sharing, phone.request() + [("Range", "bytes=100-299")])
        XCTAssertEqual(part.status, 206)
        XCTAssertEqual(part.part, SharedPart(sha256: phone.attic.app.sha256, isIndex: false, offset: 100, length: 200))
        part.finish()
        let index = try phone.ask(sharing, phone.request(kind: "chunks"), kind: "chunks")
        XCTAssertEqual(phone.open(try XCTUnwrap(index.part)), phone.attic.index)
        index.finish()
        let head = try phone.ask(sharing, phone.request(method: "HEAD"), method: "HEAD")
        XCTAssertEqual(head.status, 200)
        XCTAssertNil(head.part)
        let card = try phone.card(sharing)
        XCTAssertEqual(card.status, 200)
        XCTAssertTrue(String(decoding: card.body, as: UTF8.self).contains(#""card":""#))
        // The card and the list are asked once, not at each call
        phone.attic.server.asked = []
        XCTAssertTrue(try sharing.follow())
        XCTAssertTrue(phone.attic.server.asked.isEmpty)
    }

    /// L-27.4-8: the answer is the same whatever the reason
    func testAPermitThatIsNotGoodGetsNothing() throws {
        let phone = try Phone()
        let attic = phone.attic
        let sharing = try phone.sharing()
        XCTAssertTrue(try sharing.follow())
        let used = phone.request()
        XCTAssertEqual(try phone.ask(sharing, used).status, 200)
        let other = attic.permit(of: attic.device, account: "a_sams-account")
        let refused = [
            ("already used", used),
            ("stolen", phone.request(signer: DeviceKey())),
            ("past its end", phone.request(permit: attic.permit(of: attic.device, ends: attic.now - 1))),
            ("of another account", phone.request(permit: other)),
            ("sent on by another holder", phone.request(holder: String(repeating: "4", count: 64))),
            ("signed long ago", phone.request(created: attic.now - 3600)),
        ]
        var said: Set<Data> = []
        for (why, headers) in refused {
            let answer = try phone.ask(sharing, headers)
            XCTAssertEqual(answer.status, 403, why)
            XCTAssertNil(answer.part)
            said.insert(answer.body)
        }
        XCTAssertEqual(said.count, 1)
        XCTAssertEqual(try phone.ask(sharing, [("Host", host)]).status, 403)
        // In clear, or from the Internet
        for (remote, tls) in [("192.168.1.40", false), ("203.0.113.4", true)] {
            XCTAssertEqual(try sharing.answer(method: "GET", target: phone.target(), headers: phone.request(),
                                              remote: remote, tls: tls).status, 403)
        }
        XCTAssertEqual(try phone.ask(sharing).status, 200)
        let open = try phone.sharing(everyone: true)
        XCTAssertTrue(try open.follow())
        XCTAssertEqual(try phone.ask(open, phone.request(permit: other)).status, 200)
    }

    func testAPermitThatTheServerWithdrewGetsNothing() throws {
        let phone = try Phone()
        phone.withdrawn = phone.attic.withdrawn(url64(Data(Lantern.sha256(phone.attic.device.publicKey))))
        let sharing = try phone.sharing()
        XCTAssertTrue(try sharing.follow())
        XCTAssertEqual(try phone.ask(sharing).status, 403)
    }

    /// L-27.5-5
    func testNothingIsGivenBeforeItsUserSaysSoNorAfter() throws {
        let phone = try Phone()
        let sharing = try phone.sharing(on: false)
        XCTAssertFalse(try sharing.follow())
        XCTAssertEqual(try phone.ask(sharing).status, 403)
        XCTAssertFalse(phone.attic.server.asked.contains { ["/offline/withdrawn", "/offline/card"].contains($0.path) })

        XCTAssertTrue(sharing.start())
        XCTAssertTrue(try sharing.follow())
        XCTAssertEqual(try phone.ask(sharing).status, 200)
        XCTAssertTrue(sharing.stop())
        XCTAssertEqual(phone.attic.server.asked.last?.method, "DELETE")
        XCTAssertFalse(sharing.isOn)
        XCTAssertFalse(try sharing.follow())
        XCTAssertEqual(try phone.ask(sharing).status, 403)
        XCTAssertEqual(phone.saved?.contains("card"), false)

        // The server away, it stops all the same, and says that nobody confirmed
        XCTAssertTrue(sharing.start())
        phone.attic.server.reachable = false
        XCTAssertFalse(sharing.stop())
        XCTAssertEqual(try phone.ask(sharing).status, 403)
    }

    /// L-27.4-7, L-27.5-10
    func testItGoesOnAfterARestartWhileTheServerIsAway() throws {
        let phone = try Phone()
        XCTAssertTrue(try phone.sharing().follow())
        phone.attic.server.reachable = false
        let again = try phone.sharing()
        XCTAssertTrue(try again.follow())
        XCTAssertEqual(try phone.ask(again).status, 200)
        // The others still know it as one of the server's
        XCTAssertEqual(try phone.card(again).status, 200)
        // Without what it had kept, it knows nothing of what was withdrawn
        phone.saved = nil
        let blank = try phone.sharing()
        XCTAssertFalse(try blank.follow())
        XCTAssertEqual(try phone.ask(blank).status, 403)
        // What a newer version kept is not written over
        let newer = #"{"schema":2,"list":"of another shape"}"#
        phone.saved = newer
        phone.attic.server.reachable = true
        XCTAssertTrue(try phone.sharing().follow())
        XCTAssertEqual(phone.saved, newer)
    }

    /// L-27.5-9
    func testARefusedCardTurnsItOff() throws {
        let phone = try Phone()
        phone.cardRefused = refuse(403, "forbidden")
        let sharing = try phone.sharing()
        XCTAssertThrowsError(try sharing.follow()) { XCTAssertEqual(($0 as? LanternError)?.code, "forbidden") }
        XCTAssertFalse(sharing.isOn)
        XCTAssertEqual(try phone.ask(sharing).status, 403)
        XCTAssertFalse(try sharing.follow())
        // A server that has no time now is no refusal
        phone.cardRefused = refuse(503, "unavailable")
        let busy = try phone.sharing()
        XCTAssertTrue(try busy.follow())
        XCTAssertTrue(busy.isOn)
    }

    /// A send that was cut gives its place back
    func testAPlaceComesBackOnceWhateverHappened() throws {
        let phone = try Phone()
        var sharing: Sharing? = try phone.sharing(slots: 1)
        XCTAssertTrue(try XCTUnwrap(sharing).follow())
        let first = try phone.ask(XCTUnwrap(sharing))
        let busy = try phone.ask(XCTUnwrap(sharing))
        XCTAssertEqual(busy.status, 429)
        XCTAssertNotNil(busy.header("Retry-After"))
        first.finish()
        first.finish()
        var second: SharedAnswer? = try phone.ask(XCTUnwrap(sharing))
        XCTAssertEqual(second?.status, 200)
        XCTAssertEqual(try phone.ask(XCTUnwrap(sharing)).status, 429)
        second = nil // the app let go of it, its connection cut
        second = try phone.ask(XCTUnwrap(sharing))
        XCTAssertEqual(second?.status, 200)
        // Let go of under a send, it is freed after it
        sharing = nil
        second?.finish()
    }

    func testWhatTheAppThrowsComesOut() throws {
        let phone = try Phone()
        phone.cannotKeep = true
        let sharing = try phone.sharing()
        XCTAssertThrowsError(try sharing.follow()) { XCTAssertTrue($0 is Broken) }
        XCTAssertTrue(sharing.isOn)
        phone.broken = true
        XCTAssertThrowsError(try phone.ask(sharing)) { XCTAssertTrue($0 is Broken) }
        phone.broken = false
        XCTAssertEqual(try phone.ask(sharing).status, 200)
    }

    func testItSaysWhoItIsOnTheNetwork() throws {
        let phone = try Phone()
        let sharing = try phone.sharing()
        let said = try sharing.announcement(name: "Pocket phone", port: 47116)
        XCTAssertEqual(said.serviceType, "_lantern-peer._tcp")
        XCTAssertEqual(said.txt, ["uid": console, "servers": shelf, "path": "/lantern", "v": "1", "tls": "1",
                                  "spki": text(shownDigest)])
        let asks = Data(#"{"schema":1,"lantern":"discover","peers":true}"#.utf8)
        let reply = String(decoding: try XCTUnwrap(said.reply(to: asks, from: "192.168.1.40")), as: UTF8.self)
        XCTAssertTrue(reply.contains(#""name":"Pocket phone""#) && reply.contains(#""port":47116"#))
        XCTAssertNil(said.reply(to: asks, from: "203.0.113.4"))
        sharing.stop()
        XCTAssertNil(said.reply(to: asks, from: "192.168.1.41"))
        XCTAssertThrowsError(try sharing.announcement(name: "", port: 47116))
    }

    /// All of it: the console's library downloads from the phone
    func testAConsoleDownloads() throws {
        let phone = try Phone()
        let attic = phone.attic
        attic.named = [UInt8](repeating: 0x44, count: 32) // the mirror is out of the way
        let kept = try attic.kept()
        let sharing = try phone.sharing(slots: 1)
        XCTAssertTrue(try sharing.follow())
        attic.server.reachable = false
        var blobs = 0
        attic.gives = { request in
            let url = try XCTUnwrap(URL(string: request.url))
            guard url.host == "192.168.1.31", request.accepts(certificate: shown) else { throw Refused() }
            let answer = try sharing.answer(method: "GET", target: url.path,
                                            headers: request.headers + [("Host", host)], remote: "192.168.1.40", tls: true)
            // As the app's HTTPS server: the bytes, then its place back
            defer { answer.finish() }
            blobs += answer.part.map { $0.isIndex ? 0 : 1 } ?? 0
            return HTTPResponse(status: answer.status, headers: answer.headers,
                                body: answer.part.map(phone.open) ?? answer.body)
        }
        _ = try attic.downloads(kept, NearbyConsole(host: "192.168.1.31", port: 47116, uid: console))
        XCTAssertGreaterThan(blobs, 0)
    }
}
