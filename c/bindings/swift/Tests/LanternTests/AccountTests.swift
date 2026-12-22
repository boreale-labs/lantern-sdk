// The account, its messages, the server's icon and the consoles through the
// Swift sketch: a transport of Swift answers what the specification's examples do.
import CLantern
import Foundation
import XCTest

@testable import Lantern

private let token = "lt_example-token-of-the-tests"

private struct Unreachable: Error {}

/// A server with an account and its messages; `posted` is the last body it was sent.
private final class AccountServer: Transport {
    let icon: Data
    var posted = ""
    var reachable = true

    init(icon: Data = Data(count: 3)) {
        self.icon = icon
    }

    func send(method: String, url: String, headers: [(String, String)], body: Data) throws -> HTTPResponse {
        if !reachable {
            throw Unreachable()
        }
        func answer(_ status: Int, _ text: String, _ type: String = "application/json") -> HTTPResponse {
            HTTPResponse(status: status, headers: [("Content-Type", type)], body: Data(text.utf8))
        }
        let path = url.replacingOccurrences(of: "https://shelf.example.org", with: "")
        if path == "/.well-known/lantern" {
            // The icon of the vectors: a PNG of 64 pixels a side
            return answer(200, #"{"schema":1,"uid":"6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14","name":"Living room shelf","software":{"name":"ExampleShelf","version":"2.7.0"},"base":"/api/lantern","versions":[1],"platforms":["switch"],"account":{"name":"lea","state":"active","scopes":["library","account","messages"],"bound":true},"features":{"library":1,"account":1,"messages":1},"about":{"icon":{"url":"/api/lantern/v1/server/icon/ICONSHA.png","sha256":"ICONSHA","type":"image/png","width":64,"size":ICONSIZE}},"auth":{"bearer_only":true,"skew":300},"limits":{"page_size":500,"message_size":2048}}"#
                .replacingOccurrences(of: "ICONSHA", with: iconSHA256)
                .replacingOccurrences(of: "ICONSIZE", with: "\(vectorIcon.count)"))
        }
        if path.hasPrefix("/api/lantern/v1/server/icon/") {
            return HTTPResponse(status: 200, headers: [("Content-Type", "image/png")], body: icon)
        }
        if path.hasPrefix("/api/lantern/v1/apps") {
            return answer(200, #"{"schema":1,"items":[{"id":"a_9Qx2Lm","platform":"switch","title_id":"0100ABCD00010000","app_id":"0100ABCD00010800","type":"update","version_code":196608,"version_name":"1.3.0","name":"Frostline Tales","size":734003200,"format":"nsz","consoles":["switch2"],"sha256":"3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817","added":"2026-10-28T19:02:11Z","file":"/api/lantern/v1/files/f_Zk81Qp"}],"next":null}"#)
        }
        guard headers.contains(where: { $0.0 == "Authorization" && $0.1 == "Bearer \(token)" }) else {
            return answer(401, #"{"type":"about:blank","title":"Unauthorized","status":401,"code":"invalid_token"}"#,
                          "application/problem+json")
        }
        if method == "GET" && path == "/api/lantern/v1/account" {
            return answer(200, #"{"schema":1,"name":"lea","state":"active","created":"2026-10-30T18:00:00Z","scopes":["library","account","messages"],"device":{"id":"d_4kP9","device":"Living room Switch","current":true,"scopes":["library","account","messages"],"bound":true,"created":"2026-11-02T09:12:03Z"},"totals":{"devices":2,"messages":3,"unread":1}}"#)
        }
        if method == "GET" && path.hasPrefix("/api/lantern/v1/messages") {
            return answer(200, #"{"schema":1,"total":2,"unread":1,"next":null,"items":[{"id":"m_58","from":"server","author":"Camille","created":"2026-12-21T20:10:00Z","body":"It is there now.\nHave a good game! 🎮","language":"en","read":false},{"id":"m_57","from":"account","device":"Living room Switch","created":"2026-12-21T19:58:00Z","body":"Could you add Frostline Tales?","language":"en"}]}"#)
        }
        posted = String(decoding: body, as: UTF8.self)
        if method == "POST" && path == "/api/lantern/v1/messages" {
            return answer(201, #"{"schema":1,"id":"m_59","from":"account","device":"Living room Switch","created":"2026-12-21T20:12:00Z","body":"Thanks 🎮"}"#)
        }
        return HTTPResponse(status: 204, headers: [], body: Data())
    }
}

/// spec/vectors/server-icon.json, "A PNG of 64 pixels a side, the smallest"
private let vectorIcon = Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAEAAAABAAQAAAACCEkxzAAAAR0lEQVR4AWMYBaOAgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgQEAAkAAAcvH3g0AAAAASUVORK5CYII=")!
private let iconSHA256 = Lantern.sha256([UInt8](vectorIcon)).map { String(format: "%02x", $0) }.joined()

final class AccountTests: XCTestCase {
    private func connect(_ server: Transport, token: String? = nil) throws -> Client {
        let client = try Client(origin: "https://shelf.example.org", userAgent: "LanternSwift/0.5",
                                platform: "switch", transport: server)
        _ = try client.handshake()
        if let token {
            try client.setToken(token)
        }
        return client
    }

    func testAPackageForAnotherConsoleIsSaid() throws {
        let client = try connect(AccountServer())
        for (mine, expected) in [("switch2", ConsoleCheck.listed), ("switch1", .other), (nil, .unsaid)] {
            var query = AppsQuery()
            query.console = mine
            XCTAssertEqual(try XCTUnwrap(client.apps(query)).items.map(\.console), [expected])
        }
    }

    func testTheServersIconIsCheckedFirst() throws {
        XCTAssertEqual(try connect(AccountServer(icon: vectorIcon)).serverIcon(), vectorIcon)
        XCTAssertNil(try connect(AccountServer()).serverIcon()) // not the bytes the handshake says
    }

    func testTheAccountAndItsMessages() throws {
        let server = AccountServer()
        XCTAssertThrowsError(try connect(server).account()) { error in
            XCTAssertEqual((error as? LanternError)?.httpStatus, 401)
        }
        let client = try connect(server, token: token)
        let account = try XCTUnwrap(client.account())
        XCTAssertEqual(account.name, "lea")
        XCTAssertEqual(account.device, "Living room Switch")
        XCTAssertEqual(account.unread, 1)
        XCTAssertEqual(account.scopes, ["library", "account", "messages"])

        let page = try XCTUnwrap(client.messages())
        XCTAssertEqual(page.items.map(\.id), ["m_58", "m_57"])
        XCTAssertEqual(page.unread, 1)
        XCTAssertNil(page.next)
        XCTAssertEqual(page.items[0].author, "Camille")
        XCTAssertEqual(page.items[0].body, "It is there now.\nHave a good game! 🎮")
        XCTAssertEqual(page.items[0].read, false)
        XCTAssertEqual(page.items[1].from, "account")
        XCTAssertNil(page.items[1].read)
        try client.markMessagesRead(upTo: "m_58")
        XCTAssertTrue(server.posted.contains("m_58"), server.posted)
    }

    func testAMessageIsSentAgainWithItsClientId() throws {
        let server = AccountServer()
        let client = try connect(server, token: token)
        let id = try client.newClientId()
        server.reachable = false
        XCTAssertThrowsError(try client.sendMessage(clientId: id, body: "Thanks 🎮", replyTo: "m_58"))
        server.reachable = true
        XCTAssertEqual(try XCTUnwrap(client.sendMessage(clientId: id, body: "Thanks 🎮", replyTo: "m_58")).id, "m_59")
        for part in [id, "Thanks 🎮", "m_58"] {
            XCTAssertTrue(server.posted.contains(part), server.posted)
        }
        XCTAssertNotEqual(try client.newClientId(), id)
    }

    func testSigningOutForgetsTheTokenWhateverTheAnswer() throws {
        for reachable in [true, false] {
            let server = AccountServer()
            let client = try connect(server, token: token)
            server.reachable = reachable
            XCTAssertEqual(try client.signOut(), reachable)
            server.reachable = true
            XCTAssertThrowsError(try client.account()) { error in
                XCTAssertEqual((error as? LanternError)?.httpStatus, 401)
            }
        }
    }
}
