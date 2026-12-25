// What a message holds beyond its text, from the specification's example.
import Foundation
import XCTest

@testable import Lantern

final class MessagesTests: XCTestCase {
    /// The example's messages, the image of the first one being `vectorIcon`; the second page has another message.
    private func messages(shares: Bool = true) throws -> ScriptedServer {
        let page = try example("messages.json")
            .replacingOccurrences(of: String(repeating: "3b7e5d91", count: 8), with: hex(vectorIcon))
            .replacingOccurrences(of: "\"width\": 1280", with: "\"width\": 64")
            .replacingOccurrences(of: "\"height\": 720", with: "\"height\": 64")
            .replacingOccurrences(of: "\"size\": 214503", with: "\"size\": \(vectorIcon.count)")
            .replacingOccurrences(of: "\"next\": null", with: "\"next\": \"c_2\"")
        let account = try example("account.json")
            .replacingOccurrences(of: "\"views\": false", with: "\"views\": \(shares)")
        return try ScriptedServer { asked in
            if asked.path.hasPrefix("/messages/images/") {
                return HTTPResponse(status: 200, headers: [("Content-Type", "image/png")], body: vectorIcon)
            }
            if asked.method == "GET" && asked.path.contains("cursor=") {
                return answer(#"{"schema":1,"total":5,"unread":2,"next":null,"items":[{"id":"m_1","from":"server","created":"2026-12-01T08:00:00Z","body":"Welcome","read":true}]}"#)
            }
            if asked.method == "GET" && asked.path.hasPrefix("/messages") {
                return answer(page)
            }
            return asked.path == "/account" ? answer(account) : nothing
        }
    }

    func testBlocksAndButtons() throws {
        let message = try XCTUnwrap(messages().client().messages()?.items.first)
        XCTAssertTrue(message.targeted && message.hasImage)
        XCTAssertEqual(message.blocks.map(\.kind), ["heading", "paragraph", "list"])
        XCTAssertEqual(message.blocks[0].items, [[Run(text: "Frostline Tales 1.3.0", bold: false)]])
        XCTAssertEqual(message.blocks[1].items[0][1], Run(text: "the saves of chapter 4", bold: true))
        XCTAssertEqual(message.blocks[2].items.map { $0[0].text }, ["Install it before you play", "Your saves stay"])
        XCTAssertEqual(message.actions.map(\.kind), ["get_title", "answer", "link"])
        XCTAssertEqual(message.actions[0].titleId, "0100ABCD00010000")
        XCTAssertEqual(message.actions[1].choices,
                       [Choice(id: "yes", label: "It works"), Choice(id: "no", label: "Still broken")])
        XCTAssertEqual(message.actions[1].chosen, "yes")
        XCTAssertEqual(message.actions.map(\.host), ["", "", "games.example.org"])
    }

    func testWhatIsShownIsWhatTheAppCanDo() throws {
        // The page and the client are gone: a message stands by itself
        let message = try XCTUnwrap(messages().client().messages()?.items.first)
        var abilities = Abilities()
        abilities.actions = Set(ActionKind.allCases)
        abilities.screens = Set(Screen.allCases)
        let all = message.shown(abilities)
        XCTAssertEqual(all.display, .banner)
        XCTAssertTrue(all.rich && all.badge && all.stop)
        XCTAssertEqual(all.actions, message.actions)
        abilities.actions = [.link]
        abilities.most = .list
        let some = message.shown(abilities)
        XCTAssertEqual(some.display, .list)
        XCTAssertEqual(some.actions.map(\.kind), ["link"])
        abilities.most = .banner
        abilities.playing = true // nothing over a game
        XCTAssertEqual(message.shown(abilities).display, .list)
    }

    func testTheImageIsCheckedFirst() throws {
        let client = try messages().client()
        let first = try XCTUnwrap(client.messages())
        XCTAssertEqual(try client.messageImage(first.items[0]), vectorIcon)
        XCTAssertNil(try client.messageImage(XCTUnwrap(first.items.last))) // it has none
        let second = try XCTUnwrap(client.messages(cursor: first.next))
        XCTAssertEqual(second.items.map(\.hasImage), [false])
        XCTAssertNil(second.next)
        XCTAssertEqual(try client.messageImage(first.items[0]), vectorIcon) // the first page is still there
    }

    func testAnAnswerAndWhatWasSeen() throws {
        let server = try messages()
        let client = try server.client()
        let message = try XCTUnwrap(client.messages()?.items.first)
        try client.answer(message, message.actions[1].choices[1])
        let answered = try XCTUnwrap(server.asked.last)
        XCTAssertTrue(answered.path.contains("m_61") && answered.text.contains("\"no\""), "\(answered)")
        try client.shareViews(true)
        XCTAssertTrue(try client.saySeen([message]))
        XCTAssertTrue(try XCTUnwrap(server.asked.last).text.contains("m_61"))
    }

    func testNothingIsSaidOfWhatWasSeenWithoutAYes() throws {
        let server = try messages(shares: false)
        let client = try server.client()
        XCTAssertFalse(try client.saySeen(XCTUnwrap(client.messages()).items))
        XCTAssertFalse(server.asked.contains { $0.path == "/messages/read" })
    }
}
