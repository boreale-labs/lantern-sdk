// The telemetry of a console, agreed to and stopped, and the lists of games that it makes.
import Foundation
import XCTest

@testable import Lantern

private let console = "Q7rT2mXv9KpLw4ZsB1nYcE"
private let shelf = "org.example.shelf"
private let game = "0100ABCD00010000"
private let nothingToDo = TelemetryPlan(ask: nil, send: nil)

/// What the server answers to a document, once they stopped its messages elsewhere.
private let entry = #"{"schema":1,"platform":"switch","console":"\#(console)","homebrew":"\#(shelf)","received":"2026-12-23T10:00:00Z","size":300,"device":"Living room Switch","device_id":"d_4kP9","uses":["view"],"sections":["system"],"refused":[],"stopped":["messages"]}"#

final class TelemetryTests: XCTestCase {
    /// The specification's handshake, on a server that asks for telemetry and ranks its games.
    private func server(_ answers: @escaping (Asked) throws -> HTTPResponse = { _ in nothing }) throws -> ScriptedServer {
        let hello = try example("handshake.json")
            .replacingOccurrences(of: "\"telemetry\": 0", with: "\"telemetry\": 1")
            .replacingOccurrences(of: "\"limits\": {", with: """
                "telemetry":{"sections":["system","apps","homebrew","play","transfers"],"uses":["view","messages","rankings","history"]},
                "limits": {"telemetry_size": 65536, "telemetry_history_days": 30, "rankings_accounts": 5,
                """)
        return try ScriptedServer(hello: hello, answers)
    }

    private var document: Telemetry {
        var telemetry = Telemetry(appName: "Paper Shelf", appVersion: "2.7.0")
        telemetry.system = SystemInfo(model: "switch-oled", version: "23.0.1", customName: "atmosphere",
                                      customVersion: "1.12.0", modules: [Module(name: "sys-lamp 💡")])
        telemetry.apps = [InstalledApp(titleId: game, appId: game, type: "base", versionCode: 65536, versionName: "1.3.0")]
        telemetry.homebrew = []
        telemetry.play = Play(firstWeek: "2026-W51", lastWeek: "2026-W52", partial: ["2026-W52"],
                              played: [Minutes(titleId: game, week: "2026-W51", minutes: 340)])
        return telemetry
    }

    func testNothingIsAskedWhereNothingIsOffered() throws {
        XCTAssertEqual(try ScriptedServer().client().planTelemetry(nil), nothingToDo)
    }

    func testNothingLeavesBeforeAYes() throws {
        let server = try server()
        let client = try server.client()
        let plan = try client.planTelemetry(nil)
        let ask = try XCTUnwrap(plan.ask)
        XCTAssertNil(plan.send)
        XCTAssertEqual(ask.sections, Set(TelemetrySection.allCases))
        XCTAssertEqual(ask.uses, [.view, .messages, .rankings, .history])
        XCTAssertEqual(ask.historyDays, 30)
        XCTAssertEqual(ask.rankingsAccounts, 5)
        let refused = try client.answerTelemetry(nil, sections: [], uses: [])
        XCTAssertEqual(try client.planTelemetry(refused), nothingToDo) // not asked again
        XCTAssertFalse(try client.sendTelemetry(refused, console: console, homebrew: shelf, document).done)
        XCTAssertEqual(server.asked.count, 0)
    }

    func testOnlyWhatWasAgreedLeaves() throws {
        let server = try server { _ in answer(entry) }
        let client = try server.client()
        let agreed = try client.answerTelemetry(nil, sections: [.system, .play, .homebrew], uses: [.view, .messages])
        let sent = try client.sendTelemetry(agreed, console: console, homebrew: shelf, document)
        XCTAssertTrue(sent.done)
        XCTAssertEqual(server.asked.map(\.method), ["PUT"])
        let text = server.asked[0].text
        for part in ["sys-lamp 💡", "\"2026-W51\":340", "\"homebrew\":[]"] { // homebrew: known, and nothing in it
            XCTAssertTrue(text.contains(part), text)
        }
        XCTAssertFalse(text.replacingOccurrences(of: "\"refused\":[\"apps\",\"transfers\"]", with: "").contains("\"apps\""), text)
        // They stopped that use elsewhere: it is not in the agreement any more
        XCTAssertEqual(try client.planTelemetry(sent.agreement).send?.uses, [.view])
    }

    func testAStopIsKeptWhateverTheServerAnswers() throws {
        let server = try server()
        let client = try server.client()
        let agreed = try client.answerTelemetry(nil, sections: [.system], uses: [.view, .messages])
        server.reachable = false
        let cut = try client.stopTelemetry(agreed, console: console, homebrew: shelf, .use(.messages))
        XCTAssertFalse(cut.done)
        XCTAssertEqual(try client.planTelemetry(cut.agreement).send?.uses, [.view])
        server.reachable = true
        XCTAssertTrue(try client.stopTelemetry(cut.agreement, console: console, homebrew: shelf, .use(.messages)).done)
        let told = try XCTUnwrap(server.asked.last)
        XCTAssertTrue(told.method == "DELETE" && told.path.contains("messages"), "\(told)")
        let all = try client.stopTelemetry(cut.agreement, console: console, homebrew: shelf)
        XCTAssertTrue(all.done)
        XCTAssertEqual(try client.planTelemetry(all.agreement), nothingToDo)
    }

    func testStoppedElsewhereIsNotAskedAgain() throws {
        let client = try server { _ in refuse(410, "gone") }.client()
        let agreed = try client.answerTelemetry(nil, sections: [.system], uses: [.view])
        let answered = try client.sendTelemetry(agreed, console: console, homebrew: shelf, document)
        XCTAssertFalse(answered.done)
        XCTAssertEqual(try client.planTelemetry(answered.agreement), nothingToDo)
    }

    func testAnAgreementOfANewerVersionStaysAsItIs() throws {
        let client = try server().client()
        let newer = Data(#"{"schema":99}"#.utf8)
        XCTAssertEqual(try client.planTelemetry(newer), nothingToDo)
        XCTAssertThrowsError(try client.stopTelemetry(newer, console: console, homebrew: shelf))
    }

    func testWeeksAndConsoles() throws {
        XCTAssertEqual(Lantern.isoWeek(year: 2027, month: 1, day: 3), "2026-W53")
        XCTAssertNil(Lantern.isoWeek(year: 2026, month: 2, day: 29))
        XCTAssertNotEqual(try Lantern.newConsoleId(), try Lantern.newConsoleId())
    }

    func testTheListsOfGames() throws {
        let document = try example("sections.json")
        let sections = try XCTUnwrap(ScriptedServer { _ in answer(document) }.client().sections())
        // The last is a kind to come
        XCTAssertEqual(sections.map(\.ranking), [.none, .mostPlayed, .mostInstalled, .none])
        XCTAssertEqual(sections[1].apps, ["a_7Hn3Wc", "a_9Qx2Lm", "a_4Tb8Vd"])
        XCTAssertEqual([sections[1].firstWeek, sections[1].lastWeek], ["2026-W48", "2026-W51"])
        XCTAssertEqual(sections[1].calculated, "2026-12-21")
        XCTAssertEqual(sections[3].title, "Short games")
    }
}
