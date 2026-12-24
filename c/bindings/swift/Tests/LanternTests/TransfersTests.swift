// What slows a download (SPEC.md 5.10, 6.7): a server that says so, or that
// asks to come back later, and what telemetry tells of it.
import Foundation
import XCTest

@testable import Lantern

private let frost = Data("the bytes of Frostline Tales".utf8)

private let measured = MeasuredDownload(bytes: 900_000_000, lasted: 100, spent: [.storage: 75, .network: 10],
                                        week: "2026-W52", link: .wifi, storage: .card, bars: 2)

/// What the server answers to a document.
private let entry = #"{"schema":1,"platform":"switch","console":"Q7rT2mXv9KpLw4ZsB1nYcE","homebrew":"org.example.shelf","received":"2026-12-23T10:00:00Z","size":300,"device":"Living room Switch","device_id":"d_4kP9","uses":["view"],"sections":["transfers"],"refused":[],"stopped":[]}"#

/// Hears, and lets the time pass until `most` seconds of a wait.
private final class Watch: PaceWatch {
    var said: [PaceHeard] = []
    var waited: TimeInterval = 0
    let most: TimeInterval

    init(most: TimeInterval = .infinity) {
        self.most = most
    }

    func heard(_ said: PaceHeard) {
        self.said.append(said)
    }

    func pause(_ time: TimeInterval) -> Bool {
        XCTAssertTrue(time > 0 && time <= 0.2)
        waited += time
        Thread.sleep(forTimeInterval: time)
        return waited < most
    }
}

/// As an app that only listens: its `pause` is the library's.
private final class Listener: PaceWatch {
    var said: [PaceHeard] = []

    func heard(_ said: PaceHeard) {
        self.said.append(said)
    }
}

private final class Kept: DownloadSink {
    var bytes = Data()

    func write(_ piece: Data) {
        bytes.append(piece)
    }

    func restart() {
        bytes.removeAll()
    }
}

final class TransfersTests: XCTestCase {
    private let app = AppFile(url: "/api/lantern/v1/files/f_frost", size: UInt64(frost.count),
                              sha256: Lantern.sha256([UInt8](frost)))

    /// Says later once, for `seconds`, then gives the file and says that it limits this account.
    private func server(later seconds: Int) throws -> ScriptedServer {
        var refused = false
        return try ScriptedServer { asked in
            if asked.path != "/files/f_frost" {
                return refuse(404, "not_found")
            }
            if !refused {
                refused = true
                let no = refuse(429, "rate_limited")
                return HTTPResponse(status: 429,
                                    headers: no.headers + [("Retry-After", "\(seconds)"), ("Lantern-Pace", "busy")],
                                    body: no.body)
            }
            return HTTPResponse(status: 200, headers: [("Lantern-Pace", "limited;on=account;for=12600")], body: frost)
        }
    }

    private func take(_ client: Client) throws -> Data {
        let sink = Kept()
        try client.download(try client.open(app, memory: try SourceMemory()), to: sink)
        return sink.bytes
    }

    func testAServerThatSaysLaterIsWaitedFor() throws {
        let watch = Watch()
        XCTAssertEqual(try take(try server(later: 1).client(pace: watch)), frost)
        XCTAssertGreaterThan(watch.waited, 0.9)
        let first = try XCTUnwrap(watch.said.first)
        XCTAssertEqual(first.from, .server)
        XCTAssertEqual(first.pace, .busy)
        XCTAssertGreaterThan(try XCTUnwrap(first.wait), 0)
        XCTAssertEqual(watch.said.last, PaceHeard(file: app.sha256, from: .server,
                                                  pace: .limited(on: .account, endsIn: 12600), wait: nil))
        let listener = Listener()
        XCTAssertEqual(try take(try server(later: 1).client(pace: listener)), frost)
        XCTAssertGreaterThan(listener.said.count, 1)
    }

    func testAWaitIsGivenUp() throws {
        let watch = Watch(most: 0.3)
        XCTAssertThrowsError(try take(try server(later: 60).client(pace: watch)))
        XCTAssertLessThan(watch.waited, 0.5)
        // Longer than the app allows, or with nobody to cancel it: at once
        let impatient = Watch()
        XCTAssertThrowsError(try take(try server(later: 60).client(pace: impatient, longestWait: 5)))
        XCTAssertEqual(impatient.waited, 0)
        XCTAssertThrowsError(try take(try server(later: 60).client()))
    }

    func testADownloadHasACause() {
        XCTAssertEqual(measured.slowedBy, .storage)
        XCTAssertTrue(measured.counts)
        var other = measured
        other.spent = [:]
        other.lasted = 59.9
        XCTAssertNil(other.slowedBy)
        XCTAssertFalse(other.counts)
        other.lasted = .infinity // a clock that went wrong
        other.spent = [.network: -1]
        XCTAssertNil(other.slowedBy)
        XCTAssertEqual(SlowCause(waitingWith: nil), .network)
        XCTAssertEqual([Pace.limited(on: nil, endsIn: nil), .busy, .cold].map { SlowCause(waitingWith: $0) },
                       [.limited, .busy, .cold])
    }

    func testTelemetryTellsThemInGroups() throws {
        let hello = try example("handshake.json")
            .replacingOccurrences(of: "\"telemetry\": 0", with: "\"telemetry\": 1")
            .replacingOccurrences(of: "\"limits\": {",
                                  with: #""telemetry":{"sections":["transfers"],"uses":["view"]},"limits": {"#)
        let server = try ScriptedServer(hello: hello) { _ in answer(entry) }
        let client = try server.client()
        let agreed = try client.answerTelemetry(nil, sections: [.transfers], uses: [.view])
        var old = measured
        old.week = "2026-W40"
        var small = measured
        small.bytes = 1000
        var unsaid = measured
        unsaid.bars = nil
        var said = Telemetry(appName: "Paper Shelf", appVersion: "2.7.0")
        said.transfers = Transfers(week: "2026-W52", downloads: [measured, old, small, unsaid])
        let console = "Q7rT2mXv9KpLw4ZsB1nYcE"
        XCTAssertTrue(try client.sendTelemetry(agreed, console: console, homebrew: "org.example.shelf", said).done)
        let sent = try XCTUnwrap(server.asked.last).text
        for part in [#""first_week":"2026-W49","last_week":"2026-W52""#, #""downloads":2"#, #""rate":9000000"#,
                     #""slowed_by":{"storage":2}"#, #""link":"wifi""#, #""storage":"card""#, #""bars":2"#] {
            XCTAssertTrue(sent.contains(part), sent)
        }
        said.transfers?.week = "last week"
        XCTAssertThrowsError(try client.sendTelemetry(agreed, console: console, homebrew: "org.example.shelf", said))
    }
}
