// What the tests of the messages, the saves, the sections and the telemetry
// share: a server of the specification's handshake whose answers a test gives.
import Foundation
import XCTest

@testable import Lantern

/// A document of spec/examples/v1.
func example(_ name: String) throws -> String {
    let root = (0..<6).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
    return try String(contentsOf: root.appendingPathComponent("spec/examples/v1/\(name)"), encoding: .utf8)
}

func answer(_ document: String, status: Int = 200) -> HTTPResponse {
    HTTPResponse(status: status, headers: [("Content-Type", "application/json")], body: Data(document.utf8))
}

func refuse(_ status: Int, _ code: String) -> HTTPResponse {
    HTTPResponse(status: status, headers: [("Content-Type", "application/problem+json")],
                 body: Data(#"{"schema":1,"title":"No","status":\#(status),"code":"\#(code)"}"#.utf8))
}

let nothing = HTTPResponse(status: 204, headers: [], body: Data())

func hex(_ bytes: Data) -> String {
    Lantern.sha256([UInt8](bytes)).map { String(format: "%02x", $0) }.joined()
}

/// A request as the server sees it: `path` after the API's base.
struct Asked {
    let method: String
    let path: String
    let headers: [(String, String)]
    let body: Data
    var text: String { String(decoding: body, as: UTF8.self) }
}

final class ScriptedServer: Transport {
    struct Unreachable: Error {}

    var asked: [Asked] = []
    var reachable = true
    private let hello: String
    private let answers: (Asked) throws -> HTTPResponse

    init(hello: String? = nil, _ answers: @escaping (Asked) throws -> HTTPResponse = { _ in nothing }) throws {
        self.hello = try hello ?? example("handshake.json")
        self.answers = answers
    }

    func send(method: String, url: String, headers: [(String, String)], body: Data) throws -> HTTPResponse {
        if !reachable {
            throw Unreachable()
        }
        let path = url.replacingOccurrences(of: "https://shelf.example.org", with: "")
        if path == "/.well-known/lantern" {
            return answer(hello)
        }
        asked.append(Asked(method: method, path: path.replacingOccurrences(of: "/api/lantern/v1", with: ""),
                           headers: headers, body: body))
        return try answers(asked[asked.count - 1])
    }

    /// Signed in, after the handshake.
    func client(mirrors: MirrorTransport? = nil, pace: PaceWatch? = nil, longestWait: UInt32 = 600,
                line: ServerLine? = nil) throws -> Client {
        let client = try Client(origin: "https://shelf.example.org", userAgent: "LanternSwift/0.5",
                                platform: "switch", transport: self, mirrors: mirrors, pace: pace,
                                longestWait: longestWait, line: line)
        XCTAssertNotNil(try client.handshake())
        try client.setToken("lt_example-token-of-the-tests")
        return client
    }
}
