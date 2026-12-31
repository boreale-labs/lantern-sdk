// Saves encrypted on the device, kept by a server that sees only what it is sent.
import CLantern
import Foundation
import XCTest

@testable import Lantern

private let game = "0100ABCD00010000"

/// Keeps the last save it was sent.
private final class SaveServer {
    private(set) var kept = Data()
    private var entry = ""
    private(set) var script: ScriptedServer!

    init() throws {
        script = try ScriptedServer { [unowned self] asked in
            if asked.method == "POST" {
                kept = asked.body
                let named = try XCTUnwrap(asked.headers.first { $0.0 == "Lantern-Save-Encryption" }).1
                let parts = named.components(separatedBy: "; key_id=")
                entry = #""platform":"switch","title_id":"\#(game)","save_id":"s_09","created":"2026-12-23T10:00:00Z","size":\#(kept.count),"sha256":"\#(hex(kept))","kind":"account","device":"Living room Switch","encryption":{"scheme":"\#(parts[0])","key_id":"\#(parts[1])"}"#
                if let ids = asked.headers.first(where: { $0.0 == "Lantern-Save-Parents" })?.1 {
                    let listed = ids == "none" ? "" : ids.split(separator: ",").map { "\"\($0)\"" }.joined(separator: ",")
                    entry += ",\"parents\":[\(listed)]"
                }
                if let block = asked.headers.first(where: { $0.0 == "Lantern-Save-Sealed" })?.1 {
                    entry += ",\"sealed\":\"\(block)\""
                }
                entry += "}"
                return answer("{\"schema\":1," + entry, status: 201)
            }
            if asked.path.contains("/s_09") {
                return HTTPResponse(status: 200, headers: [("Content-Type", "application/octet-stream")], body: kept)
            }
            return answer("{\"schema\":1,\"saves\":[{" + entry + "]}")
        }
    }

    /// One byte of the archive kept is another, and its SHA-256 says so.
    func change() {
        let before = hex(kept)
        kept[kept.count - 20] ^= 1
        entry = entry.replacingOccurrences(of: before, with: hex(kept))
    }
}

final class SavesTests: XCTestCase {
    private let archive = Data((0..<200_000).map { UInt8($0 % 251) }) // four chunks

    private func assertRefused(_ body: () throws -> Void, line: UInt = #line) {
        XCTAssertThrowsError(try body(), line: line) { XCTAssertTrue($0 is LanternError, "\($0)", line: line) }
    }

    func testAKeyIsCarriedByItsPhrase() throws {
        let key = try SaveKey.generate()
        let typed = key.phrase.lowercased().replacingOccurrences(of: "-", with: " ")
        XCTAssertEqual(try SaveKey(phrase: typed).bytes, key.bytes)
        XCTAssertEqual(try SaveKey(bytes: key.bytes).phrase, key.phrase)
        XCTAssertNotNil(key.id.range(of: "^[0-9a-f]{16}$", options: .regularExpression), key.id)
        XCTAssertNotEqual(try SaveKey.generate().id, key.id)
        assertRefused { _ = try SaveKey(phrase: "not a phrase") }
    }

    func testSentSealedThenOpened() throws {
        let server = try SaveServer()
        let key = try SaveKey.generate()
        let sealed = try key.seal(archive)
        XCTAssertNotEqual(try key.seal(archive), sealed) // a file key of its own each time
        let client = try server.script.client()
        let sent = try XCTUnwrap(client.uploadSave(titleId: game, sealed: sealed))
        XCTAssertEqual(sent.keyId, key.id)
        XCTAssertEqual(server.kept, sealed)
        let listed = try XCTUnwrap(client.saves(titleId: game))
        XCTAssertEqual(listed.map(\.id), [sent.id])
        XCTAssertEqual(try client.openSave(listed[0], key: SaveKey(phrase: key.phrase)), archive)
        XCTAssertEqual(try client.openSave(sent, key: key), archive) // the one just sent, too
    }

    func testWhatABackupSaysOfItselfAndWhatIsConcluded() throws {
        let server = try SaveServer()
        let key = try SaveKey.generate()
        let sealed = try key.seal(archive)
        let person = try newPersonId()
        XCTAssertNotNil(person.range(of: "^[0-9a-f]{32}$", options: .regularExpression), person)
        let files = [SaveFile(path: "b.sav", size: 0, sha256: Data(count: 32)),
                     SaveFile(path: "a.sav", size: 3, sha256: Data(repeating: 1, count: 32))]
        let content = try saveContentSHA256(files)
        XCTAssertEqual(try saveContentSHA256(files.reversed()), content)
        var digest = Data(count: 32)
        sealed.withUnsafeBytes { raw in
            digest.withUnsafeMutableBytes { out in
                lantern_sha256(raw.bindMemory(to: UInt8.self).baseAddress, raw.count,
                               out.bindMemory(to: UInt8.self).baseAddress)
            }
        }
        let said = SaveBlock(sha256: digest, parents: ["s_03"], person: person, name: "Lea", contentSHA256: content)
        let block = try key.sealBlock(titleId: game, said)
        let client = try server.script.client()
        _ = try client.uploadSave(titleId: game, sealed: sealed, parents: ["s_03"], block: block)
        let listed = try XCTUnwrap(client.saves(titleId: game))
        XCTAssertEqual(listed[0].parents, ["s_03"])
        XCTAssertEqual(listed[0].sealed, block)
        XCTAssertEqual(try key.block(of: listed[0]), said)
        XCTAssertNil(try SaveKey.generate().block(of: listed[0]))
        XCTAssertEqual(try concludeSaves(listed, base: "s_09"), .same)
        XCTAssertEqual(try concludeSaves(listed, base: "s_03"), .newer("s_09"))
        XCTAssertEqual(try concludeSaves(listed, base: nil), .ask(["s_09"]))
    }

    func testNothingInClearLeaves() throws {
        let server = try SaveServer()
        let client = try server.script.client()
        assertRefused { _ = try client.uploadSave(titleId: game, sealed: archive) }
        XCTAssertEqual(server.script.asked.count, 0)
    }

    func testAnotherKeyIsRefusedBeforeTheDownload() throws {
        let server = try SaveServer()
        let client = try server.script.client()
        let save = try XCTUnwrap(client.uploadSave(titleId: game, sealed: SaveKey.generate().seal(archive)))
        let asked = server.script.asked.count
        assertRefused { _ = try client.openSave(save, key: .generate()) }
        XCTAssertEqual(server.script.asked.count, asked)
    }

    func testASaveThatWasChangedGivesNothing() throws {
        let server = try SaveServer()
        let client = try server.script.client()
        let key = try SaveKey.generate()
        _ = try client.uploadSave(titleId: game, sealed: key.seal(archive))
        server.change()
        let save = try XCTUnwrap(client.saves()?.first)
        assertRefused { _ = try client.openSave(save, key: key) }
    }
}
