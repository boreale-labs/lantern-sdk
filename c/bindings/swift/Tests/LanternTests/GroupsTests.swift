// The group key, the sealed documents and the rules of SPEC.md 28, without a server.
import Foundation
import XCTest

@testable import Lantern

private let homebrew = "org.example.frostline"
private let device = "0f8c2a31-4b6d-4e2a-9c1f-5a7d3e9b1c20"

final class GroupsTests: XCTestCase {
    func testAProcessWithTheGroupKeyAloneOpensWhatWasSealed() throws {
        let key = try GroupKey(saveKey: SaveKey.generate(), homebrew: homebrew)
        let text = try groupPresence(member: "mira", every: 60)
        let sent = try key.seal(deviceId: device, name: "presence", seq: 7, text)
        let other = try GroupKey(homebrew: homebrew, bytes: key.bytes, id: key.id)
        let sealed = sent.sealed.base64EncodedString()
        XCTAssertEqual(try other.open(deviceId: device, name: "presence", seq: 7, sealed: sealed), text)
        XCTAssertThrowsError(try other.open(deviceId: device, name: "presence", seq: 8, sealed: sealed))
    }

    func testWhatADocumentSaysAndTheRules() throws {
        let said = try readGroupPlaintext(name: "presence", try groupPresence(member: "mira", every: 60))
        XCTAssertEqual(said, GroupPlaintext(member: "mira", every: 60, doc: nil))
        XCTAssertEqual(nextGroupSeq(last: 100, now: 50), 101)
        XCTAssertEqual(readGroupAnswer(status: 401, code: "unauthorized", tookPart: true), .withdrawn)
        XCTAssertEqual(judgeGroupMember(confirmed: [], devices: [:], own: "noor", member: "mira", deviceId: device),
                       .ask)
    }
}
