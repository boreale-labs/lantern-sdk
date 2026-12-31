// One account's devices together (SPEC.md 28): each device seals documents for
// the others with the group key, and the server, which reads none of them, keeps
// the last of each. The rules of what to do with them are the C API's.
import CLantern
import Foundation

/// The key of one homebrew's group. A background process is given `bytes`, `id` and the homebrew alone, never the
/// save key nor its phrase. It is a secret: never send it anywhere.
public final class GroupKey {
    let native: OpaquePointer

    private init(_ make: (inout OpaquePointer?, inout lantern_error) -> lantern_status) throws {
        var error = newError()
        var key: OpaquePointer?
        try check(make(&key, &error), error)
        native = key!
    }

    /// What a process that only exchanges is given.
    public convenience init(homebrew: String, bytes: Data, id: String) throws {
        precondition(bytes.count == 32, "a group key is 32 bytes")
        try self.init { key, error in
            [UInt8](bytes).withUnsafeBufferPointer {
                lantern_group_key_create(homebrew, $0.baseAddress, id, nil, &key, &error)
            }
        }
    }

    /// The group key of a homebrew, made from the save key.
    public convenience init(saveKey: SaveKey, homebrew: String) throws {
        try self.init { lantern_group_key_from_save_key(saveKey.native, homebrew, nil, &$0, &$1) }
    }

    deinit {
        lantern_group_key_free(native)
    }

    public var bytes: Data {
        var out = [UInt8](repeating: 0, count: 32)
        lantern_group_key_bytes(native, &out)
        return Data(out)
    }

    /// 16 hex digits.
    public var id: String {
        var out = [CChar](repeating: 0, count: 17)
        lantern_group_key_id_text(native, &out)
        return String(cString: out)
    }

    public var homebrew: String { string(lantern_group_key_homebrew(native)) }

    /// `plaintext` as this device's document `name` of turn `seq`, sealed with a new nonce each time.
    public func seal(deviceId: String, name: String, seq: UInt64, _ plaintext: Data) throws -> SealedGroupDocument {
        var error = newError()
        var sealed: OpaquePointer?
        try withRandom { random in
            let status = plaintext.withUnsafeBytes { raw in
                lantern_group_seal(native, random, deviceId, name, seq, raw.bindMemory(to: UInt8.self).baseAddress,
                                   raw.count, nil, &sealed, &error)
            }
            try check(status, error)
        }
        return SealedGroupDocument(name: name, seq: seq, sealed: take(sealed))
    }

    /// A document of an exchange, opened; throws for one to drop (another key, device, name or turn).
    public func open(deviceId: String, name: String, seq: UInt64, sealed: String) throws -> Data {
        var error = newError()
        var plain: OpaquePointer?
        try check(lantern_group_open_text(native, deviceId, name, seq, sealed, nil, &plain, &error), error)
        return take(plain)
    }
}

/// A document as it is sent.
public struct SealedGroupDocument {
    public let name: String
    public let seq: UInt64
    public let sealed: Data
}

/// A document of an answer; `sealed` is Base64, for `GroupKey.open`.
public struct ExchangedGroupDocument: Equatable {
    public let name: String
    public let seq: UInt64
    public let sealed: String
}

/// What one device of the account keeps; `current` is this one.
public struct GroupDevice: Equatable {
    public let deviceId: String
    public let current: Bool
    public let seen: String
    public let documents: [ExchangedGroupDocument]
}

/// An answer: `since` is for the next exchange.
public struct GroupExchange: Equatable {
    public let since: String
    public let devices: [GroupDevice]
}

/// What an open document says: for `presence` the seconds to the member's next exchange, for any other the app's
/// document in JSON, nil once withdrawn.
public struct GroupPlaintext: Equatable {
    public let member: String
    public let every: UInt32?
    public let doc: String?
}

public enum GroupAnswer: Int32 {
    case ok, unreachable, withdrawn
}

public enum GroupMember: Int32 {
    case take, ask, changed, ignore
}

/// The plaintext of the document `presence`, sent anew at each exchange.
public func groupPresence(member: String, every: UInt32) throws -> Data {
    var error = newError()
    var out: OpaquePointer?
    try check(lantern_group_presence(member, every, nil, &out, &error), error)
    return take(out)
}

/// The plaintext of any other document: `doc` is a JSON object, or nil once withdrawn.
public func groupDocument(member: String, doc: String?) throws -> Data {
    var error = newError()
    var out: OpaquePointer?
    let status = withCStrings([doc]) { lantern_group_document(member, $0[0], nil, &out, &error) }
    try check(status, error)
    return take(out)
}

/// What an open document says; nil, as absent, for a newer schema or another form.
public func readGroupPlaintext(name: String, _ plaintext: Data) throws -> GroupPlaintext? {
    var error = newError()
    var said: OpaquePointer?
    let status = plaintext.withUnsafeBytes { raw in
        lantern_read_group_plaintext(name, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil, &said, &error)
    }
    try check(status, error)
    guard let said else { return nil }
    defer { lantern_group_plaintext_free(said) }
    var every: UInt32 = 0
    let has = lantern_group_plaintext_every(said, &every)
    let doc = string(lantern_group_plaintext_doc(said))
    return GroupPlaintext(member: string(lantern_group_plaintext_member(said)), every: has ? every : nil,
                          doc: doc.isEmpty ? nil : doc)
}

/// The `seq` to send for a name; `last` is the highest sent, 0 for none, `now` the Unix time.
public func nextGroupSeq(last: UInt64, now: Int64) -> UInt64 { lantern_next_group_seq(last, now) }

/// Whether a document is taken, `highest` being the highest taken for its member and name, 0 for none.
public func groupTakes(highest: UInt64, seq: UInt64) -> Bool { lantern_group_takes(highest, seq) }

/// Whether a member is away; `quiet` is the seconds since its presence last took a higher `seq`, nil if never.
public func groupMemberAway(every: UInt32, quiet: UInt64?) -> Bool {
    guard var seconds = quiet else { return lantern_group_member_away(every, nil) }
    return lantern_group_member_away(every, &seconds)
}

/// The names to send again: those `listed` has not at the `seq` last sent.
public func groupToResend(sent: [(String, UInt64)], listed: [(String, UInt64)]) -> [String] {
    sent.filter { one in !listed.contains { $0.0 == one.0 && $0.1 == one.1 } }.map { $0.0 }
}

/// A count that only grows within a period: the largest taken, never a sum.
public func groupDayCount(taken: UInt64?, told: [UInt64?]) -> UInt64? {
    (told + [taken]).compactMap { $0 }.max()
}

/// What an exchange's answer is to a client. `status`: the HTTP status, 0 when the server was not reached;
/// `offered`: `features.groups` of a handshake with that token, nil when none was.
public func readGroupAnswer(status: UInt16, code: String, tookPart: Bool, offered: UInt64? = nil) -> GroupAnswer {
    let answer: lantern_group_answer
    if var count = offered {
        answer = lantern_read_group_answer(status, code, tookPart, &count)
    } else {
        answer = lantern_read_group_answer(status, code, tookPart, nil)
    }
    return GroupAnswer(rawValue: answer) ?? .unreachable
}

/// What to do with a member's document; `devices` maps each confirmed member to the device it was taken under.
public func judgeGroupMember(confirmed: [String], devices: [String: String], own: String, member: String,
                             deviceId: String) -> GroupMember {
    var copies: [UnsafeMutablePointer<CChar>] = []
    defer { copies.forEach { free($0) } }
    func copy(_ text: String) -> UnsafePointer<CChar> {
        copies.append(strdup(text))
        return UnsafePointer(copies[copies.count - 1])
    }
    let known: [UnsafePointer<CChar>?] = confirmed.map { copy($0) }
    let bound = devices.map { lantern_group_binding(member: copy($0.key), device_id: copy($0.value)) }
    let judged = known.withUnsafeBufferPointer { names in
        bound.withUnsafeBufferPointer { list in
            lantern_judge_group_member(names.baseAddress, names.count, list.baseAddress, list.count, own, member,
                                       deviceId)
        }
    }
    return GroupMember(rawValue: judged) ?? .ask
}

extension Client {
    /// Sends what changed, 16 documents at most, and gives what the account's devices keep; nil for an answer of
    /// a newer schema.
    public func groupExchange(homebrew: String, documents: [SealedGroupDocument] = [],
                              since: String? = nil) throws -> GroupExchange? {
        precondition(documents.count <= Int(LANTERN_GROUP_NAMES_MAX), "an exchange sends 16 documents at most")
        var names: [UnsafeMutablePointer<CChar>] = []
        var buffers: [UnsafeMutablePointer<UInt8>] = []
        defer {
            names.forEach { free($0) }
            buffers.forEach { $0.deallocate() }
        }
        let sent: [lantern_sealed_group_document] = documents.map { document in
            names.append(strdup(document.name))
            let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: max(document.sealed.count, 1))
            document.sealed.copyBytes(to: buffer, count: document.sealed.count)
            buffers.append(buffer)
            return lantern_sealed_group_document(name: UnsafePointer(names[names.count - 1]), seq: document.seq,
                                                 sealed: UnsafePointer(buffer), size: document.sealed.count)
        }
        var error = newError()
        var answer: OpaquePointer?
        let status = sent.withUnsafeBufferPointer { list in
            withCStrings([since]) { texts in
                lantern_client_group_exchange(client, homebrew, list.baseAddress, list.count, texts[0], &answer, &error)
            }
        }
        try check(status, error)
        guard let answer else { return nil }
        defer { lantern_group_exchange_free(answer) }
        let devices = (0..<lantern_group_exchange_get_devices_count(answer)).map { i -> GroupDevice in
            let device = lantern_group_exchange_get_devices_at(answer, i)
            var current = false
            _ = lantern_group_exchange_device_get_current(device, &current)
            let held = (0..<lantern_group_exchange_device_get_documents_count(device)).map { j in
                let document = lantern_group_exchange_device_get_documents_at(device, j)
                var seq: UInt64 = 0
                _ = lantern_group_exchange_device_document_get_seq(document, &seq)
                return ExchangedGroupDocument(
                    name: string(lantern_group_exchange_device_document_get_name(document)), seq: seq,
                    sealed: string(lantern_group_exchange_device_document_get_sealed(document)))
            }
            return GroupDevice(deviceId: string(lantern_group_exchange_device_get_device_id(device)),
                               current: current, seen: string(lantern_group_exchange_device_get_seen(device)),
                               documents: held)
        }
        return GroupExchange(since: string(lantern_group_exchange_get_since(answer)), devices: devices)
    }

    /// Erases what this device keeps in the group, as when its user turns the service off.
    public func groupLeave(homebrew: String) throws {
        var error = newError()
        try check(lantern_client_group_leave(client, homebrew, &error), error)
    }

    /// Erases what every device of the account keeps in the group.
    public func groupErase(homebrew: String) throws {
        var error = newError()
        try check(lantern_client_group_erase(client, homebrew, &error), error)
    }

    /// Whether the server takes a device that keeps nothing in a group yet.
    public var groupsOpen: Bool { lantern_client_groups_open(client) }
}
