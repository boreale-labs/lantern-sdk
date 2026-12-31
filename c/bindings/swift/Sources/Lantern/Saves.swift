// Saves encrypted on the device (SPEC.md 9.4): the server keeps them, and has
// nothing to open them with. Whole archives in memory, sent in one request: the
// C API also encrypts, sends and opens them a chunk at a time, for larger ones.
import CLantern
import Foundation

/// The user's save key, made once and never sent to a server. It is a secret: keep `bytes` where the system
/// protects keys (the keychain). The library wipes its copy with the object.
public final class SaveKey {
    let native: OpaquePointer

    private init(_ make: (inout OpaquePointer?, inout lantern_error) -> lantern_status) throws {
        var error = newError()
        var key: OpaquePointer?
        try check(make(&key, &error), error)
        native = key!
    }

    /// A new key: ask the user to write its phrase down.
    public static func generate() throws -> SaveKey {
        try withRandom { random in
            try SaveKey { lantern_save_key_generate(random, nil, &$0, &$1) }
        }
    }

    /// The key as the user typed it (case, spaces and dashes ignored); refused when its check does not match.
    public convenience init(phrase: String) throws {
        try self.init { lantern_save_key_from_phrase(phrase, nil, &$0, &$1) }
    }

    /// The key the app kept.
    public convenience init(bytes: Data) throws {
        precondition(bytes.count == 32, "a save key is 32 bytes")
        try self.init { key, error in
            [UInt8](bytes).withUnsafeBufferPointer {
                lantern_save_key_from_bytes($0.baseAddress, nil, &key, &error)
            }
        }
    }

    deinit {
        lantern_save_key_free(native)
    }

    public var bytes: Data {
        var out = [UInt8](repeating: 0, count: 32)
        lantern_save_key_bytes(native, &out)
        return Data(out)
    }

    /// The words of the key ("96PA-S67D-…"), for the user's other devices: show them only when asked.
    public var phrase: String {
        var out = [CChar](repeating: 0, count: 70)
        lantern_save_key_phrase(native, &out)
        return String(cString: out)
    }

    /// What a backup names its key by, 16 hex digits.
    public var id: String {
        var out = [CChar](repeating: 0, count: 17)
        lantern_save_key_id_text(native, &out)
        return String(cString: out)
    }

    /// An archive encrypted, each time with a new file key. Keep the result until it is sent: after a cut,
    /// send the same bytes again.
    public func seal(_ archive: Data) throws -> Data {
        var error = newError()
        var header = [UInt8](repeating: 0, count: Int(LANTERN_SAVE_HEADER_SIZE))
        try withRandom { try check(lantern_make_save_header(native, $0, &header, &error), error) }
        var sealed: OpaquePointer?
        let status = archive.withUnsafeBytes { raw in
            lantern_encrypt_save(native, header, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil,
                                 &sealed, &error)
        }
        try check(status, error)
        return take(sealed)
    }
}

/// What a backup says of itself between consoles (SPEC.md 9.6), sealed so that the server cannot read it.
public struct SaveBlock: Equatable {
    /// Of the backup's bytes as sent.
    public var sha256: Data
    /// What it was made from, as the backup says it; nil says nothing of its line.
    public var parents: [String]?
    /// For a save of kind "account": `newPersonId()`, the same on each console.
    public var person: String?
    public var name: String?
    public var contentSHA256: Data?
    /// The copy the backup is: 32 lower-case hex digits drawn at random when the copy is made, kept wherever it goes.
    public var copy: String?
    /// The `copy` of each copy it was made from, the newest first; sealing keeps the 8 newest.
    public var copyParents: [String]?

    public init(sha256: Data, parents: [String]?, person: String? = nil, name: String? = nil,
                contentSHA256: Data? = nil, copy: String? = nil, copyParents: [String]? = nil) {
        self.sha256 = sha256
        self.parents = parents
        self.person = person
        self.name = name
        self.contentSHA256 = contentSHA256
        self.copy = copy
        self.copyParents = copyParents
    }
}

/// A file of a save: its path from the save's root, names joined by "/".
public struct SaveFile {
    public let path: String
    public let size: UInt64
    public let sha256: Data

    public init(path: String, size: UInt64, sha256: Data) {
        self.path = path
        self.size = size
        self.sha256 = sha256
    }
}

/// What a client concludes of a title's backups (SPEC.md 9.6).
public enum SaveConclusion: Equatable {
    /// Nothing newer than the base.
    case same
    /// A newer save, made from the base: offer it.
    case newer(String)
    /// Show each of these and let the user choose; the backup sent after names them in `parents`, 8 at most,
    /// newest first.
    case ask([String])
}

/// A new person's identifier, drawn at random: never made from an account or a device.
public func newPersonId() throws -> String {
    var error = newError()
    var out = [CChar](repeating: 0, count: 33)
    try withRandom { try check(lantern_new_person_id($0, &out, &error), error) }
    return String(cString: out)
}

/// What a save holds, the same for the same files on any console; in any order.
public func saveContentSHA256(_ files: [SaveFile]) throws -> Data {
    var error = newError()
    var paths: [UnsafeMutablePointer<CChar>] = []
    defer { paths.forEach { free($0) } }
    let entries: [lantern_save_file] = files.map { file in
        precondition(file.sha256.count == 32, "a SHA-256 is 32 bytes")
        var entry = lantern_save_file()
        paths.append(strdup(file.path))
        entry.path = UnsafePointer(paths[paths.count - 1])
        entry.size = file.size
        withUnsafeMutableBytes(of: &entry.sha256) { $0.copyBytes(from: file.sha256) }
        return entry
    }
    var out = [UInt8](repeating: 0, count: 32)
    let status = entries.withUnsafeBufferPointer {
        lantern_save_content_sha256($0.baseAddress, $0.count, &out, &error)
    }
    try check(status, error)
    return Data(out)
}

/// `texts` as C strings for a call.
private func withTexts<R>(_ texts: [String], _ body: (UnsafeBufferPointer<UnsafePointer<CChar>?>) throws -> R)
    rethrows -> R {
    let copies = texts.map { strdup($0) }
    defer { copies.forEach { free($0) } }
    let pointers: [UnsafePointer<CChar>?] = copies.map { UnsafePointer($0) }
    return try pointers.withUnsafeBufferPointer { try body($0) }
}

extension SaveKey {
    /// The sealed block of a backup of that title, for `uploadSave(titleId:sealed:parents:block:)`.
    public func sealBlock(titleId: String, _ block: SaveBlock, platform: String = "switch") throws -> String {
        precondition(block.sha256.count == 32, "a SHA-256 is 32 bytes")
        precondition(block.contentSHA256.map { $0.count == 32 } ?? true, "a SHA-256 is 32 bytes")
        var error = newError()
        var info = lantern_save_block_info()
        info.struct_size = MemoryLayout<lantern_save_block_info>.size
        withUnsafeMutableBytes(of: &info.sha256) { $0.copyBytes(from: block.sha256) }
        if let content = block.contentSHA256 {
            info.has_content_sha256 = true
            withUnsafeMutableBytes(of: &info.content_sha256) { $0.copyBytes(from: content) }
        }
        var out = [CChar](repeating: 0, count: Int(LANTERN_SAVE_SEALED_MAX) + 1)
        try withTexts(block.parents ?? []) { parents in
            let sealed: Result<Void, Error> = withTexts(block.copyParents ?? []) { copyParents in
                withCStrings([block.person, block.name, block.copy]) { texts in
                    info.has_parents = block.parents != nil
                    info.parents = parents.baseAddress
                    info.parent_count = parents.count
                    info.person = texts[0]
                    info.name = texts[1]
                    info.copy = texts[2]
                    info.has_copy_parents = block.copyParents != nil
                    info.copy_parents = copyParents.baseAddress
                    info.copy_parent_count = copyParents.count
                    return Result {
                        try withRandom { random in
                            try check(lantern_seal_save_block(native, random, platform, titleId, &info, &out, &error),
                                      error)
                        }
                    }
                }
            }
            try sealed.get()
        }
        return String(cString: out)
    }

    /// What a listed backup says of itself; nil when it has no block, or one to ignore (another key's, or not
    /// of this backup).
    public func block(of save: Save) throws -> SaveBlock? {
        var error = newError()
        var read: OpaquePointer?
        let status = withExtendedLifetime(save) {
            lantern_read_save_block(native, save.native, nil, &read, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_save_block_free(read) }
        let info = lantern_save_block_get(read)!.pointee
        let text = { (value: UnsafePointer<CChar>?) -> String? in
            value.map { String(cString: $0) }.flatMap { $0.isEmpty ? nil : $0 }
        }
        return SaveBlock(
            sha256: withUnsafeBytes(of: info.sha256) { Data($0) },
            parents: info.has_parents ? (0..<info.parent_count).map { String(cString: info.parents![$0]!) } : nil,
            person: text(info.person),
            name: text(info.name),
            contentSHA256: info.has_content_sha256 ? withUnsafeBytes(of: info.content_sha256) { Data($0) } : nil,
            copy: text(info.copy),
            copyParents: info.has_copy_parents
                ? (0..<info.copy_parent_count).map { String(cString: info.copy_parents![$0]!) } : nil)
    }
}

/// What to conclude of `saves`, one person's backups of a title, kind and slot, newest first as listed, given
/// the id of the console's save's base. Nothing is ever written to a console unasked.
public func concludeSaves(_ saves: [Save], base: String?) throws -> SaveConclusion {
    var error = newError()
    var state: lantern_save_state = 0
    var count = 0
    var ids = [lantern_str](repeating: lantern_str(), count: saves.count)
    let entries = saves.map(\.native)
    return try withExtendedLifetime(saves) {
        let status = entries.withUnsafeBufferPointer { list in
            ids.withUnsafeMutableBufferPointer { out in
                withCStrings([base]) {
                    lantern_conclude_saves(list.baseAddress, list.count, $0[0], &state, out.baseAddress,
                                           out.count, &count, &error)
                }
            }
        }
        try check(status, error)
        let named = ids.prefix(count).map { string($0) }
        switch state {
        case lantern_save_state(LANTERN_SAVE_SAME): return .same
        case lantern_save_state(LANTERN_SAVE_NEWER): return .newer(named[0])
        default: return .ask(named)
        }
    }
}

/// The system's random, for a call.
func withRandom<R>(_ body: (OpaquePointer?) throws -> R) throws -> R {
    var error = newError()
    var random: OpaquePointer?
    try check(lantern_random_create_system(nil, &random, &error), error)
    defer { lantern_random_free(random) }
    return try body(random)
}

/// A backup the server keeps; `keyId` is nil for one in clear.
public struct Save {
    public let id: String
    public let titleId: String
    public let created: String
    public let size: UInt64
    public let device: String
    public let keyId: String?
    /// What it was made from: nil says nothing of its line, an empty list that it starts one.
    public let parents: [String]?
    /// Its sealed block, for `SaveKey.block(of:)`.
    public let sealed: String?

    let native: OpaquePointer?
    private let owner: Owned

    /// `owner` keeps `save` alive.
    init(_ save: OpaquePointer?, owner: Owned) {
        native = save
        self.owner = owner
        var bytes: UInt64 = 0
        _ = lantern_save_get_size(save, &bytes)
        id = string(lantern_save_get_save_id(save))
        titleId = string(lantern_save_get_title_id(save))
        created = string(lantern_save_get_created(save))
        size = bytes
        device = string(lantern_save_get_device(save))
        let encryption = lantern_save_get_encryption(save)
        keyId = encryption == nil ? nil : string(lantern_save_encryption_get_key_id(encryption))
        parents = lantern_save_has_parents(save)
            ? (0..<lantern_save_get_parents_count(save)).map { string(lantern_save_get_parents_at(save, $0)) }
            : nil
        let block = string(lantern_save_get_sealed(save))
        sealed = block.isEmpty ? nil : block
    }
}

/// Where a download is written, in memory: the C callbacks' `user`.
private final class Memory {
    var bytes = Data()
}

extension Client {
    /// Whether the server takes new saves (SPEC.md 9.1): false where it offers none, and where it is closed to
    /// new ones, those it has being still listed, given and erased. `uploadSave()` then sends nothing.
    public var savesOpen: Bool { lantern_client_saves_open(client) }

    /// The account's backups of a title, or of all of them, the newest first; nil for a document of a newer
    /// schema.
    public func saves(titleId: String? = nil) throws -> [Save]? {
        var error = newError()
        var saves: OpaquePointer?
        let status = withCStrings([titleId]) { lantern_client_saves(client, $0[0], nil, &saves, &error) }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        let list = saves
        let owner = Owned { lantern_saves_free(list) }
        return (0..<lantern_saves_get_saves_count(list)).map {
            Save(lantern_saves_get_saves_at(list, $0), owner: owner)
        }
    }

    /// Sends what `SaveKey.seal(_:)` gave, and nothing else: an archive in clear is refused here. Nil when it
    /// was sent but the answer is of a newer schema.
    public func uploadSave(titleId: String, sealed: Data, parents: [String]? = nil,
                           block: String? = nil) throws -> Save? {
        var error = newError()
        var kept: OpaquePointer?
        var keyId = [CChar](repeating: 0, count: 17)
        let status = sealed.withUnsafeBytes { raw -> lantern_status in
            let bytes = raw.bindMemory(to: UInt8.self).baseAddress
            let known = lantern_save_backup_key_id(bytes, raw.count, &keyId, &error)
            if known != lantern_status(LANTERN_OK) {
                return known
            }
            return keyId.withUnsafeBufferPointer { id in
                var info = lantern_save_info()
                info.struct_size = MemoryLayout<lantern_save_info>.size
                info.encryption_key_id = id.baseAddress
                return withTexts(parents ?? []) { named in
                    withCStrings([block]) { texts in
                        info.has_parents = parents != nil
                        info.parents = named.baseAddress
                        info.parent_count = named.count
                        info.sealed = texts[0]
                        return lantern_client_upload_save(client, titleId, bytes, raw.count, &info, &kept, &error)
                    }
                }
            }
        }
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        let save = kept
        return Save(save, owner: Owned { lantern_save_free(save) })
    }

    /// Downloads a backup and opens it. One of another key is refused before anything is downloaded: ask for
    /// its phrase. Nothing is given of a backup that was changed or cut.
    public func openSave(_ save: Save, key: SaveKey) throws -> Data {
        var error = newError()
        if save.keyId != key.id {
            lantern_error_set(&error, lantern_status(LANTERN_ERROR_REFUSED), "this save is not encrypted with this key")
            throw LanternError(error) // said before anything is downloaded (L-9.4-7)
        }
        let memory = Memory()
        var callbacks = lantern_download_callbacks()
        callbacks.struct_size = MemoryLayout<lantern_download_callbacks>.size
        callbacks.user = Unmanaged.passUnretained(memory).toOpaque()
        callbacks.write = { user, bytes, size in
            if let bytes {
                Unmanaged<Memory>.fromOpaque(user!).takeUnretainedValue().bytes.append(bytes, count: size)
            }
            return lantern_status(LANTERN_OK)
        }
        callbacks.restart = { user in
            Unmanaged<Memory>.fromOpaque(user!).takeUnretainedValue().bytes.removeAll()
            return lantern_status(LANTERN_OK)
        }
        var state: OpaquePointer?
        var archive: OpaquePointer?
        var opening: OpaquePointer?
        defer {
            lantern_download_sink_free(opening)
            lantern_download_sink_free(archive)
            lantern_download_state_free(state)
        }
        try withExtendedLifetime((save, key, memory)) {
            try check(lantern_download_state_create(nil, &state, &error), error)
            try check(lantern_download_sink_create(&callbacks, nil, &archive, &error), error)
            try check(lantern_decrypting_sink_create(key.native, archive, nil, &opening, &error), error)
            try check(lantern_client_download_save(client, save.native, state, opening, &error), error)
            try check(lantern_decrypting_sink_finish(opening, &error), error) // only now is it the archive
        }
        return memory.bytes
    }
}
