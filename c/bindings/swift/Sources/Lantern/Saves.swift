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
    }
}

/// Where a download is written, in memory: the C callbacks' `user`.
private final class Memory {
    var bytes = Data()
}

extension Client {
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
    public func uploadSave(titleId: String, sealed: Data) throws -> Save? {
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
                return lantern_client_upload_save(client, titleId, bytes, raw.count, &info, &kept, &error)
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
