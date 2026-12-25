// Files that go on while the server is away (SPEC.md 27): a permit that it signed
// in advance, kept with the catalogue, on which its mirrors, and the consoles
// nearby when its owner allows it, give what this device may read. They are
// trusted for nothing: every byte is checked against the catalogue kept.
import CLantern
import Foundation

/// The Ed25519 key of this device for one server (SPEC.md 5.4), which its token is bound to when it paired with it.
/// Keep `seed` as you keep the token.
public struct DeviceKey {
    public let seed: [UInt8]

    /// A new one: draw one for each server.
    public init() {
        // The system's own secure generator
        var random = SystemRandomNumberGenerator()
        self.init(seed: (0..<32).map { _ in UInt8.random(in: .min ... .max, using: &random) })
    }

    public init(seed: [UInt8]) {
        precondition(seed.count == 32, "a seed is 32 bytes")
        self.seed = seed
    }

    /// What the server is given when this device pairs.
    public var publicKey: [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        lend { lantern_device_key_public_key($0, &out) }
        return out
    }

    /// As C reads it, during the call; nil when there is no memory left.
    func lend<T>(_ body: (OpaquePointer?) -> T) -> T {
        var key: OpaquePointer?
        lantern_device_key_from_seed(seed, nil, &key, nil)
        defer { lantern_device_key_free(key) }
        return body(key)
    }
}

/// What an app keeps of a server for when it is away, from `Client.permit(_:platform:)`: the permit, the list of
/// files it stands for, and the mirrors that take it.
public final class KeptPermit: @unchecked Sendable {
    let kept: OpaquePointer

    fileprivate init(_ kept: OpaquePointer) {
        self.kept = kept
    }

    /// What `json()` gave, checked again whole; nil for anything else, a newer version's included.
    public convenience init?(json: Data) {
        var error = newError()
        var read: OpaquePointer?
        _ = json.withUnsafeBytes { raw in
            lantern_kept_permit_read(raw.bindMemory(to: CChar.self).baseAddress, raw.count, nil, &read, &error)
        }
        guard let read else { return nil }
        self.init(read)
    }

    deinit {
        lantern_kept_permit_free(kept)
    }

    /// What to keep, where the token is, and written with the catalogue so that a power cut leaves the old ones or
    /// the new ones.
    public func json() throws -> Data {
        var error = newError()
        var text: OpaquePointer?
        try check(lantern_kept_permit_write(kept, nil, &text, &error), error)
        return take(text)
    }

    /// Whether it stands for this file, and has not ended at `now`. Do not show a file as available because it is
    /// listed: maybe nobody nearby holds it.
    public func lists(_ file: AppFile, now: Date = Date()) -> Bool {
        file.sha256.count == 32 && lantern_kept_permit_lists(kept, file.sha256, Int64(now.timeIntervalSince1970))
    }

    public var ends: Date { Date(timeIntervalSince1970: TimeInterval(lantern_kept_permit_ends(kept))) }
}

/// A console that shares its files, as the app's own discovery found it (SPEC.md 19.5): over HTTPS alone. `spki` is
/// the key it announced. The card that its server signed decides, so its user is asked nothing (L-27.5-7).
public struct NearbyConsole: Equatable {
    public var host: String
    public var port: UInt16
    public var uid: String
    public var base: String
    public var spki: [UInt8]?

    public init(host: String, port: UInt16, uid: String, base: String = "/lantern", spki: [UInt8]? = nil) {
        self.host = host
        self.port = port
        self.uid = uid
        self.base = base
        self.spki = spki
    }
}

/// `consoles` as C reads them, all alive during the call.
func withConsoles<R>(
    _ consoles: [NearbyConsole],
    _ body: ([UnsafePointer<lantern_peer_endpoint>?], [UnsafePointer<lantern_peer_identity>?]) -> R
) -> R {
    withCStrings(consoles.flatMap { [$0.host, $0.base, $0.uid] }) { texts in
        let endpoints = UnsafeMutablePointer<lantern_peer_endpoint>.allocate(capacity: consoles.count)
        let identities = UnsafeMutablePointer<lantern_peer_identity>.allocate(capacity: consoles.count)
        defer {
            endpoints.deallocate()
            identities.deallocate()
        }
        for (at, console) in consoles.enumerated() {
            var endpoint = lantern_peer_endpoint()
            endpoint.struct_size = MemoryLayout<lantern_peer_endpoint>.size
            endpoint.host = texts[3 * at]
            endpoint.port = console.port
            endpoint.base = texts[3 * at + 1]
            endpoint.tls = true
            endpoints.advanced(by: at).initialize(to: endpoint)
            var identity = lantern_peer_identity()
            identity.struct_size = MemoryLayout<lantern_peer_identity>.size
            identity.uid = texts[3 * at + 2]
            if let spki = console.spki, spki.count == 32 {
                identity.has_spki = true
                withUnsafeMutableBytes(of: &identity.spki) { $0.copyBytes(from: spki) }
            }
            identities.advanced(by: at).initialize(to: identity)
        }
        return body(consoles.indices.map { UnsafePointer(endpoints + $0) },
                    consoles.indices.map { UnsafePointer(identities + $0) })
    }
}

extension Client {
    /// The permit to keep in place of `kept`, another object even when nothing changed: the server is asked once a
    /// day at most, so call it whenever the app refreshes its catalogue. Nil when the server gives none, or none
    /// any more: erase what is kept. Erase it too when any call throws a LanternError whose `erasesPermit` is true,
    /// never because the server is away (L-27.6-2). It needs a token bound to a `DeviceKey`. `platform` nil: the
    /// client's.
    public func permit(_ kept: KeptPermit?, platform: String? = nil) throws -> KeptPermit? {
        var error = newError()
        var now: OpaquePointer?
        let status = withExtendedLifetime(kept) {
            withCStrings([platform]) { lantern_client_permit(client, kept?.kept, $0[0], nil, &now, &error) }
        }
        try check(status, error)
        return now.map { KeptPermit($0) }
    }
}
