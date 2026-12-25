// Files that go on while the server is away (SPEC.md 27): a permit that it signed
// in advance, kept with the catalogue, on which its mirrors, and the consoles
// nearby when its owner allows it, give what this device may read. They are
// trusted for nothing: every byte is checked against the catalogue kept.
package dev.boreale.lantern

/**
 * The Ed25519 key of this device for one server (SPEC.md 5.4), which its token is
 * bound to when it paired with it. Keep `seed` as you keep the token.
 */
class DeviceKey(val seed: ByteArray) {
    init {
        require(seed.size == 32) { "a seed is 32 bytes" }
    }

    /** What the server is given when this device pairs. */
    val publicKey: ByteArray get() = Native.deviceKeyPublic(seed)

    companion object {
        /** A new one: draw one for each server. */
        fun generate() = DeviceKey(ByteArray(32).also(java.security.SecureRandom()::nextBytes))
    }
}

/**
 * What an app keeps of a server for when it is away, from `Client.permit()`: the
 * permit, the list of files it stands for, and the mirrors that take it. Close it
 * when done.
 */
class KeptPermit internal constructor(handle: Long) : Shared(handle) {
    override fun free(handle: Long) = Native.permitFree(handle)

    /**
     * What to keep, where the token is, and written with the catalogue so that a power cut leaves the old ones or
     * the new ones.
     */
    fun toJson(): ByteArray = lend { Native.permitWrite(it) }

    /**
     * Whether it stands for this file, and has not ended at `now`. Do not show a file as available because it is
     * listed: maybe nobody nearby holds it.
     */
    fun lists(file: AppFile, now: Long = System.currentTimeMillis() / 1000): Boolean =
        lend { Native.permitLists(it, file.sha256, now) }

    /** When it ends, in Unix seconds. */
    val ends: Long get() = lend { Native.permitEnds(it) }

    companion object {
        /** What `toJson()` gave, checked again whole; null for anything else, a newer version's included. */
        fun fromJson(json: ByteArray): KeptPermit? = Native.permitRead(json).takeIf { it != 0L }?.let(::KeptPermit)
    }
}

/**
 * The permit to keep in place of `kept`, another object even when nothing changed:
 * the server is asked once a day at most, so call it whenever the app refreshes its
 * catalogue. Null when the server gives none, or none any more: erase what is kept.
 * Erase it too when any call throws a LanternException whose `erasesPermit` is
 * true, never because the server is away (L-27.6-2). It needs a token bound to a
 * `DeviceKey`. `platform` null: the client's.
 */
fun Client.permit(kept: KeptPermit?, platform: String? = null): KeptPermit? {
    val now = if (kept == null) {
        Native.clientPermit(open(), 0L, platform)
    } else {
        kept.lend { Native.clientPermit(open(), it, platform) }
    }
    return now.takeIf { it != 0L }?.let(::KeptPermit)
}

/**
 * A console that shares its files, as the app's own discovery found it (SPEC.md
 * 19.5): over HTTPS alone. `spki`, in hexadecimal, is the key it announced. The
 * card that its server signed decides, so its user is asked nothing (L-27.5-7).
 */
data class NearbyConsole(
    val host: String,
    val port: Int,
    val uid: String,
    val base: String = "/lantern",
    val spki: String? = null,
)

/** A file read while its server may be away, from `Client.openNearby()`. */
class NearbyFile internal constructor(handle: Long, uses: List<Shared>) : OpenFile(handle, uses) {
    /** The bytes that came from consoles so far. */
    val fromConsoles: Long get() = lend { Native.fileRead(it)[2] }

    /** Whether the server was away the last time it was asked. */
    val serverAway: Boolean get() = lend { Native.fileServerAway(it) }
}

/**
 * Asks for the index of a file of the catalogue kept, whether the server answers or
 * not; then `download()` or `readChunks()` read it. The server is asked first, and
 * again each minute. While it is away the permit's mirrors give the file, then the
 * consoles, two at most: the app's `MirrorTransport` asks them. Without `kept`,
 * past its end or without this file, the server is alone. Close it when done.
 */
fun Client.openNearby(
    file: AppFile, kept: KeptPermit?, memory: SourceMemory, consoles: List<NearbyConsole> = emptyList(),
    resume: ByteArray? = null,
): NearbyFile {
    require(consoles.all { it.port in 1..65535 }) { "a port is 1 to 65535" }
    val client = open()
    val held = mutableListOf<Shared>()
    fun hold(one: Shared): Long = one.hold().also { held += one }
    try {
        val handle = Native.clientOpenNearby(
            client, hold(memory), kept?.let(::hold) ?: 0L, file.places(), file.size, file.chunks?.size ?: 0L,
            texts(*consoles.flatMap { listOf(it.host, it.base, it.uid, it.spki) }.toTypedArray()),
            IntArray(consoles.size) { consoles[it].port }, resume,
        )
        return NearbyFile(handle, held)
    } catch (failure: Throwable) {
        held.forEach { it.release() }
        throw failure
    }
}
