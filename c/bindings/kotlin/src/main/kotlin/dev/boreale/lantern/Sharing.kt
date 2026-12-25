// This device gives its files to the consoles nearby while their server is away
// (SPEC.md 27.4, 27.5), on the permits that the server signed. Nothing is given
// before its user turned it on. The library opens no port: the app's HTTPS
// server hands each request to `Sharing.answer()` (HttpsServerExample.kt), and the
// system's discovery (NsdManager) says what `announce()` gives.
package dev.boreale.lantern

import java.security.cert.X509Certificate

/**
 * The files this device holds whole, checked against its server's document: a
 * download that goes on, a save or an update never. Called on the thread of
 * `Sharing.answer()`, one call at a time; what it throws comes out there.
 */
interface HeldFiles {
    /** The size of the file of that SHA-256, in hexadecimal; null when there is none. */
    fun sizeOf(sha256: String): Long?

    /** The size of its chunk index, as the server gave it (`AppChunks`); null when none was kept. */
    fun indexSizeOf(sha256: String): Long? = null
}

/** The bytes to send: `length` of them from `offset`, of a file, or of its chunk index. */
data class SharedPart(val sha256: String, val index: Boolean, val offset: Long, val length: Long)

/**
 * What to send back: `headers`, as name, value, name, value…, hold the length and
 * the Date, which must be this one and not the HTTP server's (L-27.4-3); then the
 * bytes of `part`, or `body` without one. Always close it once sent, or once the
 * connection was cut: it holds one of the downloads that go on at once.
 */
class SharedAnswer internal constructor(
    val status: Int,
    val headers: Array<String>,
    val body: ByteArray,
    val part: SharedPart?,
    private var letGo: (() -> Unit)?,
) : AutoCloseable {
    override fun close() {
        synchronized(this) { letGo.also { letGo = null } }?.invoke()
    }
}

/**
 * This device, as one that gives the files of one server; off when made. Ask its
 * user, then `start()`. While it is on, call `follow()` every few seconds from one
 * thread, and `answer()` from those of the HTTPS server.
 *
 * `kept` is the permit of this device: it says which server and which account.
 * `uid` is the one this device gives itself (a UUID in lower case, drawn once), and
 * `certificate` the one its HTTPS server shows: keep both, and the certificate's
 * key, from one run to the next, because the card that the server signs names them.
 *
 * `client`, with the token and the `DeviceKey`, is used here alone and closed with this
 * object. Its transport must give up after ten seconds. `state` is what `keep` was last
 * given: with it, a device that starts while the server is away gives its files
 * all the same. `keep` is called by `follow()` and `answer()`, once a minute.
 *
 * `everyone`: the user lets every device of the server ask, and not those of their
 * own account alone. It takes the server's grants too (SPEC.md 19.3), which do not say
 * whose device asks.
 */
class Sharing private constructor(
    private val permit: KeptPermit,
    private val uid: String,
    private val spki: ByteArray,
    private val client: Client,
    private val slots: Int,
    private val base: String,
    private val box: SharingBox,
    handle: Long,
) : Shared(handle) {
    @Volatile
    private var on = false

    // The gate is one thread's at a time, and so is the client; never both at once
    // but in the order gate, client: a request may ask the server itself
    private val gate = Any()

    private var cardAt = 0L // by the wall clock: a device that sleeps counts too
    private var triedAt = 0L

    /** Whether it is on: a transfer that goes on once it is off is to be cut. */
    val isOn: Boolean get() = on

    /**
     * The user lets this device give its files (L-27.5-5). False, and nothing starts, when the
     * permit says that the owner of the server does not let the devices of its users give theirs.
     */
    fun start(): Boolean = lend { handle ->
        if (!permit.lend(Native::permitPeers)) return false
        synchronized(box.client) {
            cardAt = 0L
            triedAt = 0L
            Native.sharingSetEnabled(handle, true)
            on = true
        }
        true
    }

    /**
     * The user wants it no more: nothing is given from now on, whatever the server answers. It
     * is then told, on this thread: false when it did not confirm, which changes nothing here.
     */
    fun stop(): Boolean = lend { handle ->
        off(handle)
        synchronized(box.client) {
            val kept = Native.sharingSetCard(handle, null)
            val told = try {
                client.handshake()
                Native.clientDropCard(client.open())
                true
            } catch (_: LanternException) {
                false
            }
            box.save(kept)
            told
        }
    }

    /**
     * Asks the server what it withdrew, once a minute, and for the card that says to the others
     * that this device is one of its own, once a day; returns at once in between. Call it every
     * few seconds while this is on, off the main thread.
     *
     * Whether this device may give now. False while the server is away and nothing is known of it
     * yet. When the server refuses the card, sharing turns itself off, and the refusal is thrown:
     * tell the user (L-27.5-9). What `keep` threw is thrown here too.
     */
    fun follow(): Boolean = lend { handle ->
        if (!on) return false
        val serves = Native.sharingFollow(handle)
        box.rethrow()
        renewCard(handle, serves)
        serves && on
    }

    /**
     * What to answer to a request: its method, its target as received ("/lantern/v1/…"), its
     * headers as name, value, name, value…, the address it comes from, without its port, and
     * whether it came over TLS, by this HTTP server itself. Never guess that last one: in clear,
     * nothing is given but on the loopback, for tests.
     *
     * Without `follow()`, it may wait ten seconds for the server.
     */
    fun answer(method: String, target: String, headers: Array<String>, remote: String, tls: Boolean): SharedAnswer {
        require(headers.size % 2 == 0) { "a header is a name and a value" }
        val lines = headers.toList().chunked(2).groupBy({ it[0].lowercase() }, { it[1] })
        val names = arrayOf(
            "lantern-grant", "range", "if-range", "host", "lantern-permit", "lantern-proof", "lantern-holder",
            "signature-input", "signature",
        )
        val request = texts(
            // An address of the link comes with its interface in Java
            method, target, remote.substringBefore('%'), *names.map { lines[it]?.joinToString(", ") }.toTypedArray(),
        )
        val handle = hold()
        var held = false
        try {
            return synchronized(gate) {
                val fields = Fields(Native.sharingHandle(handle, request, tls, on))
                val status = fields.int()
                held = fields.flag()
                val part = fields.flag().let { serve ->
                    val index = fields.flag()
                    SharedPart(fields.text(), index, fields.long(), fields.long()).takeIf { serve }
                }
                val body = fields.bytes()
                box.rethrowFiles()
                val letGo = if (held) ({ letGo(handle) }) else null
                SharedAnswer(status, fields.rest { text() }.toTypedArray(), body, part, letGo)
            }
        } catch (failure: Throwable) {
            if (held) synchronized(gate) { Native.sharingRelease(handle) }
            held = false
            throw failure
        } finally {
            if (!held) release()
        }
    }

    /**
     * What to say on the network of this device, `port` being its HTTPS server's: only
     * while this is on. Close it when done.
     */
    fun announce(name: String, port: Int): SharingAnnouncement {
        require(port in 1..65535) { "a port is 1 to 65535" }
        val pairs = ArrayList<ByteArray>()
        val handle = permit.lend {
            Native.announcementCreate(it, texts(uid, name, base), port, slots, spki, pairs)
        }
        return SharingAnnouncement(handle, name, port, pairs.associate { pair ->
            pair.decodeToString().let { it.substringBefore('=') to it.substringAfter('=') }
        }) { on }
    }

    override fun free(handle: Long) {
        on = false
        Native.sharingFree(handle)
        client.close()
        permit.release()
    }

    private fun letGo(handle: Long) {
        synchronized(gate) { Native.sharingRelease(handle) }
        release()
    }

    private fun off(handle: Long) {
        on = false
        Native.sharingSetEnabled(handle, false)
    }

    private fun renewCard(handle: Long, serves: Boolean) {
        val kept = synchronized(box.client) {
            val now = System.currentTimeMillis()
            // A server that refuses to say what it withdrew says why when it is asked for a card
            val wanted = !serves || now - cardAt !in 0 until DAY_MILLIS
            if (!on || !wanted || now - triedAt in 0 until MINUTE_MILLIS) return
            triedAt = now
            val card = try {
                client.handshake()
                Native.clientShareCard(client.open(), uid, spki)
            } catch (failure: LanternException) {
                if (!failure.refusesCard) return // away, or busy: in a minute
                off(handle)
                box.save(Native.sharingSetCard(handle, null))
                throw failure
            }
            cardAt = now
            Native.sharingSetCard(handle, card)
        }
        box.save(kept)
    }

    companion object {
        /** Off when made: see `Sharing`. */
        operator fun invoke(
            kept: KeptPermit, uid: String, certificate: X509Certificate, files: HeldFiles, client: Client,
            state: String? = null, everyone: Boolean = false, slots: Int = 2, base: String = "/lantern",
            keep: (String) -> Unit,
        ): Sharing {
            require(slots in 1..8) { "1 to 8 downloads at once" }
            val spki = Native.spkiOf(certificate.encoded)
            val box = SharingBox(files, client, keep)
            val permit = kept.hold()
            try {
                val handle = Native.sharingCreate(box, permit, spki, everyone, slots, base, state)
                return Sharing(kept, uid, spki, client, slots, base, box, handle)
            } catch (failure: Throwable) {
                kept.release()
                throw failure
            }
        }
    }
}

/**
 * What says to the consoles of the network that this device gives files. Register
 * `name`, `serviceType`, `port` and `txt` with the system's discovery (NsdManager),
 * and, where the app may listen on UDP port 47115, send back what `reply()` gives.
 * Take both away when sharing stops.
 */
class SharingAnnouncement internal constructor(
    handle: Long, val name: String, val port: Int, val txt: Map<String, String>, private val on: () -> Boolean,
) : Shared(handle) {
    val serviceType: String get() = "_lantern-peer._tcp"

    /** What to send back to `from`, an address without its port; null: stay silent, as when sharing is off. */
    fun reply(datagram: ByteArray, from: String): ByteArray? = lend {
        if (!on()) return null
        synchronized(this) { Native.announcementReply(it, datagram, from.substringBefore('%')) }
    }

    override fun free(handle: Long) = Native.announcementFree(handle)
}

private const val MINUTE_MILLIS = 60_000L
private const val DAY_MILLIS = 86_400_000L

// Of LANTERN_ERROR_INTEGRITY and LANTERN_ERROR_UNSUPPORTED: a card that is not this
// device's, or a server that has none to give
private val LanternException.refusesCard: Boolean
    get() = status == -5 || status == -8 || (httpStatus in 400..499 && httpStatus != 408 && httpStatus != 429)

/** The app as the JNI side calls it: nothing is thrown through C, `Sharing` throws it once the call returned. */
internal class SharingBox(private val files: HeldFiles, val client: Client, private val keep: (String) -> Unit) {
    private var filesThrew: Throwable? = null

    @Volatile
    private var keepThrew: Throwable? = null

    fun sizeOf(sha256: String): Long = size { files.sizeOf(sha256) }

    fun indexSizeOf(sha256: String): Long = size { files.indexSizeOf(sha256) }

    /** One that fails leaves the answer as it is: the server is away. */
    fun askWithdrawn(answer: Long) {
        try {
            synchronized(client) { Native.clientAskWithdrawn(client.open(), answer) }
        } catch (_: Exception) {
        }
    }

    fun keep(state: ByteArray) = save(state)

    /** An empty one: a newer version of the app kept its own, which stays. */
    @Synchronized
    fun save(state: ByteArray) {
        if (state.isEmpty()) return
        try {
            keep(state.decodeToString())
        } catch (failure: Throwable) {
            keepThrew = failure
        }
    }

    fun rethrow() = keepThrew?.let {
        keepThrew = null
        throw it
    }

    /** In the gate's lock, as the two that ask the app. */
    fun rethrowFiles() = filesThrew?.let {
        filesThrew = null
        throw it
    }

    private inline fun size(ask: () -> Long?): Long = try {
        ask() ?: -1L
    } catch (failure: Throwable) {
        filesThrew = failure
        -1L
    }
}
