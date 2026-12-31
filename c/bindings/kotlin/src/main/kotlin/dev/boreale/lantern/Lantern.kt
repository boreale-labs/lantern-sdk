// A sketch of Lantern for Kotlin (Android), over the C API through JNI
// (../c/lantern_jni.c): an example, not a package. It shows the shape a
// binding takes: the app's HTTP stack (OkHttp, HttpURLConnection) as the
// transport, a client that is closed, errors as exceptions. The rest of the
// API follows the same pattern, one native function per C call. This file has
// the handshake with the server's icon, a page of apps with the console each is
// for, the account and the messages; Messages.kt what a message holds beyond its
// text, Saves.kt the encrypted saves, Sections.kt the lists of games, Sources.kt
// the downloads, from the server and its mirrors, Offline.kt those that go on
// while the server is away, Sharing.kt a phone that gives its files to consoles then,
// and Telemetry.kt the telemetry. The CI compiles them and runs their tests
// (c/bindings/kotlin/src/test) against the library.
package dev.boreale.lantern

import java.io.InputStream

/**
 * What the server answered: its status, its header lines as name, value, name,
 * value…, its body. A file's bytes are better given as a `stream`, read piece by
 * piece after `body` (empty then) and closed by the library: one that throws is
 * a connection that was cut.
 */
class HttpResponse @JvmOverloads constructor(
    val status: Int,
    val headers: Array<String>,
    val body: ByteArray,
    val stream: InputStream? = null,
)

/**
 * The app's HTTP stack. Called on the thread that called the client, which
 * waits for it: call the client off the main thread. It does TLS (and pins
 * the server's key, SPEC.md 5.3), follows no redirect, adds no header but
 * Host and the body's framing. A connection that failed: throw, and the
 * call fails with LANTERN_ERROR_TRANSPORT.
 */
fun interface Transport {
    fun send(method: String, url: String, headers: Array<String>, body: ByteArray): HttpResponse
}

/** A lantern_error: its status (LANTERN_ERROR_*), the HTTP status and § 12's code when the server sent one. */
class LanternException(val status: Int, val httpStatus: Int, val code: String, message: String) : Exception(message) {
    /**
     * Erase what `Client.permit()` gave, when any call throws this: the token was revoked, or the account frozen.
     * False when the server is only away (L-27.6-2).
     */
    val erasesPermit: Boolean get() = Native.offlineErases(httpStatus, code)
}

/** What the handshake says of the server. */
data class Server(val uid: String, val name: String, val base: String)

/** Whether a package is made for the console that asks (SPEC.md 6.1), in the order of LANTERN_CONSOLE_*. */
enum class ConsoleCheck {
    /** Nothing to say: it names no console, or the app does not know its own. */
    UNSAID,

    /** Made for this console. */
    LISTED,

    /** Made for another one: say so before downloading it, then refuse it or leave the choice to the user. */
    OTHER,
}

/** One app of the library (SPEC.md 6.2); the rest of its fields follow the same pattern. */
data class App(
    val id: String,
    val appId: String,
    val name: String,
    val versionCode: Long,
    val console: ConsoleCheck = ConsoleCheck.UNSAID,
    /** Its file, for `Client.openFile()`. */
    val file: AppFile? = null,
)

/** A page of apps; pass `next` as the next query's cursor, "" on the last page. */
data class AppsPage(val items: List<App>, val next: String)

/**
 * The filters of `apps()`; null leaves one out, a page size of 0 is the server's.
 * `console` is no filter and is not sent: the console the app runs on
 * ("switch1", "switch2"), which `App.console` is checked against.
 */
data class AppsQuery(
    val platform: String? = null,
    val type: String? = null,
    val titleId: String? = null,
    val q: String? = null,
    val sort: String? = null,
    val pageSize: Int = 0,
    val cursor: String? = null,
    val console: String? = null,
)

/** The account this device is of (SPEC.md 5.8); `unread` is null when the server does not count them. */
data class Account(val name: String, val state: String, val device: String, val unread: Long?, val scopes: List<String>)

/**
 * A lantern_client: one thread at a time; close it when done. `mirrors` asks the
 * mirrors that a grant names (SPEC.md 19.7); without it every file comes from the
 * server. `pace` hears what slows a file (Transfers.kt), and lets a download wait
 * for a server that asks to come back later, `longestWaitSeconds` in all without a
 * byte; without it such an answer is thrown at once. With a `line` as well, a
 * file may wait for its turn (ServerLine).
 */
class Client(
    origin: String,
    userAgent: String,
    platform: String?,
    transport: Transport,
    mirrors: MirrorTransport? = null,
    pace: PaceWatch? = null,
    longestWaitSeconds: Int = 600,
    private val line: ServerLine? = null,
) : AutoCloseable {
    init {
        require(longestWaitSeconds > 0) { "a wait lasts a second at least" }
    }

    private var handle: Long = run {
        val held = line?.hold() ?: 0L
        try {
            Native.clientCreate(
                origin, userAgent, platform, transport, mirrors, pace?.let(::PaceBox), longestWaitSeconds, held,
            )
        } catch (e: Throwable) {
            line?.release()
            throw e
        }
    }

    /** The native client, for the functions of the other files. */
    internal fun open(): Long {
        check(handle != 0L) { "closed" }
        return handle
    }

    /** GET /.well-known/lantern; null for a handshake of a newer schema (SPEC.md 3.2). */
    fun handshake(): Server? {
        check(handle != 0L) { "closed" }
        val fields = Native.clientHandshake(handle) ?: return null
        return Server(fields[0], fields[1], fields[2])
    }

    /**
     * The server's maintenance (SPEC.md 4.4), planned or under way, as it last said;
     * null without one. While it is under way the calls it closes throw at once,
     * without asking the server: keep the library on the screen, and say it.
     */
    fun maintenance(): Maintenance? {
        check(handle != 0L) { "closed" }
        return Native.clientMaintenance(handle)?.let { Fields(it).maintenance() }
    }

    /**
     * In how many milliseconds an app that only shows the maintenance calls
     * handshake() again, 0 when it is time; null when nothing asks for it.
     */
    fun handshakeDueMillis(): Long? {
        check(handle != 0L) { "closed" }
        return Native.clientHandshakeDue(handle).takeIf { it >= 0 }
    }

    /**
     * Where this device stands in the line for the server's files (SPEC.md 25), before
     * a download or during one; it takes no place. Null for a state this library does
     * not know.
     */
    fun queuePlace(): QueuePlace? {
        check(handle != 0L) { "closed" }
        return Native.clientQueuePlace(handle, false)?.let { Fields(it).queuePlace() }
    }

    /**
     * Has it go before the others, for one of the account's passes: only when its user
     * just asked for it, for this wait. Throws "conflict" without a place, or a pass left.
     */
    fun useQueuePass(): QueuePlace? {
        check(handle != 0L) { "closed" }
        return Native.clientQueuePlace(handle, true)?.let { Fields(it).queuePlace() }
    }

    /** Gives its place, or its turn, back: its downloads were cancelled, or came from elsewhere. */
    fun leaveQueue() {
        check(handle != 0L) { "closed" }
        Native.clientLeaveQueue(handle)
    }

    /** GET /apps (SPEC.md 6.2): one page, after handshake(); null for a document of a newer schema. */
    fun apps(query: AppsQuery = AppsQuery()): AppsPage? {
        check(handle != 0L) { "closed" }
        val fields = Fields(
            Native.clientApps(
                handle, query.platform, query.type, query.titleId, query.q, query.sort, query.pageSize, query.cursor,
                query.console,
            ) ?: return null,
        )
        val next = fields.text()
        val items = fields.rest {
            App(
                text(), text(), text(), long(),
                ConsoleCheck.entries.getOrElse(int()) { ConsoleCheck.UNSAID },
                appFile(),
            )
        }
        return AppsPage(items, next)
    }

    /**
     * The server's icon, a PNG or a JPEG checked before anything decodes it
     * (SPEC.md 4.2); null when there is none, or a bad one: show your own. It
     * proves nothing of who the server is.
     */
    fun serverIcon(): ByteArray? {
        check(handle != 0L) { "closed" }
        return Native.clientServerIcon(handle)
    }

    /** The token of this device, sent to the server's origin alone. */
    fun setToken(token: String) {
        check(handle != 0L) { "closed" }
        Native.clientSetToken(handle, token)
    }

    /** A token bound to `key`, the one this device paired with: every request that carries it is signed. */
    fun setToken(token: String, key: DeviceKey) {
        check(handle != 0L) { "closed" }
        Native.clientSetBoundToken(handle, token, key.seed)
    }

    /** The account of the token (SPEC.md 5.8); null for a document of a newer schema. */
    fun account(): Account? {
        check(handle != 0L) { "closed" }
        val fields = Fields(Native.clientAccount(handle) ?: return null)
        return Account(fields.text(), fields.text(), fields.text(), fields.longOrNull(), fields.rest { text() })
    }

    /**
     * Signs this device out. The client forgets the token whatever the
     * server answers; false when the server did not confirm: tell the user
     * that the access may still exist there. An app that keeps the token
     * itself erases it too.
     */
    fun signOut(): Boolean {
        check(handle != 0L) { "closed" }
        return Native.clientSignOut(handle)
    }

    /** A page of the conversation with the administrators; null for a document of a newer schema. */
    fun messages(cursor: String? = null): MessagesPage? {
        check(handle != 0L) { "closed" }
        val fields = Fields(Native.clientMessages(handle, cursor) ?: return null)
        return MessagesPage(next = fields.text(), unread = fields.long(), items = fields.list { message() })
    }

    /** What `sendMessage()` sends with a message: draw it once per message, and keep it with the draft. */
    fun newClientId(): String {
        check(handle != 0L) { "closed" }
        return Native.clientNewClientId(handle)
    }

    /**
     * Writes to the administrators. After a cut, call again with the same
     * `clientId`: the server keeps one message. Null when it was sent but the
     * answer is of a newer schema.
     */
    fun sendMessage(clientId: String, body: String, replyTo: String? = null): Message? {
        check(handle != 0L) { "closed" }
        require('\u0000' !in body) { "a message holds no NUL" }
        return Native.clientSendMessage(handle, clientId, body.encodeToByteArray(), replyTo)?.let { Fields(it).message() }
    }

    /** Marks as read the message `upTo` and all before it, on every device of the account. */
    fun markMessagesRead(upTo: String) {
        check(handle != 0L) { "closed" }
        Native.clientMarkMessagesRead(handle, upTo)
    }

    override fun close() {
        if (handle != 0L) {
            Native.clientFree(handle)
            handle = 0L
            line?.release()
        }
    }
}

object Lantern {
    /** lantern_version(): the C API version the library was built with. */
    val version: Int get() = Native.version()

    /** The short fingerprint of a SHA-256 ("3F9A 1C07 B2E4 55D0"), to show next to a pairing code. */
    fun shortForm(sha256: ByteArray): String {
        require(sha256.size == 32) { "a SHA-256 is 32 bytes" }
        return Native.shortForm(sha256)
    }

    /** An id for this console (SPEC.md 5.10): draw one for each server and each account of it, and keep it. */
    fun newConsoleId(): String = Native.newConsoleId()

    /** The ISO 8601 week of a day of the console's own time zone ("2026-W52"), null for a day that is not. */
    fun isoWeek(year: Int, month: Int, day: Int): String? = Native.isoWeek(year, month, day)
}

internal object Native {
    init {
        System.loadLibrary("lantern_jni")
    }

    external fun version(): Int
    external fun shortForm(sha256: ByteArray): String
    external fun clientCreate(
        origin: String, userAgent: String, platform: String?, transport: Transport, mirrors: MirrorTransport?,
        pace: PaceBox?, longestWaitSeconds: Int, line: Long,
    ): Long
    external fun clientHandshake(handle: Long): Array<String>?
    external fun clientMaintenance(handle: Long): ArrayList<ByteArray>?
    external fun clientHandshakeDue(handle: Long): Long
    external fun serverLineCreate(): Long
    external fun serverLineFree(handle: Long)
    external fun clientQueuePlace(handle: Long, pass: Boolean): ArrayList<ByteArray>?
    external fun clientLeaveQueue(handle: Long)
    external fun clientApps(
        handle: Long, platform: String?, type: String?, titleId: String?, q: String?, sort: String?,
        pageSize: Int, cursor: String?, console: String?,
    ): ArrayList<ByteArray>?
    external fun clientServerIcon(handle: Long): ByteArray?
    external fun groupKeyFromSaveKey(saveKey: ByteArray, homebrew: String): ByteArray
    external fun groupSeal(
        key: ByteArray, homebrew: String, keyId: String, deviceId: String, name: String, seq: Long,
        plaintext: ByteArray,
    ): ByteArray
    external fun groupOpen(
        key: ByteArray, homebrew: String, keyId: String, deviceId: String, name: String, seq: Long, sealed: String,
    ): ByteArray
    external fun groupPresence(member: String, every: Int): ByteArray
    external fun groupDocument(member: String, doc: ByteArray?): ByteArray
    external fun groupRead(name: String, plaintext: ByteArray): ArrayList<ByteArray>?
    external fun groupAnswer(status: Int, code: String, tookPart: Boolean, offered: Long): Int
    external fun groupMember(
        confirmed: Array<ByteArray?>, members: Array<ByteArray?>, devices: Array<ByteArray?>, own: String,
        member: String, deviceId: String,
    ): Int
    external fun clientGroupExchange(
        handle: Long, homebrew: String, names: Array<ByteArray?>, seqs: LongArray, sealed: Array<ByteArray>,
        since: String?,
    ): ArrayList<ByteArray>?
    external fun clientGroupErase(handle: Long, homebrew: String, everyDevice: Boolean)
    external fun clientGroupsOpen(handle: Long): Boolean
    external fun clientSetToken(handle: Long, token: String)

    // UTF-8 as bytes: a JNI string is modified UTF-8, which has no emoji
    external fun clientAccount(handle: Long): ArrayList<ByteArray>?
    external fun clientSignOut(handle: Long): Boolean
    external fun clientMessages(handle: Long, cursor: String?): ArrayList<ByteArray>?
    external fun clientNewClientId(handle: Long): String
    external fun clientSendMessage(
        handle: Long, clientId: String, body: ByteArray, replyTo: String?,
    ): ArrayList<ByteArray>?
    external fun clientMarkMessagesRead(handle: Long, upTo: String)
    external fun clientShowMessage(
        handle: Long, id: String, actions: Int, screens: Int, most: Int, opening: Boolean, playing: Boolean,
    ): ArrayList<ByteArray>
    external fun clientMessageImage(handle: Long, id: String): ByteArray?
    external fun clientAnswerMessage(handle: Long, id: String, choice: String)
    external fun clientShareViews(handle: Long, share: Boolean)
    external fun clientSaySeen(handle: Long, ids: Array<ByteArray?>): Boolean
    external fun clientSavesOpen(handle: Long): Boolean
    external fun saveKeyGenerate(): ByteArray
    external fun saveKeyFromPhrase(phrase: String): ByteArray
    external fun saveKeyPhrase(key: ByteArray): String
    external fun saveKeyId(key: ByteArray): String
    external fun saveKeySeal(key: ByteArray, archive: ByteArray): ByteArray
    external fun clientSaves(handle: Long, titleId: String?): ArrayList<ByteArray>?
    external fun clientUploadSave(
        handle: Long, titleId: String, sealed: ByteArray, parents: Array<ByteArray?>?, block: ByteArray?,
    ): ArrayList<ByteArray>?
    external fun saveKeySealBlock(
        key: ByteArray, platform: String, titleId: String, sha256: ByteArray, parents: Array<ByteArray?>?,
        person: String?, name: String?, contentSha256: ByteArray?, copy: String?, copyParents: Array<ByteArray?>?,
    ): String
    external fun clientSaveBlock(handle: Long, id: String, key: ByteArray): ArrayList<ByteArray>?
    external fun newPersonId(): String
    external fun saveContentSha256(paths: Array<ByteArray?>, sizes: LongArray, digests: Array<ByteArray>): ByteArray
    external fun clientConcludeSaves(handle: Long, ids: Array<ByteArray?>, base: String?): ArrayList<ByteArray>
    external fun clientOpenSave(handle: Long, id: String, key: ByteArray): ByteArray
    external fun clientSections(handle: Long): ArrayList<ByteArray>?
    external fun deviceKeyPublic(seed: ByteArray): ByteArray
    external fun clientSetBoundToken(handle: Long, token: String, seed: ByteArray)
    external fun clientPermit(handle: Long, kept: Long, platform: String?): Long
    external fun permitRead(json: ByteArray): Long
    external fun permitWrite(handle: Long): ByteArray
    external fun permitLists(handle: Long, sha256: String, now: Long): Boolean
    external fun permitEnds(handle: Long): Long
    external fun permitFree(handle: Long)
    external fun offlineErases(httpStatus: Int, code: String): Boolean
    external fun permitPeers(handle: Long): Boolean
    external fun spkiOf(certificate: ByteArray): ByteArray
    external fun sharingCreate(
        box: SharingBox, permit: Long, spki: ByteArray, everyone: Boolean, slots: Int, base: String, kept: String?,
    ): Long
    external fun sharingFree(handle: Long)
    external fun sharingSetEnabled(handle: Long, enabled: Boolean)
    external fun sharingFollow(handle: Long): Boolean
    external fun sharingSetCard(handle: Long, card: ByteArray?): ByteArray
    external fun sharingHandle(handle: Long, texts: Array<ByteArray?>, tls: Boolean, on: Boolean): ArrayList<ByteArray>
    external fun sharingRelease(handle: Long)
    external fun clientAskWithdrawn(handle: Long, answer: Long)
    external fun clientShareCard(handle: Long, uid: String, spki: ByteArray): ByteArray
    external fun clientDropCard(handle: Long)
    external fun announcementCreate(
        permit: Long, texts: Array<ByteArray?>, port: Int, slots: Int, spki: ByteArray, txt: ArrayList<ByteArray>,
    ): Long
    external fun announcementFree(handle: Long)
    external fun announcementReply(handle: Long, datagram: ByteArray, from: String): ByteArray?
    external fun checkAccepts(check: Long, certificate: ByteArray): Boolean
    external fun sourceMemoryCreate(): Long
    external fun sourceMemoryFree(handle: Long)
    external fun clientOpenFile(
        handle: Long, memory: Long, places: Array<ByteArray?>, size: Long, chunksSize: Long,
        mirrors: Array<ByteArray?>, resume: ByteArray?,
    ): Long
    external fun clientOpenNearby(
        handle: Long, memory: Long, permit: Long, places: Array<ByteArray?>, size: Long, chunksSize: Long,
        consoles: Array<ByteArray?>, ports: IntArray, resume: ByteArray?,
    ): Long
    external fun fileServerAway(handle: Long): Boolean
    external fun fileFree(handle: Long)
    external fun fileCancel(handle: Long)
    external fun fileChunkCount(handle: Long): Int
    external fun fileOffsetOf(handle: Long, chunk: Int): Long
    external fun fileChunksOf(handle: Long, firstByte: Long, lastByte: Long): IntArray?
    external fun fileSourcesLeft(handle: Long): Int
    external fun fileRead(handle: Long): LongArray
    external fun fileReceived(handle: Long): Long
    external fun fileSaveState(handle: Long): ByteArray?
    external fun clientDownload(handle: Long, file: Long, sink: DownloadSink)
    external fun clientReadChunks(handle: Long, file: Long, first: Int, count: Int, sink: DownloadSink)
    external fun newConsoleId(): String
    external fun isoWeek(year: Int, month: Int, day: Int): String?
    external fun clientPlanTelemetry(handle: Long, agreement: ByteArray?): ArrayList<ByteArray>?
    external fun clientAnswerTelemetry(handle: Long, agreement: ByteArray?, sections: Int, uses: Int): ByteArray
    external fun clientSendTelemetry(
        handle: Long, agreement: ByteArray, console: String, homebrew: String, app: Array<ByteArray?>,
        system: Array<ByteArray?>?, apps: Array<ByteArray?>?, homebrews: Array<ByteArray?>?, play: Array<ByteArray?>?,
        transfers: Array<ByteArray?>?,
    ): ArrayList<ByteArray>
    external fun downloadCounts(bytes: Long, lastedMillis: Long): Boolean
    external fun downloadSlowedBy(lastedMillis: Long, spentMillis: LongArray): Int
    external fun slowCauseOf(word: Int): Int
    external fun clientStopTelemetry(
        handle: Long, agreement: ByteArray, console: String, homebrew: String, section: Int, use: Int,
    ): ArrayList<ByteArray>
    external fun clientFree(handle: Long)
    external fun serverCreate(
        uid: String, name: String, base: String, scheme: String, fields: Array<String>, versionCodes: LongArray,
        files: Array<ByteArray>,
    ): Long
    external fun serverHandle(
        handle: Long, method: String, target: String, headers: Array<String>, body: ByteArray, scheme: String?,
        remote: String?,
    ): HttpResponse
    external fun serverShutdown(handle: Long)
    external fun serverFree(handle: Long)
}
