// A sketch of Lantern for Kotlin (Android), over the C API through JNI
// (../c/lantern_jni.c): an example, not a package. It shows the shape a
// binding takes: the app's HTTP stack (OkHttp, HttpURLConnection) as the
// transport, a client that is closed, errors as exceptions. The rest of the
// API follows the same pattern, one native function per C call: the
// handshake with the server's icon, a page of apps with the console each is
// for, the account and the messages are written, and the CI compiles the file
// and runs its tests (c/bindings/kotlin/src/test) against the library.
package dev.boreale.lantern

/** What the server answered: its status, its header lines as name, value, name, value…, its body. */
class HttpResponse(val status: Int, val headers: Array<String>, val body: ByteArray)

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
class LanternException(val status: Int, val httpStatus: Int, val code: String, message: String) : Exception(message)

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
 * A message with the administrators (SPEC.md 5.9): `from` is "account" or
 * "server", and `read` is null for the account's own. Show `body` and `author`
 * as plain text, and open no address they hold unless the user asks.
 */
data class Message(
    val id: String,
    val from: String,
    val author: String,
    val body: String,
    val created: String,
    val announcement: Boolean,
    val read: Boolean?,
)

/** A page of messages, the newest first; `next` is the next call's cursor, "" on the last page. */
data class MessagesPage(val items: List<Message>, val unread: Long, val next: String)

/** A lantern_client: one thread at a time; close it when done. */
class Client(origin: String, userAgent: String, platform: String?, transport: Transport) : AutoCloseable {
    private var handle: Long = Native.clientCreate(origin, userAgent, platform, transport)

    /** GET /.well-known/lantern; null for a handshake of a newer schema (SPEC.md 3.2). */
    fun handshake(): Server? {
        check(handle != 0L) { "closed" }
        val fields = Native.clientHandshake(handle) ?: return null
        return Server(fields[0], fields[1], fields[2])
    }

    /** GET /apps (SPEC.md 6.2): one page, after handshake(); null for a document of a newer schema. */
    fun apps(query: AppsQuery = AppsQuery()): AppsPage? {
        check(handle != 0L) { "closed" }
        val fields = Native.clientApps(
            handle, query.platform, query.type, query.titleId, query.q, query.sort, query.pageSize, query.cursor,
            query.console,
        ) ?: return null
        val items = (1 until fields.size step 5).map {
            App(
                fields[it], fields[it + 1], fields[it + 2], fields[it + 3].toLong(),
                ConsoleCheck.entries.getOrElse(fields[it + 4].toInt()) { ConsoleCheck.UNSAID },
            )
        }
        return AppsPage(items, fields[0])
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

    /** The account of the token (SPEC.md 5.8); null for a document of a newer schema. */
    fun account(): Account? {
        check(handle != 0L) { "closed" }
        val fields = Native.clientAccount(handle)?.map { it.decodeToString() } ?: return null
        return Account(fields[0], fields[1], fields[2], fields[3].toLongOrNull(), fields.drop(4))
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
        val fields = Native.clientMessages(handle, cursor)?.map { it.decodeToString() } ?: return null
        val items = fields.drop(2).chunked(MESSAGE_FIELDS).map(::message)
        return MessagesPage(items, fields[1].toLong(), fields[0])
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
        val fields = Native.clientSendMessage(handle, clientId, body.encodeToByteArray(), replyTo) ?: return null
        return message(fields.map { it.decodeToString() })
    }

    /** Marks as read the message `upTo` and all before it, on every device of the account. */
    fun markMessagesRead(upTo: String) {
        check(handle != 0L) { "closed" }
        Native.clientMarkMessagesRead(handle, upTo)
    }

    private fun message(fields: List<String>) = Message(
        id = fields[0], from = fields[1], author = fields[2], body = fields[3], created = fields[4],
        announcement = fields[5] == "true", read = fields[6].toBooleanStrictOrNull(),
    )

    override fun close() {
        if (handle != 0L) {
            Native.clientFree(handle)
            handle = 0L
        }
    }

    private companion object {
        /** The strings of a message, as lantern_jni.c flattens it (MESSAGE_FIELDS there). */
        const val MESSAGE_FIELDS = 7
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
}

internal object Native {
    init {
        System.loadLibrary("lantern_jni")
    }

    external fun version(): Int
    external fun shortForm(sha256: ByteArray): String
    external fun clientCreate(origin: String, userAgent: String, platform: String?, transport: Transport): Long
    external fun clientHandshake(handle: Long): Array<String>?
    external fun clientApps(
        handle: Long, platform: String?, type: String?, titleId: String?, q: String?, sort: String?,
        pageSize: Int, cursor: String?, console: String?,
    ): Array<String>?
    external fun clientServerIcon(handle: Long): ByteArray?
    external fun clientSetToken(handle: Long, token: String)

    // UTF-8 as bytes: a JNI string is modified UTF-8, which has no emoji
    external fun clientAccount(handle: Long): Array<ByteArray>?
    external fun clientSignOut(handle: Long): Boolean
    external fun clientMessages(handle: Long, cursor: String?): Array<ByteArray>?
    external fun clientNewClientId(handle: Long): String
    external fun clientSendMessage(handle: Long, clientId: String, body: ByteArray, replyTo: String?): Array<ByteArray>?
    external fun clientMarkMessagesRead(handle: Long, upTo: String)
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
