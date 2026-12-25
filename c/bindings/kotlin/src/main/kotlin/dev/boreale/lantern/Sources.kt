// A file from the server and the mirrors its grant names (SPEC.md 19.7), whole
// or by the chunks an installer needs (SPEC.md 22.5). A mirror is trusted for
// nothing: it gets the grant alone, each chunk is checked before the sink sees
// it, and the server is always the last source.
package dev.boreale.lantern

/** The index that a file is checked by as it comes (SPEC.md 22.1), as the document names it. */
data class AppChunks(val url: String, val size: Long, val sha256: String)

/** Where a file is: `App.file`, or the same kept by the app for its queue of downloads. SHA-256s in hexadecimal. */
data class AppFile(
    val url: String,
    val size: Long,
    val sha256: String,
    val chunks: AppChunks? = null,
    /** The public mirrors of the document (SPEC.md 19.2), tried after those the grant names. */
    val mirrors: List<String> = emptyList(),
)

internal fun Fields.appFile(): AppFile? {
    val url = text()
    val size = long()
    val sha256 = text()
    val chunks = AppChunks(text(), long(), text())
    val file = AppFile(url, size, sha256, chunks.takeIf { it.url.isNotEmpty() }, list { text() })
    return file.takeIf { url.isNotEmpty() }
}

/** A GET to a mirror, for `MirrorTransport`. */
class MirrorRequest(
    val url: String,
    /** As `Transport.send()`'s: send these and no other of the server's, no cookie nor token above all. */
    val headers: Array<String>,
    /** Give up once no byte came for this long; 0: your own timeout. */
    val patienceMillis: Int,
    private var check: Long,
) {
    /**
     * How the mirror proves itself. True: its certificate is given to `accepts()`, whatever its name, its dates
     * and its chain. False: the system's certificate authorities and the host's name, as any site.
     */
    val pinned = check != 0L

    /**
     * Whether the certificate (in DER, `X509Certificate.getEncoded()`) is the mirror's, when `pinned`: ask once
     * the TLS handshake is done, on each connection, before anything is sent; close it on false. Only until
     * `send()` returns.
     */
    fun accepts(certificate: ByteArray): Boolean {
        check(check != 0L) { "nothing to ask of this request" }
        return Native.checkAccepts(check, certificate)
    }

    /** Called by the JNI side. */
    @JvmName("ask")
    internal fun ask(transport: MirrorTransport): HttpResponse =
        try {
            transport.send(this)
        } finally {
            check = 0L
        }
}

/**
 * The app's HTTP stack for the mirrors, apart from `Transport`, whose pinned key
 * is the server's own: HTTPS alone, no redirect followed. Give the file as a
 * `HttpResponse.stream`. Throw when the connection failed, or was refused by
 * `MirrorRequest.accepts()`: the next source is asked.
 */
fun interface MirrorTransport {
    fun send(request: MirrorRequest): HttpResponse
}

/**
 * Where a download goes. What a function throws ends the download, and comes out
 * of the call that reads.
 */
interface DownloadSink {
    /** Appends the next bytes. */
    fun write(bytes: ByteArray)

    /** The file comes from its start again: drop what was written. */
    fun restart()
}

/** A native object that several threads use: freed once it is closed and no call is using it. */
abstract class Shared internal constructor(private var handle: Long) : AutoCloseable {
    private var users = 0
    private var closed = false

    internal abstract fun free(handle: Long)

    internal fun hold(): Long = synchronized(this) {
        check(!closed) { "closed" }
        ++users
        handle
    }

    internal fun release() = letGo { --users }

    internal inline fun <T> lend(body: (Long) -> T): T {
        val held = hold()
        try {
            return body(held)
        } finally {
            release()
        }
    }

    override fun close() = letGo { closed = true }

    private fun letGo(change: () -> Unit) {
        val last = synchronized(this) {
            change()
            handle.takeIf { closed && users == 0 }?.also { handle = 0L } ?: 0L
        }
        if (last != 0L) free(last)
    }
}

/**
 * What the app learnt of a server's mirrors, for an hour, told to nobody: which
 * one lied, how fast each was. Keep one per server, for all its files and clients.
 */
class SourceMemory : Shared(Native.sourceMemoryCreate()) {
    override fun free(handle: Long) = Native.sourceMemoryFree(handle)
}

/**
 * One file and where it is read, from `Client.openFile()`. Several clients of the
 * same server, each on its thread, may `readChunks()` of the same one at once;
 * `cancel()` and what it tells may be called from any thread.
 */
class FileSources internal constructor(handle: Long, private val memory: SourceMemory) : Shared(handle) {
    private val downloading = java.util.concurrent.atomic.AtomicBoolean()

    override fun free(handle: Long) {
        Native.fileFree(handle)
        memory.release()
    }

    /** How many chunks the index has; 0 without one: the file is then downloaded whole. */
    val chunkCount: Int get() = lend { Native.fileChunkCount(it) }

    /** How many mirrors may still be tried before the server. */
    val sourcesLeft: Int get() = lend { Native.fileSourcesLeft(it) }

    /** The bytes that came from the mirrors so far. */
    val fromMirrors: Long get() = lend { Native.fileRead(it)[0] }

    /** The bytes that came from the server so far. */
    val fromServer: Long get() = lend { Native.fileRead(it)[1] }

    /** Where a chunk begins in the file. */
    fun offsetOf(chunk: Int): Long {
        require(chunk >= 0) { "chunks are counted from 0" }
        return lend { Native.fileOffsetOf(it, chunk) }
    }

    /** The chunks that hold these bytes of the file; null without an index, or past the file's end. */
    fun chunksOf(bytes: LongRange): IntRange? {
        require(bytes.first >= 0) { "bytes are counted from 0" }
        val (first, count) = lend { Native.fileChunksOf(it, bytes.first, bytes.last) } ?: return null
        return first until first + count
    }

    /** What `Client.download()` wrote so far. Not while it runs: the sink knows then. */
    val received: Long get() = alone { Native.fileReceived(it) }

    /**
     * Where `Client.download()` stopped, to keep beside the partial file and give to `Client.openFile()`; null when
     * a newer version of the app wrote what it was given: leave that one as it is. Not while it runs.
     */
    fun saveState(): ByteArray? = alone { Native.fileSaveState(it) }

    /** Stops the calls that read this file, and those to come: they throw a LanternException. */
    fun cancel() = lend { Native.fileCancel(it) }

    /** With the state of the download, which one call at a time uses. */
    internal fun <T> alone(body: (Long) -> T): T {
        check(downloading.compareAndSet(false, true)) { "a download is running" }
        try {
            return lend(body)
        } finally {
            downloading.set(false)
        }
    }
}

/**
 * Asks where `file` may be read: its index, a grant, the mirrors that the server
 * names. What the server does not give is passed by, and the file then comes from
 * the server alone. `resume` is an earlier `FileSources.saveState()`. Close it
 * when done.
 */
fun Client.openFile(file: AppFile, memory: SourceMemory, resume: ByteArray? = null): FileSources {
    val client = open()
    val held = memory.hold()
    try {
        val handle = Native.clientOpenFile(
            client, held, texts(file.url, file.sha256, file.chunks?.url, file.chunks?.sha256), file.size,
            file.chunks?.size ?: 0L, texts(*file.mirrors.toTypedArray()), resume,
        )
        return FileSources(handle, memory)
    } catch (failure: Throwable) {
        memory.release()
        throw failure
    }
}

/**
 * The file whole into `sink`, from what `file` has received on: from the mirrors,
 * then from the server, which alone may fail. Its SHA-256 is checked. After a cut,
 * call again: it goes on from there.
 */
fun Client.download(file: FileSources, sink: DownloadSink) = file.alone { Native.clientDownload(open(), it, sink) }

/**
 * These chunks of the file, in their order, each checked before `sink` gets it
 * whole: for an installer that reads as it installs. One that read them all still
 * checks the file's SHA-256 before it makes anything final (L-22.5-3).
 */
fun Client.readChunks(file: FileSources, chunks: IntRange, sink: DownloadSink) {
    require(!chunks.isEmpty() && chunks.first >= 0) { "no chunk to read" }
    file.lend { Native.clientReadChunks(open(), it, chunks.first, chunks.last - chunks.first + 1, sink) }
}
