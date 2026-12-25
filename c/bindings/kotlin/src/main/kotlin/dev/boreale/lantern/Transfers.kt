// What slows a download (SPEC.md 5.10, 6.7): what the server and its mirrors
// say of their own pace, the waits they ask for, and what the app measured, for
// its own advice and for the section `transfers` of telemetry (Telemetry.kt).
package dev.boreale.lantern

enum class PaceWord {
    /** The server holds the bytes back. */
    LIMITED,

    /** Others download too. */
    BUSY,

    /** The file comes from a slower place. */
    COLD,
}

/** Whose limit it is. */
enum class PaceOn { ACCOUNT, DEVICE }

/**
 * What a server says of the bytes it sends. With LIMITED alone: `on`, null for the
 * server's own limit or when it is not said, and in how many seconds it ends.
 */
data class Pace(val word: PaceWord, val on: PaceOn? = null, val endsInSeconds: Long? = null)

/** A download from a PEER is not told in telemetry. */
enum class BytesFrom { SERVER, MIRROR, PEER }

/**
 * What was heard of the file of this SHA-256, in hexadecimal: its bytes begin, and
 * `pace` is null when nothing was said; or, when `waitMillis` is not 0, it asked to
 * come back later, and this is the time left.
 */
data class PaceHeard(val file: String, val from: BytesFrom, val pace: Pace?, val waitMillis: Long)

/**
 * A server's maintenance (SPEC.md 4.4), planned or under way. What it says is empty,
 * or null, when the server does not say it: `start` and `end` as RFC 3339 (`end` is
 * no promise), `text` plain and for people, `open` the families that still answer,
 * and in how many seconds to ask again.
 */
data class Maintenance(
    val active: Boolean,
    val start: String = "",
    val end: String = "",
    val text: String = "",
    val open: List<String> = emptyList(),
    val retrySeconds: Long? = null,
)

internal fun Fields.maintenance() =
    Maintenance(flag(), text(), text(), text(), retrySeconds = longOrNull(), open = rest { text() })

/**
 * Where this device stands in the line for a server's files (SPEC.md 25). `state`:
 * "free", "full" (a file asked now would wait), "waiting" or "turn". `position` and
 * `waitSeconds` are hints, which may grow, and null when the server does not say;
 * `priority` when a pass was used, `passes` how many the account has left.
 */
data class QueuePlace(
    val state: String,
    val position: Long? = null,
    val waitSeconds: Long? = null,
    val priority: Boolean = false,
    val passes: Long? = null,
)

internal fun Fields.queuePlace() = QueuePlace(text(), longOrNull(), longOrNull(), flag(), longOrNull())

/**
 * The line for the files of a server that sends as many as it can. Given to a client
 * with a PaceWatch, it has a file wait for its turn and then begin by itself; without
 * it, the server's files come slowly. One for all the clients of a server and a token:
 * one of them asks for the others, on any thread.
 */
class ServerLine : Shared(Native.serverLineCreate()) {
    override fun free(handle: Long) = Native.serverLineFree(handle)
}

/**
 * Hears what slows the files that a client reads, on the thread that reads them. It
 * is a hint for people: show it only once the app saw for itself that it waits for
 * the network. What a function throws ends the download, and comes out of the call
 * that reads; do not call the client from here.
 */
fun interface PaceWatch {
    /** As the bytes of each request begin, and once a second while a wait goes on. */
    fun heard(said: PaceHeard)

    /**
     * Lets this time pass, 200 ms at most, in a wait that was asked for; false gives
     * the download up. It sleeps: `FileSources.cancel()` ends the wait too.
     */
    fun pause(millis: Long): Boolean {
        Thread.sleep(millis)
        return true
    }

    /**
     * The server is in maintenance and stopped a file: asked then, and each time it
     * still is. True waits for its end, however long, and goes on from where the file
     * stopped; false throws the error (its code is "maintenance").
     */
    fun maintenance(said: Maintenance): Boolean = false

    /**
     * A file waits for its turn, with a ServerLine: asked each time the server says
     * where this device stands. True waits, however long; false gives the place back
     * and throws the error (its code is "queued"): what came is kept.
     */
    fun queued(place: QueuePlace): Boolean = true
}

/** What the JNI side calls. */
internal class PaceBox(private val watch: PaceWatch) {
    @JvmName("heard")
    internal fun heard(file: String, from: Int, word: Int, on: Int, endsIn: Long, wait: Long) {
        val pace = PaceWord.entries.getOrNull(word - 1)?.let {
            Pace(it, PaceOn.entries.getOrNull(on - 1), endsIn.takeIf { seconds -> seconds > 0 })
        }
        watch.heard(PaceHeard(file, BytesFrom.entries[from], pace, wait))
    }

    @JvmName("pause")
    internal fun pause(millis: Long): Boolean = watch.pause(millis)

    @JvmName("maintenance")
    internal fun maintenance(said: ArrayList<ByteArray>): Boolean = watch.maintenance(Fields(said).maintenance())

    @JvmName("queued")
    internal fun queued(place: ArrayList<ByteArray>): Boolean = watch.queued(Fields(place).queuePlace())
}

/** What slowed a download. */
enum class SlowCause {
    /** It waited for bytes, and the server said nothing of itself. */
    NETWORK,
    LIMITED,
    BUSY,
    COLD,

    /** It decrypted, decompressed or checked. */
    PROCESSING,

    /** It wrote. */
    STORAGE,
    ;

    companion object {
        /** What the time spent waiting for bytes counts as, after what was heard last. */
        fun of(pace: Pace?): SlowCause = entries[Native.slowCauseOf(pace?.let { it.word.ordinal + 1 } ?: 0)]
    }
}

/** UNKNOWN too when it changed during the download. */
enum class TransferLink { UNKNOWN, WIFI, WIRED }

/** UNKNOWN too when it changed during the download. */
enum class TransferStorage { UNKNOWN, INTERNAL, CARD }

/** A download that ended, as the app measured it. */
data class MeasuredDownload(
    /** What this server and the mirrors it names gave, never a peer. */
    val bytes: Long,
    /**
     * From its first request to its last byte written, without the pauses, the
     * device's sleep and the waits that the server asked for.
     */
    val lastedMillis: Long,
    /** The part of it that went to each cause. */
    val spentMillis: Map<SlowCause, Long>,
    /** The week it ended (`Lantern.isoWeek()`): keep no more of the day. */
    val week: String,
    val link: TransferLink = TransferLink.UNKNOWN,
    val storage: TransferStorage = TransferStorage.UNKNOWN,
    /** The Wi-Fi's, 0 to 3; null when it is not known. */
    val bars: Int? = null,
) {
    init {
        require(bytes >= 0 && lastedMillis >= 0 && spentMillis.values.all { it >= 0 }) { "a measure is not negative" }
        require(bars == null || bars in 0..3) { "a Wi-Fi has 0 to 3 bars" }
    }

    /** Whether it is long enough to say something, 200 MB and 60 s: keep those, on the device, for four weeks. */
    val counts: Boolean get() = Native.downloadCounts(bytes, lastedMillis)

    /** What took 70 % of the time or more; null when nothing did. */
    val slowedBy: SlowCause? get() = SlowCause.entries.getOrNull(Native.downloadSlowedBy(lastedMillis, spent()))

    internal fun spent() = LongArray(SlowCause.entries.size) { spentMillis[SlowCause.entries[it]] ?: 0L }
}

/**
 * For `Telemetry.transfers`: this week (`Lantern.isoWeek()`), and what the app kept of
 * it and of the three before. The downloads that do not count, or of other weeks, are
 * left out.
 */
data class Transfers(val week: String, val downloads: List<MeasuredDownload>)
