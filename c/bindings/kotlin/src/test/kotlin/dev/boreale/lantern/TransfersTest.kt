// What slows a download (SPEC.md 5.10, 6.7): a server that says so, or that
// asks to come back later, and what telemetry tells of it.
package dev.boreale.lantern

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private val frost = "the bytes of Frostline Tales".toByteArray()

private val measured = MeasuredDownload(
    bytes = 900_000_000, lastedMillis = 100_000,
    spentMillis = mapOf(SlowCause.STORAGE to 75_000L, SlowCause.NETWORK to 10_000L),
    week = "2026-W52", link = TransferLink.WIFI, storage = TransferStorage.CARD, bars = 2,
)

/** What the server answers to a document. */
private const val ENTRY =
    """{"schema":1,"platform":"switch","console":"Q7rT2mXv9KpLw4ZsB1nYcE","homebrew":"org.example.shelf","received":"2026-12-23T10:00:00Z","size":300,"device":"Living room Switch","device_id":"d_4kP9","uses":["view"],"sections":["transfers"],"refused":[],"stopped":[]}"""

private const val PLACE =
    """{"schema":1,"state":"waiting","position":4,"wait":380,"retry":1,"keep":120,"passes":2}"""

private const val CLOSED =
    """{"active":true,"text":"The shelf moves to a larger disk 📚","end":"2027-01-01T00:00:00Z","retry":1,"open":["events","account"]}"""

/** Hears, and lets the time pass until `most` milliseconds of a wait. */
private class Watch(private val most: Long = Long.MAX_VALUE) : PaceWatch {
    val said = mutableListOf<PaceHeard>()
    var waited = 0L

    override fun heard(said: PaceHeard) {
        this.said += said
    }

    override fun pause(millis: Long): Boolean {
        assertTrue(millis in 1..200)
        waited += millis
        return waited < most && super.pause(millis)
    }

    val maintenances = mutableListOf<Maintenance>()
    var waitsForItsEnd = true

    override fun maintenance(said: Maintenance): Boolean {
        maintenances += said
        return waitsForItsEnd
    }

    val places = mutableListOf<QueuePlace>()
    var waitsForItsTurn = true

    override fun queued(place: QueuePlace): Boolean {
        places += place
        return waitsForItsTurn
    }
}

class TransfersTest {
    private val app = AppFile("/api/lantern/v1/files/f_frost", frost.size.toLong(), sha256(frost))

    /** Says later once, for `seconds`, then gives the file and says that it limits this account. */
    private fun server(seconds: Int): ScriptedServer {
        var refused = false
        return ScriptedServer { asked ->
            when {
                asked.path != "/files/f_frost" -> refuse(404, "not_found")
                !refused -> refuse(429, "rate_limited").let {
                    refused = true
                    HttpResponse(429, it.headers + arrayOf("Retry-After", "$seconds", "Lantern-Pace", "busy"), it.body)
                }
                else -> HttpResponse(200, arrayOf("Lantern-Pace", "limited;on=account;for=12600"), frost)
            }
        }
    }

    private fun Client.take(sink: DownloadSink) =
        SourceMemory().use { memory -> openFile(app, memory).use { download(it, sink) } }

    private class Kept : DownloadSink {
        var bytes = ByteArray(0)

        override fun write(bytes: ByteArray) {
            this.bytes += bytes
        }

        override fun restart() {
            bytes = ByteArray(0)
        }
    }

    @Test
    fun aServerThatSaysLaterIsWaitedFor() {
        val watch = Watch()
        val sink = Kept()
        server(1).client(watch) { it.take(sink) }
        assertContentEquals(frost, sink.bytes)
        assertTrue(watch.waited >= 900, "${watch.waited}")
        val first = watch.said.first()
        assertEquals(BytesFrom.SERVER, first.from)
        assertEquals(Pace(PaceWord.BUSY), first.pace)
        assertTrue(first.waitMillis > 0)
        assertEquals(
            PaceHeard(app.sha256, BytesFrom.SERVER, Pace(PaceWord.LIMITED, PaceOn.ACCOUNT, 12600), 0), watch.said.last(),
        )
    }

    @Test
    fun aWaitIsGivenUp() {
        val watch = Watch(most = 300)
        server(60).client(watch) { client -> assertFailsWith<LanternException> { client.take(Kept()) } }
        assertTrue(watch.waited in 300..500)
        // Longer than the app allows, or with nobody to cancel it: at once
        val impatient = Watch()
        server(60).client(impatient, longestWaitSeconds = 5) { client ->
            assertFailsWith<LanternException> { client.take(Kept()) }
        }
        assertEquals(0, impatient.waited)
        server(60).client { client -> assertFailsWith<LanternException> { client.take(Kept()) } }
    }

    /** Closed once the file is asked for, and open again a second later. */
    private fun closed(): ScriptedServer {
        var begun = 0L
        fun over() = begun != 0L && System.nanoTime() - begun > 900_000_000

        // The specification's has one planned
        fun hello(planned: String) = planned.replace(
            Regex(""""maintenance": \{[^}]*\},"""), if (begun == 0L || over()) "" else "\"maintenance\":$CLOSED,",
        )
        return ScriptedServer(::hello) {
            when {
                it.path != "/files/f_frost" -> refuse(404, "not_found")
                over() -> HttpResponse(200, emptyArray(), frost)
                else -> {
                    if (begun == 0L) begun = System.nanoTime()
                    HttpResponse(
                        503, refuse(503, "maintenance").headers + arrayOf("Retry-After", "1"),
                        """{"schema":1,"title":"No","status":503,"code":"maintenance","maintenance":$CLOSED}""".toByteArray(),
                    )
                }
            }
        }
    }

    @Test
    fun aMaintenanceIsWaitedForWhenTheAppSaysSo() {
        val watch = Watch()
        val sink = Kept()
        closed().client(watch, longestWaitSeconds = 1) { client ->
            assertNull(client.maintenance())
            assertNull(client.handshakeDueMillis())
            client.take(sink)
            assertNull(client.maintenance())
        }
        assertContentEquals(frost, sink.bytes)
        val said = watch.maintenances.first()
        assertTrue(said.active)
        assertEquals("The shelf moves to a larger disk 📚", said.text)
        assertEquals("2027-01-01T00:00:00Z", said.end)
        assertEquals("", said.start)
        assertEquals(listOf("events", "account"), said.open)
        assertEquals(1L, said.retrySeconds)
        assertTrue(watch.waited >= 900, "${watch.waited}")
    }

    @Test
    fun aMaintenanceIsAnErrorOtherwise() {
        val watch = Watch().apply { waitsForItsEnd = false }
        val server = closed()
        server.client(watch) { client ->
            repeat(2) {
                assertEquals("maintenance", assertFailsWith<LanternException> { client.take(Kept()) }.code)
            }
            assertEquals(1, server.asked.count { it.path == "/files/f_frost" }) // it is not asked again before it is time
            assertEquals(client.maintenance(), watch.maintenances.first())
            assertTrue(assertNotNull(client.handshakeDueMillis()) in 0..1000)
        }
        assertEquals(0, watch.waited)
    }

    /** Its files wait for a second in the line of who says that it can. */
    private fun full(): ScriptedServer {
        var begun = 0L
        fun turn() = begun != 0L && System.nanoTime() - begun > 900_000_000
        return ScriptedServer {
            when {
                it.path == "/queue" && it.method == "DELETE" -> HttpResponse(204, emptyArray(), ByteArray(0))
                it.path == "/queue" -> answer(if (turn()) """{"schema":1,"state":"turn"}""" else PLACE)
                it.path == "/queue/pass" -> refuse(409, "conflict")
                it.path != "/files/f_frost" -> refuse(404, "not_found")
                "Lantern-Queue" !in it.headers -> HttpResponse(200, arrayOf("Lantern-Pace", "busy"), frost)
                turn() -> HttpResponse(200, emptyArray(), frost)
                else -> {
                    if (begun == 0L) begun = System.nanoTime()
                    HttpResponse(
                        503, refuse(503, "queued").headers + arrayOf("Retry-After", "1"),
                        """{"schema":1,"title":"Wait","status":503,"code":"queued","queue":$PLACE}""".toByteArray(),
                    )
                }
            }
        }
    }

    @Test
    fun aFileWaitsForItsTurn() {
        val watch = Watch()
        val sink = Kept()
        ServerLine().use { line -> full().client(watch, longestWaitSeconds = 1, line = line) { it.take(sink) } }
        assertContentEquals(frost, sink.bytes)
        assertEquals(QueuePlace("waiting", position = 4, waitSeconds = 380, passes = 2), watch.places.first())
        assertTrue(watch.waited >= 800, "${watch.waited}")
    }

    @Test
    fun aFileThatNoLongerWaitsGivesItsPlaceBack() {
        val watch = Watch().apply { waitsForItsTurn = false }
        val server = full()
        ServerLine().use { line ->
            server.client(watch, line = line) { client ->
                assertEquals("queued", assertFailsWith<LanternException> { client.take(Kept()) }.code)
            }
        }
        assertEquals(1, server.asked.count { it.method == "DELETE" })
        assertEquals(0, watch.waited)
    }

    @Test
    fun withoutALineTheFileComesSlowly() {
        val watch = Watch()
        val sink = Kept()
        full().client(watch) { client ->
            client.take(sink)
            assertEquals("waiting", client.queuePlace()?.state)
            assertEquals("conflict", assertFailsWith<LanternException> { client.useQueuePass() }.code)
            client.leaveQueue()
        }
        assertContentEquals(frost, sink.bytes)
        assertTrue(watch.places.isEmpty())
    }

    @Test
    fun aLineOutlivesItsClients() {
        val line = ServerLine()
        full().client(Watch(), line = line) { client ->
            line.close() // freed once the client is closed
            client.take(Kept())
        }
        assertFailsWith<IllegalStateException> { full().client(Watch(), line = line) { } }
    }

    @Test
    fun whatTheWatchThrowsComesOut() {
        class Gone : Exception("the screen is gone")

        val atTheWait = PaceWatch { throw Gone() }
        server(60).client(atTheWait) { client -> assertFailsWith<Gone> { client.take(Kept()) } }
        val atTheBytes = PaceWatch { if (it.waitMillis == 0L) throw Gone() }
        val sink = Kept()
        server(1).client(atTheBytes) { client ->
            assertFailsWith<Gone> { client.take(sink) }
            assertEquals(0, sink.bytes.size)
            assertFailsWith<Gone> { client.take(sink) } // each time, and the client goes on
        }
    }

    @Test
    fun aDownloadHasACause() {
        assertEquals(SlowCause.STORAGE, measured.slowedBy)
        assertNull(measured.copy(spentMillis = emptyMap()).slowedBy)
        assertTrue(measured.counts)
        assertFalse(measured.copy(lastedMillis = 59_999).counts)
        assertFalse(measured.copy(bytes = 199_999_999).counts)
        assertEquals(SlowCause.NETWORK, SlowCause.of(null))
        assertEquals(
            listOf(SlowCause.LIMITED, SlowCause.BUSY, SlowCause.COLD), PaceWord.entries.map { SlowCause.of(Pace(it)) },
        )
        assertFailsWith<IllegalArgumentException> { measured.copy(bars = 4) }
    }

    @Test
    fun telemetryTellsThemInGroups() {
        val offered = { hello: String ->
            hello.replace("\"telemetry\": 0", "\"telemetry\": 1")
                .replace("\"limits\": {", """"telemetry":{"sections":["transfers"],"uses":["view"]},"limits": {""")
        }
        val server = ScriptedServer(offered) { answer(ENTRY) }
        val kept = listOf(measured, measured.copy(week = "2026-W40"), measured.copy(bytes = 1000), measured.copy(bars = null))
        server.client {
            val agreed = it.answerTelemetry(null, setOf(TelemetrySection.TRANSFERS), setOf(TelemetryUse.VIEW))
            val said = Telemetry("Paper Shelf", "2.7.0", transfers = Transfers("2026-W52", kept))
            assertTrue(it.sendTelemetry(agreed, "Q7rT2mXv9KpLw4ZsB1nYcE", "org.example.shelf", said).done)
            assertFailsWith<LanternException> {
                it.sendTelemetry(
                    agreed, "Q7rT2mXv9KpLw4ZsB1nYcE", "org.example.shelf",
                    said.copy(transfers = Transfers("last week", kept)),
                )
            }
        }
        val sent = server.asked.single().text
        listOf(
            """"first_week":"2026-W49","last_week":"2026-W52"""", """"downloads":2""", """"rate":9000000""",
            """"slowed_by":{"storage":2}""", """"link":"wifi"""", """"storage":"card"""", """"bars":2""",
        ).forEach { assertTrue(it in sent, sent) }
    }
}
