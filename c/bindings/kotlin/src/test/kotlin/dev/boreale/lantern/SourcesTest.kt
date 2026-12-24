// A file read from the mirrors its grant names (SPEC.md 19.7): a server that
// signs its grants, and mirrors that serve, lie, stop or show another key.
package dev.boreale.lantern

import java.io.IOException
import java.io.InputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.time.Instant
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val CHUNK = 65536
private const val UID = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"

/** The certificate the mirrors show: one of the JDK's, for its key alone. */
private val certificate = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).run {
    init(null as KeyStore?)
    trustManagers.filterIsInstance<X509TrustManager>().first().acceptedIssuers.first()
}
private val spki = sha256(certificate.publicKey.encoded)

private class Memory : DownloadSink {
    val out = java.io.ByteArrayOutputStream()
    var restarts = 0

    override fun write(bytes: ByteArray) = out.write(bytes)

    override fun restart() {
        out.reset()
        ++restarts
    }
}

/** The file's bytes, wrong or cut at a place. */
private class Bytes(private val bytes: ByteArray, private val cutAt: Int = Int.MAX_VALUE) : InputStream() {
    var closed = false
    private var at = 0

    override fun read(): Int = throw UnsupportedOperationException()

    override fun read(into: ByteArray): Int {
        if (at >= cutAt) throw IOException("cut")
        if (at == bytes.size) return -1
        val size = minOf(into.size, bytes.size - at, cutAt - at)
        bytes.copyInto(into, 0, at, at + size)
        at += size
        return size
    }

    override fun close() {
        closed = true
    }
}

private class Fleet(private vararg val mirrors: String) : MirrorTransport {
    val file = ByteArray(5 * CHUNK + 1234) { (it * 31 + it / 251).toByte() }
    val sha256 = sha256(file)
    private val index = file.toList().chunked(CHUNK).joinToString(
        ",", """{"chunker":{"alg":"lantern-fixed-1","size":$CHUNK},"chunks":[""",
        """],"schema":1,"sha256":"$sha256","size":${file.size}}""",
    ) { """[${it.size},"${sha256(it.toByteArray())}"]""" }.toByteArray()
    private val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    /** Who was asked for bytes, and from which. */
    val asked: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())
    val requests = mutableListOf<MirrorRequest>()
    val streams = mutableListOf<Bytes>()
    var answers: (host: String, first: Int, bytes: ByteArray) -> HttpResponse = { _, first, bytes -> part(first, bytes) }

    fun part(first: Int, bytes: ByteArray, cutAt: Int = Int.MAX_VALUE): HttpResponse {
        val lines = arrayOf("Content-Range", "bytes $first-${first + bytes.size - 1}/${file.size}")
        val stream = Bytes(bytes, cutAt)
        synchronized(streams) { streams += stream }
        return HttpResponse(206, lines, ByteArray(0), stream)
    }

    private fun range(headers: Array<String>): IntRange {
        val line = headers.toList().chunked(2).firstOrNull { it[0] == "Range" } ?: return file.indices
        val (first, last) = line[1].removePrefix("bytes=").split("-")
        return first.toInt()..(last.toIntOrNull() ?: file.lastIndex)
    }

    override fun send(request: MirrorRequest): HttpResponse {
        synchronized(requests) { requests += request }
        val names = request.headers.toList().chunked(2).map { it[0] }.toSet()
        assertEquals(setOf("Lantern-Grant", "Range", "User-Agent"), names)
        if (request.pinned && !request.accepts(certificate.encoded)) throw IOException("another key")
        val host = request.url.removePrefix("https://").substringBefore('/')
        val range = range(request.headers)
        asked += "$host ${range.first}"
        return answers(host, range.first, file.sliceArray(range))
    }

    val server = ScriptedServer(::hello) { asked ->
        when {
            asked.path.startsWith("/chunks/") -> HttpResponse(200, json.toTypedArray(), index)
            asked.path.startsWith("/grants/") -> answer(grant())
            asked.path == "/files/f_frost" -> {
                val range = range(asked.headers.flatMap { listOf(it.key, it.value) }.toTypedArray())
                this.asked += "shelf ${range.first}"
                if (range == file.indices && "Range" !in asked.headers) {
                    HttpResponse(200, emptyArray(), file)
                } else {
                    part(range.first, file.sliceArray(range))
                }
            }
            else -> refuse(404, "not_found")
        }
    }

    private fun hello(document: String): String {
        // The last 32 bytes of the key's SubjectPublicKeyInfo
        val key = Base64.getEncoder().encodeToString(keys.public.encoded.takeLast(32).toByteArray())
        return """{"schema":1,"uid":"$UID","name":"Fleet shelf","base":"/api/lantern","versions":[1],
            "platforms":["switch"],"account":{"state":"active","scopes":["library"],"bound":false},
            "features":{"library":1,"peers":1,"deltas":1},"auth":{"bearer_only":true,"skew":300},
            "peers":{"key":"$key","grant_lifetime":600},"limits":{"page_size":500}}"""
            .also { check(document.isNotEmpty()) }
    }

    private fun grant(): String {
        val end = Instant.now().epochSecond + 600
        val payload = """{"exp":$end,"purpose":"lantern-grant-1","sha256":"$sha256","size":${file.size},"uid":"$UID"}"""
        val signature = Signature.getInstance("Ed25519").run {
            initSign(keys.private)
            update(payload.toByteArray())
            sign()
        }
        val text = Base64.getUrlEncoder().withoutPadding().run {
            encodeToString(payload.toByteArray()) + "." + encodeToString(signature)
        }
        val sources = mirrors.joinToString(",") {
            val spki = it.substringAfter(' ', "")
            """{"url":"https://${it.substringBefore(' ')}/blobs/sha256/$sha256"""" +
                (if (spki.isEmpty()) "}" else ""","spki":"$spki"}""")
        }
        return """{"schema":1,"sha256":"$sha256","size":${file.size},"grant":"$text",
            "expires":"${Instant.ofEpochSecond(end)}","sources":[$sources]}"""
    }

    val app = AppFile(
        "/api/lantern/v1/files/f_frost", file.size.toLong(), sha256,
        AppChunks("/api/lantern/v1/chunks/sha256/$sha256", index.size.toLong(), sha256(index)),
    )

    /** Signed in, after the handshake. */
    fun client(mirrors: MirrorTransport? = this, pace: PaceWatch? = null): Client =
        Client("https://shelf.example.org", "LanternKotlin/0.7", "switch", server, mirrors, pace).also {
            it.handshake()
            it.setToken(TOKEN)
        }

    /** The whole file, checked, and who was asked for it. */
    fun downloads(mirrors: MirrorTransport? = this, memory: SourceMemory = SourceMemory()): List<String> {
        asked.clear()
        val sink = Memory()
        client(mirrors).use { client -> client.openFile(app, memory).use { client.download(it, sink) } }
        assertContentEquals(file, sink.out.toByteArray())
        return asked.toList()
    }
}

class SourcesTest {
    @Test
    fun anAppSaysWhereItsFileIs() {
        val page = ScriptedServer { answer(String(example("apps.json"))) }.client { assertNotNull(it.apps()) }
        val file = assertNotNull(page.items.first { it.file?.chunks != null }.file)
        assertTrue(file.url.isNotEmpty() && file.size > 0)
        assertEquals(64, file.sha256.length)
        assertEquals(64, file.chunks?.sha256?.length)
        assertTrue(page.items.any { app -> app.file?.mirrors.orEmpty().any { it.startsWith("https://") } })
    }

    @Test
    fun aFileComesFromTheMirrorsThenTheServer() {
        val fleet = Fleet("north.example.org", "south.example.org")
        assertEquals(listOf("north.example.org 0"), fleet.downloads())
        assertFalse(fleet.requests.single().pinned)
        assertTrue(fleet.requests.single().patienceMillis > 0)
        assertTrue(fleet.streams.all { it.closed })
        // An app that gives no MirrorTransport
        assertEquals(listOf("shelf 0"), fleet.downloads(mirrors = null))
    }

    @Test
    fun aMirrorThatLiesOrStopsCostsNoError() {
        val fleet = Fleet("north.example.org", "south.example.org")
        fleet.answers = { host, first, bytes ->
            if (host.startsWith("north")) bytes[CHUNK + 5] = (bytes[CHUNK + 5] + 1).toByte()
            fleet.part(first, bytes, if (host.startsWith("south")) CHUNK + 5 else Int.MAX_VALUE)
        }
        SourceMemory().use { memory ->
            assertEquals(
                listOf("north.example.org 0", "south.example.org $CHUNK", "shelf ${2 * CHUNK}"),
                fleet.downloads(memory = memory),
            )
            assertTrue(fleet.streams.all { it.closed })
            // The one that lied is not asked again, whatever the file
            assertEquals("south.example.org 0", fleet.downloads(memory = memory).first())
        }
    }

    @Test
    fun aPinnedMirrorShowsItsKey() {
        val fleet = Fleet("north.example.org ${"4".repeat(64)}", "south.example.org $spki")
        assertEquals(listOf("south.example.org 0"), fleet.downloads())
        val refused = fleet.requests.first()
        assertTrue(fleet.requests.all { it.pinned })
        assertTrue(refused.url.startsWith("https://north.example.org/"))
        // Its question went with the connection
        assertFailsWith<IllegalStateException> { refused.accepts(certificate.encoded) }
    }

    @Test
    fun anInstallerReadsItsChunksFromSeveralThreads() {
        val fleet = Fleet("north.example.org")
        val memory = SourceMemory()
        val file = fleet.client().use { it.openFile(fleet.app, memory) }
        memory.close() // the file still holds it
        file.use {
            assertEquals(6, file.chunkCount)
            assertEquals(1, file.sourcesLeft)
            assertEquals(2 until 4, file.chunksOf(2L * CHUNK + 5..3L * CHUNK))
            assertNull(file.chunksOf(0L..fleet.file.size.toLong()))
            assertEquals(3L * CHUNK, file.offsetOf(3))
            val halves = listOf(0..2, 3..5).map { chunks ->
                val sink = Memory()
                sink to thread { fleet.client().use { it.readChunks(file, chunks, sink) } }
            }
            halves.forEach { it.second.join() }
            assertContentEquals(fleet.file, halves[0].first.out.toByteArray() + halves[1].first.out.toByteArray())
            assertEquals(fleet.file.size.toLong(), file.fromMirrors)
            assertEquals(0L, file.fromServer)
        }
        assertFailsWith<IllegalStateException> { file.chunkCount }
    }

    @Test
    fun aDownloadStopsAndGoesOn() {
        val fleet = Fleet("north.example.org")
        class Full : Exception("no room left")
        fleet.client().use { client ->
            SourceMemory().use { memory ->
                val kept = Memory()
                val half = object : DownloadSink {
                    override fun write(bytes: ByteArray) {
                        if (kept.out.size() + bytes.size > 3 * CHUNK) throw Full()
                        kept.write(bytes)
                    }

                    override fun restart() = kept.restart()
                }
                val state = client.openFile(fleet.app, memory).use { file ->
                    assertFailsWith<Full> { client.download(file, half) }
                    assertEquals(kept.out.size().toLong(), file.received)
                    assertNotNull(file.saveState())
                }
                assertTrue(kept.out.size() > 0)
                client.openFile(fleet.app, memory, state).use { file ->
                    file.cancel()
                    assertFailsWith<LanternException> { client.download(file, kept) }
                }
                fleet.asked.clear()
                client.openFile(fleet.app, memory, state).use { file ->
                    val from = file.received
                    client.download(file, kept)
                    assertEquals(listOf("north.example.org $from"), fleet.asked.toList())
                }
                assertContentEquals(fleet.file, kept.out.toByteArray())
                assertEquals(0, kept.restarts)
            }
        }
    }

    /** L-6.7-6: a mirror knows no account. */
    @Test
    fun aMirrorSaysItsPace() {
        val fleet = Fleet("north.example.org")
        fleet.answers = { _, first, bytes ->
            val answer = fleet.part(first, bytes)
            HttpResponse(206, answer.headers + arrayOf("Lantern-Pace", "limited;on=account;for=60"), answer.body, answer.stream)
        }
        val said = mutableListOf<PaceHeard>()
        fleet.client(pace = { said += it }).use { client ->
            SourceMemory().use { memory -> client.openFile(fleet.app, memory).use { client.download(it, Memory()) } }
        }
        assertEquals(
            listOf(PaceHeard(fleet.sha256, BytesFrom.MIRROR, Pace(PaceWord.LIMITED, null, 60), 0)), said.toList(),
        )
    }

    @Test
    fun aFileThatIsNotOneIsRefused() {
        val fleet = Fleet()
        fleet.client().use { client ->
            SourceMemory().use { memory ->
                assertFailsWith<LanternException> { client.openFile(fleet.app.copy(sha256 = "3f9a"), memory) }
                assertFailsWith<LanternException> { client.openFile(fleet.app, memory, "[".toByteArray()) }
            }
        }
    }
}
