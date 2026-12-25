// A server that signs in advance, then goes away (SPEC.md 27), and a mirror and a
// console that give its files on the permit it signed.
package dev.boreale.lantern

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val CHUNK = 65536
private const val DAY = 86400L
private const val SHELF = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
private const val CONSOLE = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"

/** The certificate the holders show: one of the JDK's, for its key alone. */
internal val shown = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).run {
    init(null as KeyStore?)
    trustManagers.filterIsInstance<X509TrustManager>().first().acceptedIssuers.first()
}
internal val shownKey = sha256(shown.publicKey.encoded)

internal fun url64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal class Attic : MirrorTransport {
    val file = ByteArray(3 * CHUNK + 1234) { (it * 31 + it / 251).toByte() }
    val sha256 = sha256(file)
    val index = file.toList().chunked(CHUNK).joinToString(
        ",", """{"chunker":{"alg":"lantern-fixed-1","size":$CHUNK},"chunks":[""",
        """],"schema":1,"sha256":"$sha256","size":${file.size}}""",
    ) { """[${it.size},"${sha256(it.toByteArray())}"]""" }.toByteArray()
    val app = AppFile(
        "/api/lantern/v1/files/f_attic", file.size.toLong(), sha256,
        AppChunks("/api/lantern/v1/chunks/sha256/$sha256", index.size.toLong(), sha256(index)),
    )
    private val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val device = DeviceKey.generate()
    val now = System.currentTimeMillis() / 1000
    val root = sha256(byteArrayOf(0) + sha256.chunked(2).map { it.toInt(16).toByte() })

    var offers = true
    var refusal: HttpResponse? = null

    /** What the permit's answer says of the mirror's key; null: the authorities decide. */
    var named: String? = null

    /** A transport that shows the certificate to nobody. */
    var forgets = false

    /** The console's card, as its server signed it. */
    var card: String? = null

    /** What the server answers before the rest; null: nothing of its own. */
    var more: (Asked) -> HttpResponse? = { null }

    /** A console of the test's own, in place of the one below. */
    var gives: ((MirrorRequest) -> HttpResponse)? = null

    /** Who was asked for what, "permit" when it was sent one. */
    val asked = mutableListOf<String>()
    val requests = mutableListOf<MirrorRequest>()

    private fun sign(payload: String) = Signature.getInstance("Ed25519").run {
        initSign(keys.private)
        update(payload.toByteArray())
        sign()
    }

    fun signed(payload: String): String = url64(payload.toByteArray()) + "." + url64(sign(payload))

    fun cardFor(key: String) = signed(
        """{"exp":${now + DAY},"iat":$now,"peer":"$CONSOLE","purpose":"lantern-card-1","spki":"$key","uid":"$SHELF"}""",
    )

    fun permitOf(device: DeviceKey, account: String = "a_leas-account", ends: Long = now + 7 * DAY): String {
        val key = Base64.getEncoder().encodeToString(device.publicKey)
        return signed(
            """{"account":"$account","count":1,"exp":$ends,"iat":${ends - 7 * DAY},"key":"$key",""" +
                """"purpose":"lantern-permit-1","root":"$root","uid":"$SHELF"}""",
        )
    }

    /** What was withdrawn, the permits of `keys` above all, as the server signs it. */
    fun withdrawn(vararg keys: String): String {
        val list = keys.joinToString(",") { """["$it",${now + 1}]""" }
        fun text(signature: String) =
            """{"files":[],"iat":$now,"keys":[$list],"purpose":"lantern-withdrawn-1","schema":1,$signature"uid":"$SHELF"}"""
        val signature = Base64.getEncoder().encodeToString(sign(text("")))
        return text(""""signature":"$signature",""")
    }

    private fun permit(): String {
        val text = permitOf(device)
        val spki = named?.let { ""","spki":"$it"""" }.orEmpty()
        return """{"schema":1,"permit":"$text","expires":"2030-01-01T00:00:00Z",
            "files":{"url":"/api/lantern/v1/offline/files/$root"},
            "mirrors":[{"url":"https://north.example.org/lantern"$spki}]}"""
    }

    private fun give(range: String?, bytes: ByteArray): HttpResponse {
        val (first, last) = range?.removePrefix("bytes=")?.split("-") ?: return HttpResponse(200, emptyArray(), bytes)
        val part = first.toInt()..(last.toIntOrNull() ?: bytes.lastIndex)
        return HttpResponse(
            206, arrayOf("Content-Range", "bytes ${part.first}-${part.last}/${bytes.size}"), bytes.sliceArray(part),
        )
    }

    override fun send(request: MirrorRequest): HttpResponse {
        gives?.let { return it(request) }
        requests += request
        assertTrue(request.limitMillis > 0 || request.patienceMillis > 0)
        if (!forgets && !request.accepts(shown.encoded)) throw IOException("another key")
        val (host, path) = request.url.removePrefix("https://").split("/lantern/v1/")
        val lines = request.headers.toList().chunked(2).associate { (name, value) -> name to value }
        if (path.startsWith("offline/cards/")) {
            // Nothing says who asks before the server vouched for this console
            assertTrue("Lantern-Permit" !in lines && "Signature" !in lines)
            asked += "$host card"
            return card?.let { answer("""{"schema":1,"card":"$it"}""") } ?: refuse(404, "not_found")
        }
        val sent = setOf(
            "Lantern-Permit", "Lantern-Proof", "Lantern-Holder", "Signature", "Signature-Input", "User-Agent",
        )
        val got = lines.keys - setOf("Range", "Accept-Encoding")
        if (forgets) {
            assertEquals(setOf("User-Agent"), got)
            return give(lines["Range"], if (path.startsWith("chunks/")) index else file)
        }
        assertEquals(sent, got)
        assertEquals(shownKey, lines["Lantern-Holder"])
        asked += "$host ${path.substringBefore('/')}"
        return give(lines["Range"], if (path.startsWith("chunks/")) index else file)
    }

    val server = ScriptedServer(::hello) { asked ->
        when {
            refusal != null -> refusal!!
            else -> more(asked) ?: usual(asked)
        }
    }

    private fun usual(asked: Asked): HttpResponse =
        when {
            asked.path.startsWith("/offline/files/") -> answer("""{"schema":1,"files":["$sha256"]}""")
            asked.path.startsWith("/offline") -> answer(permit())
            asked.path.startsWith("/chunks/") -> HttpResponse(200, json.toTypedArray(), index)
            asked.path == "/files/f_attic" -> give(asked.headers["Range"], file)
            else -> refuse(404, "not_found")
        }

    private fun hello(document: String): String {
        val key = Base64.getEncoder().encodeToString(keys.public.encoded.takeLast(32).toByteArray())
        val offline = if (offers) ""","offline":1""" else ""
        return """{"schema":1,"uid":"$SHELF","name":"Attic shelf","base":"/api/lantern","versions":[1],
            "platforms":["switch"],"account":{"state":"active","scopes":["library"],"bound":true},
            "features":{"library":1,"peers":1,"deltas":1$offline},"auth":{"bearer_only":true,"skew":300},
            "peers":{"key":"$key","grant_lifetime":600},"offline":{"lifetime":604800,"peers":true},
            "limits":{"page_size":500}}""".also { check(document.isNotEmpty()) }
    }

    /** An app that starts, with its token and its key. */
    fun <T> client(use: (Client) -> T): T =
        Client("https://shelf.example.org", "LanternKotlin/0.7", "switch", server, this).use {
            it.setToken(TOKEN, device)
            use(it)
        }

    fun kept(): KeptPermit = client { assertNotNull(it.permit(null)) }

    /** The file whole, and who gave it. */
    fun downloads(kept: KeptPermit?, vararg consoles: NearbyConsole): List<String> {
        asked.clear()
        requests.clear()
        val sink = Sink()
        client { client ->
            SourceMemory().use { memory ->
                client.openNearby(app, kept, memory, consoles.toList()).use {
                    client.download(it, sink)
                    assertEquals(!server.reachable, it.serverAway)
                    val total = it.fromMirrors + it.fromConsoles + it.fromServer
                    assertEquals(file.size.toLong(), total)
                }
            }
        }
        assertContentEquals(file, sink.out.toByteArray())
        return asked.toList()
    }
}

private class Sink : DownloadSink {
    val out = ByteArrayOutputStream()

    override fun write(bytes: ByteArray) = out.write(bytes)

    override fun restart() = out.reset()
}

class OfflineTest {
    private val console = NearbyConsole("192.168.1.20", 47116, CONSOLE)

    /** L-27.2-2, L-27.6-2 */
    @Test
    fun aPermitIsKeptADay() {
        val attic = Attic()
        attic.kept().use { kept ->
            assertTrue(kept.lists(attic.app))
            assertFalse(kept.lists(attic.app, now = kept.ends))
            assertFalse(kept.lists(attic.app.copy(sha256 = "4".repeat(64))))
            assertFalse(kept.lists(attic.app.copy(sha256 = "3f9a")))
            val json = kept.toJson()
            val back = assertNotNull(KeptPermit.fromJson(json))
            assertContentEquals(json, back.use { it.toJson() })
            assertNull(KeptPermit.fromJson(json.copyOf(json.size - 1)))
            // Nothing is asked again the same day, the server away or not
            attic.client {
                assertNotNull(it.permit(null)).close()
                attic.server.reachable = false
                attic.server.asked.clear()
                assertNotNull(it.permit(kept)).close()
                assertTrue(attic.server.asked.isEmpty())
            }
        }
    }

    /** L-27.6-2 */
    @Test
    fun whatErasesAPermit() {
        val attic = Attic()
        fun erases(refusal: HttpResponse): Boolean {
            attic.refusal = refusal
            return attic.client { client -> assertFailsWith<LanternException> { client.permit(null) }.erasesPermit }
        }
        assertTrue(erases(refuse(401, "unauthorized")))
        assertTrue(erases(refuse(403, "account_frozen")))
        assertFalse(erases(refuse(403, "forbidden")))
        assertFalse(erases(refuse(500, "internal")))
        attic.server.reachable = false
        assertFalse(erases(nothing))
        // A server that gives none, and a token bound to no key, which has none to ask for
        val none = Attic().apply { offers = false }
        assertNull(none.client { it.permit(null) })
        val unbound = assertFailsWith<LanternException> { Attic().server.client { it.permit(null) } }
        assertFalse(unbound.erasesPermit)
    }

    /** L-27.6-1, L-27.6-3 */
    @Test
    fun aMirrorGivesWhileTheServerIsAway() {
        val attic = Attic()
        for (key in listOf(null, shownKey)) {
            attic.named = key
            attic.server.reachable = true
            attic.kept().use { kept ->
                assertEquals(emptyList(), attic.downloads(kept)) // the server is asked first
                attic.server.reachable = false
                assertEquals(setOf("north.example.org chunks", "north.example.org blobs"), attic.downloads(kept).toSet())
                assertTrue(attic.requests.all { it.pinned == (key != null) && it.witnessed == (key == null) })
                // The error is the server's own
                val failed = assertFailsWith<LanternException> { attic.downloads(null) }
                assertTrue("transport threw" in failed.message.orEmpty())
                assertFalse(failed.erasesPermit)
            }
        }
    }

    /** L-27.6-3 */
    @Test
    fun aMirrorThatShowsAnotherKeyIsSentNoPermit() {
        val attic = Attic().apply { named = "4".repeat(64) }
        attic.kept().use { kept ->
            attic.server.reachable = false
            assertFailsWith<LanternException> { attic.downloads(kept) }
            assertTrue(attic.asked.isEmpty())
        }
        // A transport that shows the certificate to nobody gets nothing of it
        val careless = Attic().apply { forgets = true }
        careless.kept().use { kept ->
            careless.server.reachable = false
            assertFailsWith<LanternException> { careless.downloads(kept) }
        }
    }

    /** L-27.5-7, L-27.6-8 */
    @Test
    fun aConsoleGivesOnceItsServerVouchesForIt() {
        val attic = Attic().apply { named = "4".repeat(64) } // the mirror is out of the way
        attic.kept().use { kept ->
            attic.server.reachable = false
            for (card in listOf(null, attic.cardFor("4".repeat(64)))) {
                attic.card = card
                assertFailsWith<LanternException> { attic.downloads(kept, console) }
                assertEquals(setOf("192.168.1.20:47116 card"), attic.asked.toSet())
            }
            attic.card = attic.cardFor(shownKey)
            assertEquals("192.168.1.20:47116 blobs", attic.downloads(kept, console).last())
            // What it announces is not what decides
            assertEquals(
                "192.168.1.20:47116 blobs", attic.downloads(kept, console.copy(spki = "5".repeat(64))).last(),
            )
        }
    }

    @Test
    fun anInstallerReadsItsChunksAndADownloadGoesOn() {
        val attic = Attic()
        val kept = attic.kept()
        attic.server.reachable = false
        attic.client { client ->
            val memory = SourceMemory()
            val file = client.openNearby(attic.app, kept, memory)
            memory.close() // the file still holds both
            kept.close()
            file.use {
                assertEquals(4, file.chunkCount)
                assertEquals(1, file.sourcesLeft)
                assertEquals(1 until 3, file.chunksOf(CHUNK + 5L..2L * CHUNK))
                assertEquals(2L * CHUNK, file.offsetOf(2))
                val sink = Sink()
                client.readChunks(file, 1..2, sink)
                assertContentEquals(attic.file.sliceArray(CHUNK until 3 * CHUNK), sink.out.toByteArray())
                assertEquals(2L * CHUNK, file.fromMirrors)
                assertEquals(0L, file.fromConsoles + file.fromServer)
                val state = assertNotNull(file.saveState())
                file.cancel()
                assertFailsWith<LanternException> { client.download(file, sink) }
                attic.server.reachable = true
                SourceMemory().use { again ->
                    client.openNearby(attic.app, null, again, resume = state).use { client.download(it, Sink()) }
                }
            }
            assertFailsWith<IllegalStateException> { file.serverAway }
        }
    }

    @Test
    fun whatIsNotAKeyNorAConsoleIsRefused() {
        assertFailsWith<IllegalArgumentException> { DeviceKey(ByteArray(31)) }
        assertEquals(32, DeviceKey(ByteArray(32) { 7 }).publicKey.size)
        Attic().run {
            client { client ->
                SourceMemory().use { memory ->
                    assertFailsWith<LanternException> { client.openNearby(app.copy(sha256 = "3f9a"), null, memory) }
                    assertFailsWith<IllegalArgumentException> {
                        client.openNearby(app, null, memory, listOf(console.copy(port = 0)))
                    }
                }
            }
        }
    }
}
