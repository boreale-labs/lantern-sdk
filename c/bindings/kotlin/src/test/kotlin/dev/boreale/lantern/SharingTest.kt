// A phone that gives its files to consoles while the server is away (SPEC.md 27.4,
// 27.5): what it answers to requests signed by hand, then a download over HTTPS.
package dev.boreale.lantern

import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyFactory
import java.security.KeyStore
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val SHELF = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"
private const val CONSOLE = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
private const val HOST = "192.168.1.31:47116"

/** The phone of someone of that shelf, and what it keeps. */
private class Phone(val certificate: X509Certificate = shown) : HeldFiles {
    val attic = Attic()
    private val spki = sha256(certificate.publicKey.encoded)
    val kept = attic.kept()
    var saved: String? = null
    var cannotKeep = false
    var broken = false

    /** What the server answers for the card; null: a good one. */
    var cardRefused: HttpResponse? = null
    var withdrawn = attic.withdrawn()
    private var nonces = 0

    init {
        attic.more = { asked ->
            when {
                asked.path == "/offline/withdrawn" -> answer(withdrawn)
                asked.path != "/offline/card" -> null
                asked.method == "DELETE" -> nothing
                else -> {
                    assertEquals("""{"schema":1,"peer":"$CONSOLE","spki":"$spki"}""", asked.text)
                    cardRefused ?: answer("""{"schema":1,"card":"${attic.cardFor(spki)}","expires":"2030-01-01T00:00:00Z"}""")
                }
            }
        }
    }

    override fun sizeOf(sha256: String): Long? {
        if (broken) throw IOException("no card in the reader")
        return attic.file.size.toLong().takeIf { sha256 == attic.sha256 }
    }

    override fun indexSizeOf(sha256: String): Long? = attic.index.size.toLong().takeIf { sha256 == attic.sha256 }

    fun open(part: SharedPart): ByteArray {
        val from = if (part.index) attic.index else attic.file
        return from.sliceArray(part.offset.toInt() until (part.offset + part.length).toInt())
    }

    /** The app when it starts: `on`, its user had turned sharing on. */
    fun sharing(on: Boolean = true, everyone: Boolean = false, slots: Int = 2): Sharing {
        val client = Client("https://shelf.example.org", "LanternKotlin/0.7", "android", attic.server)
        client.setToken(TOKEN, attic.device)
        return Sharing(kept, CONSOLE, certificate, this, client, state = saved, everyone = everyone, slots = slots) {
            if (cannotKeep) throw IOException("disk full")
            saved = it
        }.also { if (on) assertTrue(it.start()) }
    }

    /** The headers of a console that signs with `signer` (SPEC.md 27.4). */
    fun request(
        permit: String = attic.permitOf(attic.device), signer: DeviceKey = attic.device, holder: String = spki,
        kind: String = "blobs", created: Long = System.currentTimeMillis() / 1000, method: String = "GET",
    ): Array<String> {
        val id = url64(java.security.MessageDigest.getInstance("SHA-256").digest(signer.publicKey))
        val parameters = """("@method" "@target-uri" "lantern-permit" "lantern-proof" "lantern-holder")""" +
            """;created=$created;nonce="${url64(ByteArray(16) { nonces.toByte() })}";keyid="$id";alg="ed25519""""
        ++nonces
        val base = """
            "@method": $method
            "@target-uri": https://$HOST${target(kind)}
            "lantern-permit": $permit
            "lantern-proof": 0;path=::
            "lantern-holder": $holder
            "@signature-params": $parameters
        """.trimIndent()
        val key = KeyFactory.getInstance("Ed25519")
            .generatePrivate(EdECPrivateKeySpec(NamedParameterSpec.ED25519, signer.seed))
        val signature = Signature.getInstance("Ed25519").run {
            initSign(key)
            update(base.toByteArray())
            Base64.getEncoder().encodeToString(sign())
        }
        return arrayOf(
            "host", HOST, "Lantern-Permit", permit, "Lantern-Proof", "0;path=::", "Lantern-Holder", holder,
            "Signature-Input", "lantern=$parameters", "Signature", "lantern=:$signature:",
        )
    }

    fun target(kind: String = "blobs") = "/lantern/v1/$kind/sha256/${attic.sha256}"

    fun ask(sharing: Sharing, headers: Array<String> = request(), kind: String = "blobs", method: String = "GET") =
        sharing.answer(method, target(kind), headers, "192.168.1.40", tls = true)

    fun status(sharing: Sharing, headers: Array<String> = request()): Int = ask(sharing, headers).use { it.status }
}

private fun SharedAnswer.header(name: String) =
    headers.toList().chunked(2).firstOrNull { it[0].equals(name, ignoreCase = true) }?.get(1)

class SharingTest {
    @Test
    fun aFileIsGivenOnAPermit() {
        val phone = Phone()
        phone.sharing().use { sharing ->
            assertTrue(sharing.follow())
            phone.ask(sharing).use {
                assertEquals(200, it.status)
                assertContentEquals(phone.attic.file, phone.open(assertNotNull(it.part)))
                assertEquals(phone.attic.file.size.toString(), it.header("Content-Length"))
                assertNotNull(it.header("Date"))
            }
            phone.ask(sharing, phone.request() + arrayOf("Range", "bytes=100-299")).use {
                assertEquals(206, it.status)
                assertEquals(SharedPart(phone.attic.sha256, index = false, offset = 100, length = 200), it.part)
            }
            phone.ask(sharing, phone.request(kind = "chunks"), "chunks").use {
                assertContentEquals(phone.attic.index, phone.open(assertNotNull(it.part)))
            }
            phone.ask(sharing, phone.request(method = "HEAD"), method = "HEAD").use {
                assertEquals(200, it.status)
                assertNull(it.part)
            }
            sharing.answer("GET", "/lantern/v1/offline/cards/$SHELF", arrayOf("Host", HOST), "192.168.1.40", true).use {
                assertEquals(200, it.status)
                assertTrue("\"card\":\"" in it.body.decodeToString())
            }
            // The card and the list are asked once, not at each call
            phone.attic.server.asked.clear()
            assertTrue(sharing.follow())
            assertTrue(phone.attic.server.asked.isEmpty())
        }
    }

    /** L-27.4-8: the answer is the same whatever the reason */
    @Test
    fun aPermitThatIsNotGoodGetsNothing() {
        val phone = Phone()
        val attic = phone.attic
        val thief = DeviceKey.generate()
        phone.sharing().use { sharing ->
            assertTrue(sharing.follow())
            val used = phone.request()
            assertEquals(200, phone.status(sharing, used))
            val refused = mapOf(
                "already used" to used,
                "stolen" to phone.request(signer = thief),
                "past its end" to phone.request(attic.permitOf(attic.device, ends = attic.now - 1)),
                "of another account" to phone.request(attic.permitOf(attic.device, account = "a_sams-account")),
                "sent on by another holder" to phone.request(holder = "4".repeat(64)),
                "signed long ago" to phone.request(created = attic.now - 3600),
                "none" to arrayOf("Host", HOST),
            )
            val said = refused.map { (why, headers) ->
                phone.ask(sharing, headers).use {
                    assertEquals(403, it.status, why)
                    assertNull(it.part)
                    if (why == "none") null else it.body.decodeToString()
                }
            }
            assertEquals(1, said.filterNotNull().toSet().size)
            // In clear, or from the Internet
            assertEquals(403, sharing.answer("GET", phone.target(), phone.request(), "192.168.1.40", false).use { it.status })
            assertEquals(403, sharing.answer("GET", phone.target(), phone.request(), "203.0.113.4", true).use { it.status })
            assertEquals(200, phone.status(sharing))
        }
        phone.sharing(everyone = true).use { sharing ->
            assertTrue(sharing.follow())
            assertEquals(200, phone.status(sharing, phone.request(attic.permitOf(attic.device, account = "a_sams-account"))))
        }
    }

    @Test
    fun aPermitThatTheServerWithdrewGetsNothing() {
        val phone = Phone()
        val key = java.security.MessageDigest.getInstance("SHA-256").digest(phone.attic.device.publicKey)
        phone.withdrawn = phone.attic.withdrawn(url64(key))
        phone.sharing().use { sharing ->
            assertTrue(sharing.follow())
            assertEquals(403, phone.status(sharing))
        }
    }

    /** L-27.5-5 */
    @Test
    fun nothingIsGivenBeforeItsUserSaysSoNorAfter() {
        val phone = Phone()
        phone.sharing(on = false).use { sharing ->
            assertFalse(sharing.follow())
            assertEquals(403, phone.status(sharing))
            assertTrue(phone.attic.server.asked.none { it.path == "/offline/withdrawn" || it.path == "/offline/card" })

            assertTrue(sharing.start())
            assertTrue(sharing.follow())
            assertEquals(200, phone.status(sharing))
            assertTrue(sharing.stop())
            assertEquals("DELETE /offline/card", phone.attic.server.asked.last().toString())
            assertFalse(sharing.isOn || sharing.follow())
            assertEquals(403, phone.status(sharing))
            assertFalse("card" in assertNotNull(phone.saved))

            // The server away, it stops all the same, and says that nobody confirmed
            assertTrue(sharing.start())
            phone.attic.server.reachable = false
            assertFalse(sharing.stop())
            assertEquals(403, phone.status(sharing))
        }
    }

    /** L-27.4-7, L-27.5-10 */
    @Test
    fun itGoesOnAfterARestartWhileTheServerIsAway() {
        val phone = Phone()
        phone.sharing().use { assertTrue(it.follow()) }
        phone.attic.server.reachable = false
        phone.sharing().use { sharing ->
            assertTrue(sharing.follow())
            assertEquals(200, phone.status(sharing))
            // The others still know it as one of the server's
            sharing.answer("GET", "/lantern/v1/offline/cards/$SHELF", arrayOf("Host", HOST), "192.168.1.40", true).use {
                assertEquals(200, it.status)
            }
        }
        // Without what it had kept, it knows nothing of what was withdrawn
        phone.saved = null
        phone.sharing().use { sharing ->
            assertFalse(sharing.follow())
            assertEquals(403, phone.status(sharing))
        }
        // What a newer version kept is not written over
        val newer = """{"schema":2,"list":"of another shape"}"""
        phone.saved = newer
        phone.attic.server.reachable = true
        phone.sharing().use { assertTrue(it.follow()) }
        assertEquals(newer, phone.saved)
    }

    /** L-27.5-9 */
    @Test
    fun aRefusedCardTurnsItOff() {
        val phone = Phone()
        phone.cardRefused = refuse(403, "forbidden")
        phone.sharing().use { sharing ->
            assertEquals("forbidden", assertFailsWith<LanternException> { sharing.follow() }.code)
            assertFalse(sharing.isOn)
            assertEquals(403, phone.status(sharing))
            assertFalse(sharing.follow())
        }
        // A server that has no time now is no refusal
        phone.cardRefused = refuse(503, "unavailable")
        phone.sharing().use { sharing ->
            assertTrue(sharing.follow())
            assertTrue(sharing.isOn)
        }
    }

    /** L-19.5-1: a send that was cut gives its place back */
    @Test
    fun aPlaceComesBackOnceWhateverHappened() {
        val phone = Phone()
        val sharing = phone.sharing(slots = 1)
        assertTrue(sharing.follow())
        val first = phone.ask(sharing)
        phone.ask(sharing).use {
            assertEquals(429, it.status)
            assertNotNull(it.header("Retry-After"))
        }
        assertFailsWith<IOException> { first.use { throw IOException("the console went away") } }
        first.close()
        val second = phone.ask(sharing)
        assertEquals(200, second.status)
        assertEquals(429, phone.status(sharing))
        // Closed under a send, it is freed after it
        sharing.close()
        second.close()
        assertFailsWith<IllegalStateException> { phone.ask(sharing) }
    }

    @Test
    fun whatTheAppThrowsComesOut() {
        val phone = Phone()
        phone.cannotKeep = true
        phone.sharing().use { sharing ->
            assertFailsWith<IOException> { sharing.follow() }
            assertTrue(sharing.isOn)
            phone.broken = true
            assertFailsWith<IOException> { phone.ask(sharing) }
            phone.broken = false
            assertEquals(200, phone.status(sharing))
        }
    }

    @Test
    fun itSaysWhoItIsOnTheNetwork() {
        val phone = Phone()
        phone.sharing().use { sharing ->
            sharing.announce("Pocket phone", 47116).use { said ->
                assertEquals("_lantern-peer._tcp", said.serviceType)
                assertEquals(
                    mapOf(
                        "uid" to CONSOLE, "servers" to SHELF, "path" to "/lantern", "v" to "1", "tls" to "1",
                        "spki" to shownKey,
                    ),
                    said.txt,
                )
                val asks = """{"schema":1,"lantern":"discover","peers":true}""".toByteArray()
                val reply = assertNotNull(said.reply(asks, "192.168.1.40")).decodeToString()
                assertTrue("\"name\":\"Pocket phone\"" in reply && "\"port\":47116" in reply)
                assertNull(said.reply(asks, "203.0.113.4"))
                sharing.stop()
                assertNull(said.reply(asks, "192.168.1.41"))
            }
            assertFailsWith<LanternException> { sharing.announce("", 47116) }
            assertFailsWith<IllegalArgumentException> { sharing.announce("Pocket phone", 0) }
        }
    }

    /** All of it: the console's library downloads from the example's HTTPS server */
    @Test
    fun aConsoleDownloadsOverHttps() {
        val directory = kotlin.io.path.createTempDirectory("phone").toFile()
        try {
            val password = "of the tests".toCharArray()
            val keys = selfSigned(File(directory, "phone.p12"), password)
            val phone = Phone(keys.getCertificate("phone") as X509Certificate)
            val attic = phone.attic
            attic.named = "4".repeat(64) // the mirror is out of the way
            val kept = attic.kept()
            phone.sharing().use { sharing ->
                val loopback = InetSocketAddress(InetAddress.getLoopbackAddress(), 0)
                val https = serveFiles(sharing, loopback, keys, password) { phone.open(it).inputStream() }
                try {
                    assertTrue(sharing.follow())
                    attic.server.reachable = false
                    attic.gives = ::overHttps
                    attic.downloads(kept, NearbyConsole("192.168.1.31", https.address.port, CONSOLE))
                } finally {
                    stopServing(https)
                }
            }
            kept.close()
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun selfSigned(at: File, password: CharArray): KeyStore {
        val tool = ProcessBuilder(
            File(System.getProperty("java.home"), "bin/keytool").path, "-genkeypair", "-alias", "phone",
            "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=Pocket phone", "-validity", "3650",
            "-storetype", "PKCS12", "-keystore", at.path, "-storepass", String(password),
        ).redirectErrorStream(true).start()
        val said = tool.inputStream.readBytes().decodeToString()
        assertEquals(0, tool.waitFor(), said)
        return KeyStore.getInstance("PKCS12").apply { at.inputStream().use { load(it, password) } }
    }

    /** As an app's MirrorTransport asks: the library judges the certificate, and nobody else. */
    private fun overHttps(request: MirrorRequest): HttpResponse {
        if ("192.168.1.31" !in request.url) throw IOException("no mirror here")
        val anyone = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, type: String) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>, type: String) {
                if (!request.accepts(chain.first().encoded)) throw java.security.cert.CertificateException("another key")
            }
            override fun getAcceptedIssuers() = emptyArray<X509Certificate>()
        }
        val tls = SSLContext.getInstance("TLS").apply { init(null, arrayOf(anyone), null) }
        // The library asks an address of the network alone: this one's, which the loopback stands for
        val url = URI(request.url)
        (tls.socketFactory.createSocket(InetAddress.getLoopbackAddress(), url.port) as SSLSocket).use { socket ->
            socket.startHandshake()
            val lines = listOf("GET ${url.rawPath} HTTP/1.1", "Host: ${url.authority}", "Connection: close") +
                request.headers.toList().chunked(2).map { (name, value) -> "$name: $value" }
            socket.outputStream.write(lines.joinToString("\r\n", postfix = "\r\n\r\n").toByteArray())
            val said = socket.inputStream.readBytes()
            val end = String(said, Charsets.ISO_8859_1).indexOf("\r\n\r\n")
            val head = String(said, 0, end, Charsets.ISO_8859_1).split("\r\n")
            val headers = head.drop(1).flatMap { it.split(": ", limit = 2) }
            assertEquals(1, headers.count { it.equals("Date", ignoreCase = true) })
            return HttpResponse(head[0].split(" ")[1].toInt(), headers.toTypedArray(), said.sliceArray(end + 4 until said.size))
        }
    }
}
