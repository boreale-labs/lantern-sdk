// The Kotlin binding against the real library: the specification's example
// documents (spec/examples/v1) answered by a Transport of Kotlin.
package dev.boreale.lantern

import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private val examples = File(System.getProperty("lantern.examples"))

internal fun example(name: String): ByteArray = File(examples, name).readBytes()

internal val json = listOf("Content-Type", "application/json")

/** A server that answers from the examples and keeps what it was asked. */
private class ExampleServer(private val apps: ByteArray = example("apps.json")) : Transport {
    val requests = mutableListOf<String>()

    override fun send(method: String, url: String, headers: Array<String>, body: ByteArray): HttpResponse {
        requests += "$method $url"
        return when {
            url.endsWith("/.well-known/lantern") -> HttpResponse(200, json.toTypedArray(), example("handshake.json"))
            url.contains("/apps") -> HttpResponse(200, json.toTypedArray(), apps)
            else -> HttpResponse(
                404,
                arrayOf("Content-Type", "application/problem+json"),
                example("problem.json"),
            )
        }
    }
}

internal val problem = listOf("Content-Type", "application/problem+json")

internal const val TOKEN = "lt_example-token-of-the-tests"

/** A server with an account and its messages, from the examples; `posted` is the last body it was sent. */
private class AccountServer(private val icon: ByteArray? = null) : Transport {
    val requests = mutableListOf<String>()
    var posted = ""
    var reachable = true

    override fun send(method: String, url: String, headers: Array<String>, body: ByteArray): HttpResponse {
        val path = url.removePrefix("https://shelf.example.org")
        requests += "$method $path"
        if (!reachable) throw java.io.IOException("no route")
        val token = headers.toList().chunked(2).any { (name, value) -> name == "Authorization" && value == "Bearer $TOKEN" }
        fun answer(document: ByteArray) = HttpResponse(200, json.toTypedArray(), document)
        return when {
            path == "/.well-known/lantern" -> answer(handshake())
            path.startsWith("/api/lantern/v1/server/icon/") ->
                HttpResponse(200, arrayOf("Content-Type", "image/png"), icon ?: ByteArray(3))
            !token -> HttpResponse(401, problem.toTypedArray(), example("problem.json"))
            method == "GET" && path == "/api/lantern/v1/account" -> answer(example("account.json"))
            method == "GET" && path.startsWith("/api/lantern/v1/messages") -> answer(
                // An emoji, which modified UTF-8 writes another way
                String(example("messages.json")).replace("Have a good game!", "Have a good game! \uD83C\uDFAE").toByteArray(),
            )
            method == "POST" && path == "/api/lantern/v1/messages" -> {
                posted = String(body)
                HttpResponse(201, json.toTypedArray(), example("message.json"))
            }
            else -> {
                posted = String(body)
                HttpResponse(204, emptyArray(), ByteArray(0))
            }
        }
    }

    /** The example's handshake, which says of the icon what `icon` is. */
    private fun handshake(): ByteArray {
        val bytes = icon ?: return example("handshake.json")
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        return String(example("handshake.json"))
            .replace("9f2c4b7a".repeat(8), digest)
            .replace("\"width\": 256", "\"width\": 64")
            .replace("\"size\": 18234", "\"size\": ${bytes.size}")
            .toByteArray()
    }
}

/** A grey PNG of 64 pixels a side. */
internal fun icon(): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val image = java.awt.image.BufferedImage(64, 64, java.awt.image.BufferedImage.TYPE_BYTE_GRAY)
    javax.imageio.ImageIO.write(image, "png", out)
    return out.toByteArray()
}

class LanternTest {
    private fun client(server: Transport) =
        Client("https://shelf.example.org", "LanternKotlin/0.5", "switch", server)

    @Test
    fun version() {
        assertTrue(Lantern.version >= 1)
    }

    @Test
    fun shortForm() {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest("abc".toByteArray())
        assertEquals("BA78 16BF 8F01 CFEA", Lantern.shortForm(digest))
        assertFailsWith<IllegalArgumentException> { Lantern.shortForm(ByteArray(3)) }
    }

    @Test
    fun handshake() {
        val server = ExampleServer()
        client(server).use {
            val shake = assertNotNull(it.handshake())
            assertEquals("Living room shelf", shake.name)
            assertEquals("/api/lantern", shake.base)
        }
        assertEquals(listOf("GET https://shelf.example.org/.well-known/lantern"), server.requests)
    }

    @Test
    fun apps() {
        val server = ExampleServer()
        client(server).use {
            it.handshake() // the families come after it
            val page = assertNotNull(it.apps(AppsQuery(type = "update", pageSize = 2)))
            assertTrue(page.items.isNotEmpty())
            val update = page.items.first { app -> app.appId == "0100ABCD00010800" }
            assertEquals("Frostline Tales", update.name)
            assertEquals(196608L, update.versionCode)
        }
        // The query reaches the server as § 6.2 writes it
        val asked = server.requests.last()
        assertTrue("type=update" in asked && "page_size=2" in asked, asked)
    }

    @Test
    fun aPackageForAnotherConsoleIsSaid() {
        client(ExampleServer()).use {
            it.handshake()
            fun checks(mine: String?) = assertNotNull(it.apps(AppsQuery(console = mine))).items.map { app -> app.console }.toSet()
            assertEquals(setOf(ConsoleCheck.UNSAID, ConsoleCheck.LISTED), checks("switch2"))
            assertEquals(setOf(ConsoleCheck.UNSAID, ConsoleCheck.OTHER), checks("switch1"))
            assertEquals(setOf(ConsoleCheck.UNSAID), checks(null)) // the app does not know its own
        }
    }

    @Test
    fun theServersIconIsCheckedFirst() {
        val picture = icon()
        client(AccountServer(picture)).use {
            it.handshake()
            assertContentEquals(picture, it.serverIcon())
        }
        client(AccountServer()).use { // not the bytes the handshake says
            it.handshake()
            assertNull(it.serverIcon())
        }
    }

    @Test
    fun theAccountAndItsMessages() {
        val server = AccountServer()
        client(server).use {
            it.handshake()
            assertEquals(401, assertFailsWith<LanternException> { it.account() }.httpStatus)
            it.setToken(TOKEN)
            val account = assertNotNull(it.account())
            assertEquals("lea", account.name)
            assertEquals("Living room Switch", account.device)
            assertEquals(1L, account.unread)
            assertTrue("messages" in account.scopes)

            val page = assertNotNull(it.messages())
            assertEquals(page.items.count { message -> message.read == false }.toLong(), page.unread)
            assertEquals("", page.next)
            // By their ids: the specification's example gains messages with its drafts
            val (answer, question, announcement) =
                listOf("m_58", "m_57", "m_50").map { id -> page.items.single { message -> message.id == id } }
            assertEquals("Camille", answer.author)
            assertEquals("It is there now, with its update.\nHave a good game! \uD83C\uDFAE", answer.body)
            assertEquals(false, answer.read)
            assertEquals("account", question.from)
            assertNull(question.read)
            assertTrue(announcement.announcement)
            it.markMessagesRead(answer.id)
            assertTrue("m_58" in server.posted, server.posted)
        }
    }

    @Test
    fun aMessageIsSentAgainWithItsClientId() {
        val server = AccountServer()
        client(server).use {
            it.handshake()
            it.setToken(TOKEN)
            val id = it.newClientId()
            server.reachable = false
            assertFailsWith<LanternException> { it.sendMessage(id, "Thanks \uD83C\uDFAE", replyTo = "m_58") }
            server.reachable = true
            assertEquals("m_57", assertNotNull(it.sendMessage(id, "Thanks \uD83C\uDFAE", replyTo = "m_58")).id)
            assertTrue(id in server.posted && "Thanks \uD83C\uDFAE" in server.posted && "m_58" in server.posted, server.posted)
            assertTrue(id != it.newClientId())
            assertFailsWith<IllegalArgumentException> { it.sendMessage(id, "a\u0000b") }
        }
    }

    @Test
    fun signingOutForgetsTheTokenWhateverTheAnswer() {
        for (reachable in listOf(true, false)) {
            val server = AccountServer()
            client(server).use {
                it.handshake()
                it.setToken(TOKEN)
                server.reachable = reachable
                assertEquals(reachable, it.signOut())
                server.reachable = true
                assertEquals(401, assertFailsWith<LanternException> { it.account() }.httpStatus)
            }
        }
    }

    @Test
    fun serverErrorBecomesAnException() {
        val failing = Transport { _, _, _, _ ->
            HttpResponse(404, arrayOf("Content-Type", "application/problem+json"), example("problem.json"))
        }
        client(failing).use {
            val failure = assertFailsWith<LanternException> { it.handshake() }
            assertEquals(404, failure.httpStatus)
        }
    }

    @Test
    fun transportFailureBecomesAnException() {
        val broken = Transport { _, _, _, _ -> throw java.io.IOException("no route") }
        client(broken).use {
            assertFailsWith<LanternException> { it.handshake() }
        }
    }

    @Test
    fun closedClientRefuses() {
        val closed = client(ExampleServer())
        closed.close()
        closed.close() // twice is fine
        assertFailsWith<IllegalStateException> { closed.handshake() }
    }

    @Test
    fun badOriginIsAnException() {
        assertFailsWith<LanternException> {
            Client("http://shelf.example.org", "LanternKotlin/0.5", null, ExampleServer())
        }
    }
}
