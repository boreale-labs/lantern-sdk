// Saves encrypted on the device, kept by a server that sees only what it is sent.
package dev.boreale.lantern

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private const val GAME = "0100ABCD00010000"

/** Keeps the last save it was sent, `changed` before it is given back. */
private class SaveServer {
    var kept = ByteArray(0)
    private var entry = ""
    val script = ScriptedServer { asked ->
        when {
            asked.method == "POST" -> {
                kept = asked.body
                val (scheme, keyId) = checkNotNull(asked.headers["Lantern-Save-Encryption"]).split("; key_id=")
                entry = """{"platform":"switch","title_id":"$GAME","save_id":"s_09","created":"2026-12-23T10:00:00Z","size":${kept.size},"sha256":"${sha256(kept)}","kind":"account","device":"Living room Switch","encryption":{"scheme":"$scheme","key_id":"$keyId"}}"""
                answer(entry.replaceFirst("{", "{\"schema\":1,"), 201)
            }
            asked.path.endsWith("/s_09") || "/s_09?" in asked.path ->
                HttpResponse(200, arrayOf("Content-Type", "application/octet-stream"), kept)
            else -> answer("""{"schema":1,"saves":[$entry]}""")
        }
    }

    /** The archive kept is another one, and says so. */
    fun change(bytes: ByteArray) {
        entry = entry.replace(sha256(kept), sha256(bytes))
        kept = bytes
    }
}

class SavesTest {
    private val archive = ByteArray(200_000) { (it % 251).toByte() } // four chunks

    @Test
    fun aKeyIsCarriedByItsPhrase() {
        SaveKey.generate().use { key ->
            val typed = key.phrase.lowercase().replace("-", " ")
            assertContentEquals(key.bytes, SaveKey.fromPhrase(typed).bytes)
            assertContentEquals(key.bytes, SaveKey.fromBytes(key.bytes).bytes)
            assertTrue(Regex("[0-9a-f]{16}").matches(key.id), key.id)
            assertNotEquals(key.id, SaveKey.generate().id)
        }
        assertFailsWith<LanternException> { SaveKey.fromPhrase("not a phrase") }
        assertFailsWith<IllegalArgumentException> { SaveKey.fromBytes(ByteArray(31)) }
    }

    @Test
    fun sentSealedThenOpened() {
        val server = SaveServer()
        val key = SaveKey.generate()
        val sealed = key.seal(archive)
        assertFalse(sealed.contentEquals(key.seal(archive))) // a file key of its own each time
        server.script.client {
            val sent = assertNotNull(it.uploadSave(GAME, sealed))
            assertEquals(key.id, sent.keyId)
            assertContentEquals(sealed, server.kept)
            val listed = assertNotNull(it.saves(GAME)).single()
            assertEquals(sent, listed)
            assertContentEquals(archive, it.openSave(listed, SaveKey.fromPhrase(key.phrase)))
        }
    }

    @Test
    fun nothingInClearLeaves() {
        val server = SaveServer()
        server.script.client { assertFailsWith<LanternException> { it.uploadSave(GAME, archive) } }
        assertEquals(0, server.script.asked.size)
    }

    @Test
    fun anotherKeyIsRefusedBeforeTheDownload() {
        val server = SaveServer()
        server.script.client {
            it.uploadSave(GAME, SaveKey.generate().seal(archive))
            val save = assertNotNull(it.saves()).single()
            val asked = server.script.asked.size
            assertFailsWith<LanternException> { it.openSave(save, SaveKey.generate()) }
            assertEquals(asked, server.script.asked.size)
        }
    }

    @Test
    fun aSaveThatWasChangedGivesNothing() {
        val server = SaveServer()
        val key = SaveKey.generate()
        server.script.client {
            it.uploadSave(GAME, key.seal(archive))
            server.change(server.kept.copyOf().also { bytes -> bytes[bytes.size - 20] = (bytes[bytes.size - 20] + 1).toByte() })
            val save = assertNotNull(it.saves()).single()
            assertFailsWith<LanternException> { it.openSave(save, key) }
        }
    }
}
