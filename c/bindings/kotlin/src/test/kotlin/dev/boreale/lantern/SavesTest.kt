// Saves encrypted on the device, kept by a server that sees only what it is sent.
package dev.boreale.lantern

import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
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
                val line = asked.headers["Lantern-Save-Parents"]?.let { ids ->
                    val listed = if (ids == "none") "" else ids.split(",").joinToString(",") { "\"$it\"" }
                    ""","parents":[$listed]"""
                }.orEmpty()
                val block = asked.headers["Lantern-Save-Sealed"]?.let { ",\"sealed\":\"$it\"" }.orEmpty()
                entry = """{"platform":"switch","title_id":"$GAME","save_id":"s_09","created":"2026-12-23T10:00:00Z","size":${kept.size},"sha256":"${sha256(kept)}","kind":"account","device":"Living room Switch","encryption":{"scheme":"$scheme","key_id":"$keyId"}$line$block}"""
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
    fun whatABackupSaysOfItselfAndWhatIsConcluded() {
        val server = SaveServer()
        val key = SaveKey.generate()
        val sealed = key.seal(archive)
        val person = newPersonId()
        assertTrue(Regex("[0-9a-f]{32}").matches(person), person)
        val files = listOf(SaveFile("b.sav", 0, ByteArray(32)), SaveFile("a.sav", 3, ByteArray(32) { 1 }))
        val content = saveContentSha256(files)
        assertContentEquals(content, saveContentSha256(files.reversed()))
        val digest = MessageDigest.getInstance("SHA-256").digest(sealed)
        val block = key.sealBlock(GAME, SaveBlock(digest, listOf("s_03"), person, "Lea", content))
        server.script.client {
            val sent = assertNotNull(it.uploadSave(GAME, sealed, listOf("s_03"), block))
            assertEquals(listOf("s_03"), sent.parents)
            assertEquals(block, sent.sealed)
            val listed = assertNotNull(it.saves(GAME)).single()
            val read = assertNotNull(it.saveBlock(listed, key))
            assertEquals(person, read.person)
            assertEquals("Lea", read.name)
            assertEquals(listOf("s_03"), read.parents)
            assertContentEquals(content, read.contentSha256)
            assertNull(it.saveBlock(listed, SaveKey.generate()))
            assertEquals(SaveConclusion.Same, it.concludeSaves(listOf(listed), "s_09"))
            assertEquals(SaveConclusion.Newer("s_09"), it.concludeSaves(listOf(listed), "s_03"))
            assertEquals(SaveConclusion.Ask(listOf("s_09")), it.concludeSaves(listOf(listed), null))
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
