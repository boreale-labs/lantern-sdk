// What a message holds beyond its text, from the specification's example.
package dev.boreale.lantern

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private val picture = icon()

/** The example's messages, the image of the first one being `picture`; the second page has another message. */
private fun messages(shares: Boolean = true) = ScriptedServer { asked ->
    when {
        asked.path.startsWith("/messages/images/") ->
            HttpResponse(200, arrayOf("Content-Type", "image/png"), picture)
        asked.method == "GET" && "cursor=" in asked.path ->
            answer("""{"schema":1,"total":5,"unread":2,"next":null,"items":[{"id":"m_1","from":"server","created":"2026-12-01T08:00:00Z","body":"Welcome","read":true}]}""")
        asked.method == "GET" && asked.path.startsWith("/messages") -> answer(
            String(example("messages.json"))
                .replace("3b7e5d91".repeat(8), sha256(picture))
                .replace("\"width\": 1280", "\"width\": 64").replace("\"height\": 720", "\"height\": 64")
                .replace("\"size\": 214503", "\"size\": ${picture.size}")
                .replace("\"next\": null", "\"next\": \"c_2\""),
        )
        asked.path == "/account" -> answer(String(example("account.json")).replace("\"views\": false", "\"views\": $shares"))
        else -> nothing
    }
}

class MessagesTest {
    @Test
    fun blocksAndButtons() = messages().client {
        val message = assertNotNull(it.messages()).items.first()
        assertTrue(message.targeted && message.hasImage)
        assertEquals(listOf("heading", "paragraph", "list"), message.blocks.map(Block::kind))
        assertEquals(listOf(listOf(Run("Frostline Tales 1.3.0", false))), message.blocks[0].items)
        assertEquals(Run("the saves of chapter 4", true), message.blocks[1].items.single()[1])
        assertEquals(listOf("Install it before you play", "Your saves stay"), message.blocks[2].items.map { item -> item.single().text })
        val (get, answer, link) = message.actions
        assertEquals("0100ABCD00010000", get.titleId)
        assertEquals(listOf(Choice("yes", "It works"), Choice("no", "Still broken")), answer.choices)
        assertEquals("yes", answer.chosen)
        assertEquals("games.example.org", link.host)
        assertEquals("", get.host)
    }

    @Test
    fun whatIsShownIsWhatTheAppCanDo() = messages().client {
        val message = assertNotNull(it.messages()).items.first()
        val all = it.show(message, Abilities(ActionKind.entries.toSet(), Screen.entries.toSet()))
        assertEquals(Display.BANNER, all.display)
        assertTrue(all.rich && all.badge && all.stop)
        assertEquals(message.actions, all.actions)
        val some = it.show(message, Abilities(setOf(ActionKind.LINK), most = Display.LIST))
        assertEquals(Display.LIST, some.display)
        assertEquals(listOf("link"), some.actions.map(Action::kind))
        // Nothing over a game
        assertEquals(Display.LIST, it.show(message, Abilities(playing = true)).display)
    }

    @Test
    fun theImageIsAskedOfAMessageRead() = messages().client {
        val first = assertNotNull(it.messages())
        assertContentEquals(picture, it.messageImage(first.items.first()))
        assertNull(it.messageImage(first.items.last())) // it has none
        val second = assertNotNull(it.messages(first.next))
        assertFalse(second.items.single().hasImage)
        assertContentEquals(picture, it.messageImage(first.items.first())) // the first page is still there
        it.messages()
        assertFailsWith<LanternException> { it.messageImage(second.items.single()) } // read again from the start
    }

    @Test
    fun anAnswerAndWhatWasSeen() {
        val server = messages()
        server.client {
            val message = assertNotNull(it.messages()).items.first()
            it.answerMessage(message, message.actions[1].choices[1])
            assertTrue("m_61" in server.asked.last().path && "\"no\"" in server.asked.last().text, "${server.asked.last()}")
            it.shareViews(true)
            assertTrue(it.saySeen(listOf(message)))
            assertTrue("m_61" in server.asked.last().text, server.asked.last().text)
        }
    }

    @Test
    fun nothingIsSaidOfWhatWasSeenWithoutAYes() {
        val server = messages(shares = false)
        server.client { assertFalse(it.saySeen(assertNotNull(it.messages()).items)) }
        assertFalse(server.asked.any { it.path == "/messages/read" })
    }
}
