// The telemetry of a console, agreed to and stopped, and the lists of games that it makes.
package dev.boreale.lantern

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val CONSOLE = "Q7rT2mXv9KpLw4ZsB1nYcE"
private const val SHELF = "org.example.shelf"
private const val GAME = "0100ABCD00010000"

/** The specification's handshake, on a server that asks for telemetry and ranks its games. */
private fun offered(hello: String) = hello
    .replace("\"telemetry\": 0", "\"telemetry\": 1")
    .replace(
        "\"limits\": {",
        """"telemetry":{"sections":["system","apps","homebrew","play","transfers"],"uses":["view","messages","rankings","history"]},
        "limits": {"telemetry_size": 65536, "telemetry_history_days": 30, "rankings_accounts": 5,""",
    )

private val document = Telemetry(
    appName = "Paper Shelf", appVersion = "2.7.0",
    system = SystemInfo("switch-oled", "23.0.1", "atmosphere", "1.12.0", listOf(Module(null, "sys-lamp \uD83D\uDCA1", null))),
    apps = listOf(InstalledApp(GAME, GAME, "base", 65536, "1.3.0")),
    homebrew = emptyList(),
    play = Play("2026-W51", "2026-W52", listOf("2026-W52"), listOf(Minutes(GAME, "2026-W51", 340))),
)

private fun server(answers: (Asked) -> HttpResponse = { nothing }) = ScriptedServer(::offered, answers)

class TelemetryTest {
    /** What the server answers to a document: the specification's entry, without its document. */
    private fun entry(stopped: String) =
        """{"schema":1,"platform":"switch","console":"$CONSOLE","homebrew":"$SHELF","received":"2026-12-23T10:00:00Z","size":300,"device":"Living room Switch","device_id":"d_4kP9","uses":["view"],"sections":["system"],"refused":[],"stopped":[$stopped]}"""

    @Test
    fun nothingIsAskedWhereNothingIsOffered() = ScriptedServer { nothing }.client {
        assertEquals(TelemetryPlan(null, null), it.planTelemetry(null))
    }

    @Test
    fun nothingLeavesBeforeAYes() {
        val server = server()
        server.client {
            val plan = it.planTelemetry(null)
            val ask = assertNotNull(plan.ask)
            assertNull(plan.send)
            assertEquals(TelemetrySection.entries.toSet(), ask.sections)
            assertEquals(setOf(TelemetryUse.VIEW, TelemetryUse.MESSAGES, TelemetryUse.RANKINGS, TelemetryUse.HISTORY), ask.uses)
            assertEquals(30L, ask.historyDays)
            assertEquals(5L, ask.rankingsAccounts)
            val refused = it.answerTelemetry(null, emptySet(), emptySet())
            assertEquals(TelemetryPlan(null, null), it.planTelemetry(refused)) // not asked again
            assertFalse(it.sendTelemetry(refused, CONSOLE, SHELF, document).done)
        }
        assertEquals(0, server.asked.size)
    }

    @Test
    fun onlyWhatWasAgreedLeaves() {
        val server = server { answer(entry("\"messages\"")) }
        server.client {
            val agreed = it.answerTelemetry(
                null, setOf(TelemetrySection.SYSTEM, TelemetrySection.PLAY, TelemetrySection.HOMEBREW),
                setOf(TelemetryUse.VIEW, TelemetryUse.MESSAGES),
            )
            val sent = it.sendTelemetry(agreed, CONSOLE, SHELF, document)
            assertTrue(sent.done)
            val request = server.asked.single()
            assertEquals("PUT", request.method)
            assertTrue("sys-lamp \uD83D\uDCA1" in request.text && "\"2026-W51\":340" in request.text, request.text)
            assertTrue("\"homebrew\":[]" in request.text, request.text) // known, and nothing in it
            assertFalse("\"apps\"" in request.text.replace("\"refused\":[\"apps\",\"transfers\"]", ""), request.text)
            // They stopped that use elsewhere: it is not in the agreement any more
            assertEquals(setOf(TelemetryUse.VIEW), it.planTelemetry(sent.agreement).send?.uses)
        }
    }

    @Test
    fun aStopIsKeptWhateverTheServerAnswers() {
        val server = server()
        server.client {
            val agreed = it.answerTelemetry(null, setOf(TelemetrySection.SYSTEM), setOf(TelemetryUse.VIEW, TelemetryUse.MESSAGES))
            server.reachable = false
            val cut = it.stopTelemetry(agreed, CONSOLE, SHELF, TelemetryUse.MESSAGES)
            assertFalse(cut.done)
            assertEquals(setOf(TelemetryUse.VIEW), it.planTelemetry(cut.agreement).send?.uses)
            server.reachable = true
            assertTrue(it.stopTelemetry(cut.agreement, CONSOLE, SHELF, TelemetryUse.MESSAGES).done)
            assertTrue(server.asked.last().run { method == "DELETE" && "messages" in path }, "${server.asked.last()}")
            val all = it.stopTelemetry(cut.agreement, CONSOLE, SHELF)
            assertTrue(all.done)
            assertEquals(TelemetryPlan(null, null), it.planTelemetry(all.agreement))
        }
    }

    @Test
    fun stoppedElsewhereIsNotAskedAgain() = server { refuse(410, "gone") }.client {
        val agreed = it.answerTelemetry(null, setOf(TelemetrySection.SYSTEM), setOf(TelemetryUse.VIEW))
        val answered = it.sendTelemetry(agreed, CONSOLE, SHELF, document)
        assertFalse(answered.done)
        assertEquals(TelemetryPlan(null, null), it.planTelemetry(answered.agreement))
    }

    @Test
    fun anAgreementOfANewerVersionStaysAsItIs() = server().client {
        val newer = """{"schema":99}""".toByteArray()
        assertEquals(TelemetryPlan(null, null), it.planTelemetry(newer))
        assertFailsWith<LanternException> { it.stopTelemetry(newer, CONSOLE, SHELF) }
    }

    @Test
    fun weeksAndConsoles() {
        assertEquals("2026-W53", Lantern.isoWeek(2027, 1, 3))
        assertNull(Lantern.isoWeek(2026, 2, 29))
        assertNotEquals(Lantern.newConsoleId(), Lantern.newConsoleId())
    }

    @Test
    fun theListsOfGames() = ScriptedServer { answer(String(example("sections.json"))) }.client {
        val sections = assertNotNull(it.sections())
        assertEquals(
            listOf(Ranking.NONE, Ranking.MOST_PLAYED, Ranking.MOST_INSTALLED, Ranking.NONE), // the last is a kind to come
            sections.map(Section::ranking),
        )
        val played = sections[1]
        assertEquals(listOf("a_7Hn3Wc", "a_9Qx2Lm", "a_4Tb8Vd"), played.apps)
        assertEquals("2026-W48" to "2026-W51", played.firstWeek to played.lastWeek)
        assertEquals("2026-12-21", played.calculated)
        assertEquals("Short games", sections[3].title)
    }
}
