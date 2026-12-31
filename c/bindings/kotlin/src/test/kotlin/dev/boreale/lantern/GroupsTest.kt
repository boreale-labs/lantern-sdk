// The group key, the sealed documents and the rules of SPEC.md 28, without a server.
package dev.boreale.lantern

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

private const val HOMEBREW = "org.example.frostline"
private const val DEVICE = "0f8c2a31-4b6d-4e2a-9c1f-5a7d3e9b1c20"

class GroupsTest {
    @Test
    fun aProcessWithTheGroupKeyAloneOpensWhatWasSealed() {
        SaveKey.generate().use { saveKey ->
            GroupKey.from(saveKey, HOMEBREW).use { key ->
                val text = groupPresence("mira", 60)
                val sent = key.seal(DEVICE, "presence", 7, text)
                val sealed = java.util.Base64.getEncoder().encodeToString(sent.sealed)
                GroupKey.of(HOMEBREW, key.bytes, key.keyId).use { other ->
                    assertContentEquals(text, other.open(DEVICE, "presence", 7, sealed))
                    assertFailsWith<LanternException> { other.open(DEVICE, "presence", 8, sealed) }
                }
            }
        }
    }

    @Test
    fun whatADocumentSaysAndTheRules() {
        val said = readGroupPlaintext("presence", groupPresence("mira", 60))
        assertEquals(GroupPlaintext("mira", 60, null), said)
        assertNull(readGroupPlaintext("settings", """{"schema":2,"member":"mira","doc":null}""".encodeToByteArray()))
        assertEquals(101, nextGroupSeq(100, 50))
        assertEquals(GroupAnswer.WITHDRAWN, readGroupAnswer(401, "unauthorized", true))
        assertEquals(GroupMember.ASK, judgeGroupMember(emptyList(), emptyMap(), "noor", "mira", DEVICE))
        assertEquals(
            GroupMember.CHANGED,
            judgeGroupMember(listOf("mira"), mapOf("mira" to "other"), "noor", "mira", DEVICE),
        )
    }
}
