// One account's devices together (SPEC.md 28): each device seals documents for
// the others with the group key, and the server, which reads none of them, keeps
// the last of each. The rules of what to do with them are the C API's.
package dev.boreale.lantern

/**
 * The key of one homebrew's group, and its key id. A background process is given
 * these alone, never the save key nor its phrase. It is a secret: keep `bytes`
 * where the system protects keys, never send it, and close it when done.
 */
class GroupKey private constructor(val homebrew: String, val bytes: ByteArray, val keyId: String) : AutoCloseable {
    /** `plaintext` as this device's document `name` of turn `seq`, sealed with a new nonce each time. */
    fun seal(deviceId: String, name: String, seq: Long, plaintext: ByteArray): SealedGroupDocument =
        SealedGroupDocument(name, seq, Native.groupSeal(bytes, homebrew, keyId, deviceId, name, seq, plaintext))

    /** A document of an exchange, opened; throws for one to drop (another key, device, name or turn). */
    fun open(deviceId: String, name: String, seq: Long, sealed: String): ByteArray =
        Native.groupOpen(bytes, homebrew, keyId, deviceId, name, seq, sealed)

    override fun close() = bytes.fill(0)

    companion object {
        /** What a process that only exchanges is given. */
        fun of(homebrew: String, bytes: ByteArray, keyId: String): GroupKey {
            require(bytes.size == 32) { "a group key is 32 bytes" }
            return GroupKey(homebrew, bytes.copyOf(), keyId)
        }

        /** The group key of a homebrew, made from the save key. */
        fun from(saveKey: SaveKey, homebrew: String) =
            GroupKey(homebrew, Native.groupKeyFromSaveKey(saveKey.bytes, homebrew), saveKey.id)
    }
}

/** A document as it is sent. */
class SealedGroupDocument(val name: String, val seq: Long, val sealed: ByteArray)

/** A document of an answer; `sealed` is Base64, for `GroupKey.open()`. */
data class ExchangedGroupDocument(val name: String, val seq: Long, val sealed: String)

/** What one device of the account keeps; `current` is this one. */
data class GroupDevice(
    val deviceId: String,
    val current: Boolean,
    val seen: String,
    val documents: List<ExchangedGroupDocument>,
)

/** An answer: `since` is for the next exchange. */
data class GroupExchange(val since: String, val devices: List<GroupDevice>)

/**
 * What an open document says: the member, for `presence` the seconds to its next
 * exchange (`every`), for any other the app's document in JSON (`doc`, null once
 * withdrawn).
 */
data class GroupPlaintext(val member: String, val every: Int?, val doc: String?)

enum class GroupAnswer { OK, UNREACHABLE, WITHDRAWN }

enum class GroupMember { TAKE, ASK, CHANGED, IGNORE }

/** The plaintext of the document `presence`, sent anew at each exchange. */
fun groupPresence(member: String, every: Int): ByteArray = Native.groupPresence(member, every)

/** The plaintext of any other document: `doc` is a JSON object, or null once withdrawn. */
fun groupDocument(member: String, doc: String?): ByteArray = Native.groupDocument(member, doc?.encodeToByteArray())

/** What an open document says; null, as absent, for a newer schema or another form. */
fun readGroupPlaintext(name: String, plaintext: ByteArray): GroupPlaintext? {
    val fields = Fields(Native.groupRead(name, plaintext) ?: return null)
    return GroupPlaintext(fields.text(), fields.text().toIntOrNull(), fields.text().ifEmpty { null })
}

/** The `seq` to send for a name; `last` is the highest sent, 0 for none, `now` the Unix time. */
fun nextGroupSeq(last: Long, now: Long): Long = maxOf(now, last + 1)

/** Whether a document is taken, `highest` being the highest taken for its member and name, 0 for none. */
fun groupTakes(highest: Long, seq: Long): Boolean = seq > highest

/** Whether a member is away; `quiet` is the seconds since its presence last took a higher `seq`, null if never. */
fun groupMemberAway(every: Int, quiet: Long?): Boolean = quiet == null || quiet >= maxOf(3L * every, 180L)

/** The names to send again: those `listed` has not at the `seq` last sent. */
fun groupToResend(sent: List<Pair<String, Long>>, listed: List<Pair<String, Long>>): List<String> =
    sent.filter { it !in listed }.map { it.first }

/** A count that only grows within a period: the largest taken, never a sum. */
fun groupDayCount(taken: Long?, told: List<Long?>): Long? = (told + taken).filterNotNull().maxOrNull()

/**
 * What an exchange's answer is to a client. `status`: the HTTP status, 0 when the server was not reached;
 * `offered`: `features.groups` of a handshake with that token, null when none was.
 */
fun readGroupAnswer(status: Int, code: String, tookPart: Boolean, offered: Long? = null): GroupAnswer =
    GroupAnswer.entries[Native.groupAnswer(status, code, tookPart, offered ?: -1)]

/** What to do with a member's document; `devices` maps each confirmed member to the device it was taken under. */
fun judgeGroupMember(
    confirmed: List<String>,
    devices: Map<String, String>,
    own: String,
    member: String,
    deviceId: String,
): GroupMember {
    val bound = devices.entries.toList()
    return GroupMember.entries[
        Native.groupMember(
            texts(*confirmed.toTypedArray()), texts(*bound.map { it.key }.toTypedArray()),
            texts(*bound.map { it.value }.toTypedArray()), own, member, deviceId,
        ),
    ]
}

/**
 * Sends what changed, 16 documents at most, and gives what the account's devices keep; null for an answer of a
 * newer schema.
 */
fun Client.groupExchange(
    homebrew: String,
    documents: List<SealedGroupDocument> = emptyList(),
    since: String? = null,
): GroupExchange? {
    val fields = Native.clientGroupExchange(
        open(), homebrew, texts(*documents.map { it.name }.toTypedArray()),
        LongArray(documents.size) { documents[it].seq }, Array(documents.size) { documents[it].sealed }, since,
    ) ?: return null
    return Fields(fields).run {
        val next = text()
        GroupExchange(
            next,
            list {
                GroupDevice(text(), flag(), text(), list { ExchangedGroupDocument(text(), long(), text()) })
            },
        )
    }
}

/** Erases what this device keeps in the group, as when its user turns the service off. */
fun Client.groupLeave(homebrew: String) = Native.clientGroupErase(open(), homebrew, false)

/** Erases what every device of the account keeps in the group. */
fun Client.groupErase(homebrew: String) = Native.clientGroupErase(open(), homebrew, true)

/** Whether the server takes a device that keeps nothing in a group yet. */
fun Client.groupsOpen(): Boolean = Native.clientGroupsOpen(open())
