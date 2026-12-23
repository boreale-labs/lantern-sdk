// Saves encrypted on the device (SPEC.md 9.4): the server keeps them, and has
// nothing to open them with. Whole archives in memory, sent in one request: the
// C API also encrypts, sends and opens them a chunk at a time, for larger ones.
package dev.boreale.lantern

/**
 * The user's save key, made once and never sent to a server. It is a secret:
 * keep `bytes` where the system protects keys (the Android Keystore), and
 * close it when done, which wipes this copy.
 */
class SaveKey private constructor(val bytes: ByteArray) : AutoCloseable {
    /** The words of the key ("96PA-S67D-…"), for the user's other devices: show them only when asked. */
    val phrase: String get() = Native.saveKeyPhrase(bytes)

    /** What a backup names its key by, 16 hex digits. */
    val id: String get() = Native.saveKeyId(bytes)

    /**
     * An archive encrypted, each time with a new file key. Keep the result until
     * it is sent: after a cut, send the same bytes again.
     */
    fun seal(archive: ByteArray): ByteArray = Native.saveKeySeal(bytes, archive)

    override fun close() = bytes.fill(0)

    companion object {
        /** A new key: ask the user to write its phrase down. */
        fun generate() = SaveKey(Native.saveKeyGenerate())

        /** The key as the user typed it (case, spaces and dashes ignored); refused when its check does not match. */
        fun fromPhrase(phrase: String) = SaveKey(Native.saveKeyFromPhrase(phrase))

        /** The key the app kept. */
        fun fromBytes(bytes: ByteArray): SaveKey {
            require(bytes.size == 32) { "a save key is 32 bytes" }
            return SaveKey(bytes.copyOf())
        }
    }
}

/** A backup the server keeps; `keyId` is "" for one in clear. */
data class Save(
    val id: String,
    val titleId: String,
    val created: String,
    val size: Long,
    val device: String,
    val keyId: String,
)

/** The account's backups of a title, or of all of them, the newest first; null for a document of a newer schema. */
fun Client.saves(titleId: String? = null): List<Save>? =
    Native.clientSaves(open(), titleId)?.let { Fields(it).list { save() } }

/**
 * Sends what `SaveKey.seal()` gave, and nothing else: an archive in clear is
 * refused here. Null when it was sent but the answer is of a newer schema.
 */
fun Client.uploadSave(titleId: String, sealed: ByteArray): Save? =
    Native.clientUploadSave(open(), titleId, sealed)?.let { Fields(it).save() }

/**
 * Downloads a backup of the last `saves()` and opens it. One of another key is
 * refused before anything is downloaded: ask for its phrase. Nothing is given of
 * a backup that was changed or cut.
 */
fun Client.openSave(save: Save, key: SaveKey): ByteArray = Native.clientOpenSave(open(), save.id, key.bytes)

private fun Fields.save() = Save(text(), text(), text(), long(), text(), text())
