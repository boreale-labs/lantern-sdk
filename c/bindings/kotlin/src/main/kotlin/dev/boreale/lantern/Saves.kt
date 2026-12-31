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

    /**
     * The sealed block of a backup of that title (SPEC.md 9.6), for `uploadSave()`: what it says of itself,
     * which the server cannot read. Its `sha256` and `parents` are those the backup is sent with.
     */
    fun sealBlock(titleId: String, block: SaveBlock, platform: String = "switch"): String {
        require(block.sha256.size == 32) { "a SHA-256 is 32 bytes" }
        require(block.contentSha256.let { it == null || it.size == 32 }) { "a SHA-256 is 32 bytes" }
        return Native.saveKeySealBlock(
            bytes, platform, titleId, block.sha256, block.parents?.let { texts(*it.toTypedArray()) },
            block.person, block.name, block.contentSha256,
            block.copy, block.copyParents?.let { texts(*it.toTypedArray()) },
        )
    }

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

/**
 * What a backup says of itself between consoles. `person`, for a save of kind "account", is `newPersonId()`,
 * the same on each console; `person`, `name` and `copy` are "" when absent. `copy` names the copy the backup
 * is, 32 lower-case hex digits drawn at random when it is made and kept wherever it goes; `copyParents` the
 * copies it was made from, the newest first, of which sealing keeps 8.
 */
class SaveBlock(
    val sha256: ByteArray,
    val parents: List<String>?,
    val person: String = "",
    val name: String = "",
    val contentSha256: ByteArray? = null,
    val copy: String = "",
    val copyParents: List<String>? = null,
)

/** A file of a save: its path from the save's root, names joined by '/'. */
class SaveFile(val path: String, val size: Long, val sha256: ByteArray)

/** A new person's identifier, drawn at random: never made from an account or a device. */
fun newPersonId(): String = Native.newPersonId()

/** What a save holds, the same for the same files on any console; in any order. */
fun saveContentSha256(files: List<SaveFile>): ByteArray {
    require(files.all { it.sha256.size == 32 }) { "a SHA-256 is 32 bytes" }
    return Native.saveContentSha256(
        texts(*files.map { it.path }.toTypedArray()),
        LongArray(files.size) { files[it].size },
        Array(files.size) { files[it].sha256 },
    )
}

/** What a client concludes of a title's backups (SPEC.md 9.6). */
sealed interface SaveConclusion {
    /** Nothing newer than the base. */
    data object Same : SaveConclusion

    /** A newer save, made from the base: offer it. */
    data class Newer(val id: String) : SaveConclusion

    /**
     * Show each of these and let the user choose; the backup sent after names them in `parents`, 8 at most,
     * newest first.
     */
    data class Ask(val heads: List<String>) : SaveConclusion
}

/**
 * A backup the server keeps; `keyId` is "" for one in clear. `parents` is what it was made from: null says
 * nothing of its line, an empty list that it starts one.
 */
data class Save(
    val id: String,
    val titleId: String,
    val created: String,
    val size: Long,
    val device: String,
    val keyId: String,
    val parents: List<String>? = null,
    val sealed: String = "",
)

/**
 * Whether the server takes new saves (SPEC.md 9.1): false where it offers none, and where it is closed to new
 * ones, those it has being still listed, given and erased. `uploadSave()` then sends nothing.
 */
fun Client.savesOpen(): Boolean = Native.clientSavesOpen(open())

/** The account's backups of a title, or of all of them, the newest first; null for a document of a newer schema. */
fun Client.saves(titleId: String? = null): List<Save>? =
    Native.clientSaves(open(), titleId)?.let { Fields(it).list { save() } }

/**
 * Sends what `SaveKey.seal()` gave, and nothing else: an archive in clear is
 * refused here. Null when it was sent but the answer is of a newer schema.
 */
fun Client.uploadSave(
    titleId: String,
    sealed: ByteArray,
    parents: List<String>? = null,
    block: String = "",
): Save? =
    Native.clientUploadSave(
        open(), titleId, sealed, parents?.let { texts(*it.toTypedArray()) }, block.ifEmpty { null }?.encodeToByteArray(),
    )?.let { Fields(it).save() }

/**
 * What a backup of the last `saves()` says of itself; null when it has no block, or one to ignore (another
 * key's, or not of this backup).
 */
fun Client.saveBlock(save: Save, key: SaveKey): SaveBlock? =
    Native.clientSaveBlock(open(), save.id, key.bytes)?.let {
        Fields(it).run {
            val sha256 = bytes()
            val lined = flag()
            val parents = list { text() }
            val person = text()
            val name = text()
            val content = bytes()
            val copy = text()
            val copied = flag()
            val copyParents = list { text() }
            SaveBlock(
                sha256, if (lined) parents else null, person, name, content.takeIf { c -> c.isNotEmpty() },
                copy, if (copied) copyParents else null,
            )
        }
    }

/**
 * What to conclude of `saves`, one person's backups of a title, kind and slot among the last `saves()`, newest
 * first, given the id of the console's save's base. Nothing is ever written to a console unasked.
 */
fun Client.concludeSaves(saves: List<Save>, base: String?): SaveConclusion =
    Fields(Native.clientConcludeSaves(open(), texts(*saves.map { it.id }.toTypedArray()), base)).run {
        val state = int()
        val ids = list { text() }
        when (state) {
            0 -> SaveConclusion.Same
            1 -> SaveConclusion.Newer(ids.single())
            else -> SaveConclusion.Ask(ids)
        }
    }

/**
 * Downloads a backup of the last `saves()` and opens it. One of another key is
 * refused before anything is downloaded: ask for its phrase. Nothing is given of
 * a backup that was changed or cut.
 */
fun Client.openSave(save: Save, key: SaveKey): ByteArray = Native.clientOpenSave(open(), save.id, key.bytes)

private fun Fields.save(): Save {
    val id = text()
    val titleId = text()
    val created = text()
    val size = long()
    val device = text()
    val keyId = text()
    val lined = flag()
    val parents = list { text() }
    return Save(id, titleId, created, size, device, keyId, if (lined) parents else null, text())
}
