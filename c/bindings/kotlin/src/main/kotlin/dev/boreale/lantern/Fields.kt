package dev.boreale.lantern

/** A document as the JNI side flattens it (`field_list`, lantern_jni.h): its texts, read in the same order. */
internal class Fields(private val texts: List<ByteArray>) {
    private var next = 0

    fun text(): String = texts[next++].decodeToString()

    /** Its bytes as they are: a document the app keeps. */
    fun bytes(): ByteArray = texts[next++]

    fun flag(): Boolean = text() == "true"

    fun flagOrNull(): Boolean? = text().toBooleanStrictOrNull()

    fun long(): Long = text().toLong()

    fun longOrNull(): Long? = text().toLongOrNull()

    fun int(): Int = text().toInt()

    /** A count, then as many of `read`. */
    fun <T> list(read: Fields.() -> T): List<T> = List(int()) { read() }

    /** All that is left. */
    fun <T> rest(read: Fields.() -> T): List<T> = buildList { while (next < texts.size) add(read()) }
}

/** What the JNI side reads as C strings: UTF-8, and null where there is nothing. */
internal fun texts(vararg values: String?): Array<ByteArray?> = Array(values.size) { values[it]?.encodeToByteArray() }

/** A value of a bit set of the C API. */
internal interface Bit {
    val bit: Int
}

internal fun Collection<Bit>.bits(): Int = fold(0) { all, one -> all or one.bit }
