// The shelves of a library, and the lists of games among them (SPEC.md 6.5).
package dev.boreale.lantern

/** Which list of games a section is (LANTERN_RANKING_*). */
enum class Ranking(internal val value: Int) {
    /** A shelf like another, a kind of list of a later version included: show it under its `title`. */
    NONE(0),
    MOST_PLAYED(1),
    RISING(2),
    MOST_INSTALLED(4),
    MOST_DOWNLOADED(8),
}

/**
 * A shelf: its apps' ids, in the order to keep. A ranking may be shown under
 * the app's own words, its first app being the first of the list; `firstWeek`
 * and `lastWeek` ("2026-W51") are what it counts, `calculated` its day, each ""
 * when the server does not say.
 */
data class Section(
    val id: String,
    val title: String,
    val ranking: Ranking,
    val firstWeek: String,
    val lastWeek: String,
    val calculated: String,
    val apps: List<String>,
)

/** GET /sections (SPEC.md 6.5); null for a document of a newer schema. */
fun Client.sections(): List<Section>? = Native.clientSections(open())?.let { all ->
    Fields(all).list {
        Section(
            id = text(), title = text(),
            ranking = int().let { value -> Ranking.entries.firstOrNull { it.value == value } ?: Ranking.NONE },
            firstWeek = text(), lastWeek = text(), calculated = text(), apps = list { text() },
        )
    }
}
