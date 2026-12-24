// What a console tells a server about itself, once its user agreed to it
// (SPEC.md 5.10): `planTelemetry()` says what to ask, `answerTelemetry()` makes
// the agreement, `sendTelemetry()` sends what it allows, once a day at most, and
// `stopTelemetry()` takes it back.
//
// The agreement is the JSON that the app keeps, for this server, this account
// and this app alone, and forgets when the user signs out. Every call that gives
// one gives the one to keep from then on, in place of the last.
package dev.boreale.lantern

enum class TelemetrySection(override val bit: Int) : Bit {
    SYSTEM(1),
    APPS(2),
    HOMEBREW(4),
    PLAY(8),

    /** For an app that measures its downloads (`Transfers`): leave it out of the screen otherwise. */
    TRANSFERS(16),
}

enum class TelemetryUse(override val bit: Int) : Bit {
    /** Shown to the administrators, console by console. */
    VIEW(1),

    /** Counted with the other consoles'. */
    STATISTICS(2),

    /** Chooses whom an administrator's message goes to. */
    MESSAGES(4),

    /** Counts the account's games in lists that every user of the server sees. */
    RANKINGS(8),

    /** For the uses above, looks at its downloads too. */
    DOWNLOADS(16),

    /** Keeps what changed, not only the last state. */
    HISTORY(32),
}

data class TelemetryChoice(
    val sections: Set<TelemetrySection>,
    val uses: Set<TelemetryUse>,
    /** With HISTORY: kept with no limit, or for `historyDays`. */
    val historyWithoutLimit: Boolean,
    val historyDays: Long,
    /** With RANKINGS: how many accounts a game needs to be in a list. */
    val rankingsAccounts: Long,
)

/**
 * What to ask the user, and what may leave; null for nothing. The screen that
 * asks names the server, each section, each use, how long the history is kept
 * and from how many accounts a game is ranked, with nothing ticked beforehand,
 * and refusing as easy as accepting.
 */
data class TelemetryPlan(val ask: TelemetryChoice?, val send: TelemetryChoice?)

/** What the console says; a section that could not be read stays null, and an empty one is empty. */
data class Telemetry(
    val appName: String,
    val appVersion: String,
    val system: SystemInfo? = null,
    val apps: List<InstalledApp>? = null,
    val homebrew: List<InstalledHomebrew>? = null,
    val play: Play? = null,
    val transfers: Transfers? = null,
)

/** `modules` null: not known. The words are those of the platform's profile ("switch-oled", "atmosphere"). */
data class SystemInfo(
    val model: String,
    val version: String,
    val customName: String? = null,
    val customVersion: String? = null,
    val modules: List<Module>? = null,
)

data class Module(val id: String?, val name: String, val version: String?)

/** `type` is "base", "update" or "dlc". */
data class InstalledApp(
    val titleId: String,
    val appId: String,
    val type: String,
    val versionCode: Long,
    val versionName: String? = null,
)

data class InstalledHomebrew(
    val id: String?,
    val name: String,
    val version: String? = null,
    val build: Long? = null,
    val source: String? = null,
)

/** The minutes by week (`Lantern.isoWeek()`), 12 weeks at most; `partial`: those the console does not know whole. */
data class Play(val firstWeek: String, val lastWeek: String, val partial: List<String>, val played: List<Minutes>)

data class Minutes(val titleId: String, val week: String, val minutes: Long)

/** `done` for a document sent, or a stop that the server was told; `agreement` is the one to keep now. */
class TelemetryResult(val done: Boolean, val agreement: ByteArray)

/**
 * After the handshake. `agreement`: the one kept, null when the user was never
 * asked. One of a newer version of the app plans nothing, and stays as it is.
 */
fun Client.planTelemetry(agreement: ByteArray?): TelemetryPlan {
    val fields = Fields(Native.clientPlanTelemetry(open(), agreement) ?: return TelemetryPlan(null, null))
    return TelemetryPlan(fields.choice(), fields.choice())
}

/** What the user ticked of `TelemetryPlan.ask`, or nothing when they refused, which is not asked again. */
fun Client.answerTelemetry(
    agreement: ByteArray?, sections: Set<TelemetrySection>, uses: Set<TelemetryUse>,
): ByteArray = Native.clientAnswerTelemetry(open(), agreement, sections.bits(), uses.bits())

/**
 * Sends what the user agreed to of `telemetry`, and removes the rest first;
 * `done` is false when nothing may leave, or when they stopped it all
 * elsewhere. `console` is an id of `Lantern.newConsoleId()`, drawn for this
 * server and this account and kept; `homebrew` is the app's own id.
 */
fun Client.sendTelemetry(agreement: ByteArray, console: String, homebrew: String, telemetry: Telemetry) =
    result(
        Native.clientSendTelemetry(
            open(), agreement, console, homebrew,
            app = texts(telemetry.appName, telemetry.appVersion),
            system = telemetry.system?.let { of ->
                texts(of.model, of.version, of.customName, of.customVersion, of.modules?.let { "true" }) +
                    flat(of.modules.orEmpty()) { texts(it.id, it.name, it.version) }
            },
            apps = telemetry.apps?.let { all ->
                flat(all) { texts(it.titleId, it.appId, it.type, "${it.versionCode}", it.versionName) }
            },
            homebrews = telemetry.homebrew?.let { all ->
                flat(all) { texts(it.id, it.name, it.version, it.build?.toString(), it.source) }
            },
            play = telemetry.play?.let { of ->
                texts(of.firstWeek, of.lastWeek, "${of.partial.size}", *of.partial.toTypedArray()) +
                    flat(of.played) { texts(it.titleId, it.week, "${it.minutes}") }
            },
            transfers = telemetry.transfers?.let { of ->
                texts(of.week) + flat(of.downloads) {
                    texts("${it.bytes}", "${it.lastedMillis}", *it.spent().map(Long::toString).toTypedArray()) +
                        texts(it.week, "${it.link.ordinal}", "${it.storage.ordinal}", it.bars?.toString())
                }
            },
        ),
    )

/**
 * Stops one use, and erases what the server kept for it. The agreement given
 * back has the stop, whatever the server answers: `done` false says that it was
 * not told, and is to be told again before anything else is sent.
 */
fun Client.stopTelemetry(agreement: ByteArray, console: String, homebrew: String, use: TelemetryUse) =
    result(Native.clientStopTelemetry(open(), agreement, console, homebrew, 0, use.bit))

/** The same for one section. */
fun Client.stopTelemetry(agreement: ByteArray, console: String, homebrew: String, section: TelemetrySection) =
    result(Native.clientStopTelemetry(open(), agreement, console, homebrew, section.bit, 0))

/** The same for all of it. */
fun Client.stopTelemetry(agreement: ByteArray, console: String, homebrew: String) =
    result(Native.clientStopTelemetry(open(), agreement, console, homebrew, 0, 0))

private fun result(texts: List<ByteArray>) = Fields(texts).run { TelemetryResult(flag(), bytes()) }

private fun <T> flat(all: List<T>, one: (T) -> Array<ByteArray?>): Array<ByteArray?> =
    all.flatMap { one(it).asList() }.toTypedArray()

private fun Fields.choice(): TelemetryChoice? {
    val given = flag()
    val sections = int()
    val uses = int()
    val choice = TelemetryChoice(
        TelemetrySection.entries.filter { sections and it.bit != 0 }.toSet(),
        TelemetryUse.entries.filter { uses and it.bit != 0 }.toSet(),
        historyWithoutLimit = flag(), historyDays = long(), rankingsAccounts = long(),
    )
    return choice.takeIf { given }
}
