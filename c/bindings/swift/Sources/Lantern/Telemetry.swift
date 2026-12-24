// What a console tells a server about itself, once its user agreed to it
// (SPEC.md 5.10): `planTelemetry` says what to ask, `answerTelemetry` makes the
// agreement, `sendTelemetry` sends what it allows, once a day at most, and
// `stopTelemetry` takes it back.
//
// The agreement is the JSON that the app keeps, for this server, this account
// and this app alone, and forgets when the user signs out. Every call that gives
// one gives the one to keep from then on, in place of the last.
import CLantern
import Foundation

public enum TelemetrySection: UInt32, CaseIterable {
    case system = 1
    case apps = 2
    case homebrew = 4
    case play = 8
    /// For an app that measures its downloads (`Transfers`): leave it out of the screen otherwise.
    case transfers = 16
}

public enum TelemetryUse: UInt32, CaseIterable {
    /// Shown to the administrators, console by console.
    case view = 1
    /// Counted with the other consoles'.
    case statistics = 2
    /// Chooses whom an administrator's message goes to.
    case messages = 4
    /// Counts the account's games in lists that every user of the server sees.
    case rankings = 8
    /// For the uses above, looks at its downloads too.
    case downloads = 16
    /// Keeps what changed, not only the last state.
    case history = 32
}

public struct TelemetryChoice: Equatable {
    public let sections: Set<TelemetrySection>
    public let uses: Set<TelemetryUse>
    /// With `.history`: kept with no limit, or for `historyDays`.
    public let historyWithoutLimit: Bool
    public let historyDays: UInt64
    /// With `.rankings`: how many accounts a game needs to be in a list.
    public let rankingsAccounts: UInt64

    /// Nil when `read` says that there is nothing.
    init?(_ read: (inout lantern_telemetry_choice) -> Bool) {
        var choice = lantern_telemetry_choice()
        choice.struct_size = MemoryLayout<lantern_telemetry_choice>.size
        guard read(&choice) else { return nil }
        sections = Set(bits: choice.sections)
        uses = Set(bits: choice.uses)
        historyWithoutLimit = choice.history_without_limit
        historyDays = choice.history_days
        rankingsAccounts = choice.rankings_accounts
    }
}

/// What to ask the user, and what may leave; nil for nothing. The screen that asks names the server, each
/// section, each use, how long the history is kept and from how many accounts a game is ranked, with nothing
/// ticked beforehand, and refusing as easy as accepting.
public struct TelemetryPlan: Equatable {
    public let ask: TelemetryChoice?
    public let send: TelemetryChoice?
}

/// What the console says; a section that could not be read stays nil, and an empty one is empty.
public struct Telemetry {
    public var appName: String
    public var appVersion: String
    public var system: SystemInfo?
    public var apps: [InstalledApp]?
    public var homebrew: [InstalledHomebrew]?
    public var play: Play?
    public var transfers: Transfers?

    public init(appName: String, appVersion: String) {
        self.appName = appName
        self.appVersion = appVersion
    }
}

/// `modules` nil: not known. The words are those of the platform's profile ("switch-oled", "atmosphere").
public struct SystemInfo {
    public var model: String
    public var version: String
    public var customName: String?
    public var customVersion: String?
    public var modules: [Module]?

    public init(model: String, version: String, customName: String? = nil, customVersion: String? = nil,
                modules: [Module]? = nil) {
        self.model = model
        self.version = version
        self.customName = customName
        self.customVersion = customVersion
        self.modules = modules
    }
}

public struct Module {
    public var id: String?
    public var name: String
    public var version: String?

    public init(id: String? = nil, name: String, version: String? = nil) {
        self.id = id
        self.name = name
        self.version = version
    }
}

/// `type` is "base", "update" or "dlc".
public struct InstalledApp {
    public var titleId: String
    public var appId: String
    public var type: String
    public var versionCode: UInt64
    public var versionName: String?

    public init(titleId: String, appId: String, type: String, versionCode: UInt64, versionName: String? = nil) {
        self.titleId = titleId
        self.appId = appId
        self.type = type
        self.versionCode = versionCode
        self.versionName = versionName
    }
}

public struct InstalledHomebrew {
    public var id: String?
    public var name: String
    public var version: String?
    public var build: UInt64?
    public var source: String?

    public init(id: String? = nil, name: String, version: String? = nil, build: UInt64? = nil,
                source: String? = nil) {
        self.id = id
        self.name = name
        self.version = version
        self.build = build
        self.source = source
    }
}

/// The minutes by week (`Lantern.isoWeek`), 12 weeks at most; `partial`: those the console does not know whole.
public struct Play {
    public var firstWeek: String
    public var lastWeek: String
    public var partial: [String]
    public var played: [Minutes]

    public init(firstWeek: String, lastWeek: String, partial: [String] = [], played: [Minutes]) {
        self.firstWeek = firstWeek
        self.lastWeek = lastWeek
        self.partial = partial
        self.played = played
    }
}

public struct Minutes {
    public var titleId: String
    public var week: String
    public var minutes: UInt64

    public init(titleId: String, week: String, minutes: UInt64) {
        self.titleId = titleId
        self.week = week
        self.minutes = minutes
    }
}

/// `done` for a document sent, or a stop that the server was told; `agreement` is the one to keep now.
public struct TelemetryResult {
    public let done: Bool
    public let agreement: Data
}

/// What the user stops.
public enum TelemetryStop {
    case all
    case section(TelemetrySection)
    case use(TelemetryUse)
}

extension Lantern {
    /// An id for this console (SPEC.md 5.10): draw one for each server and each account of it, and keep it.
    public static func newConsoleId() throws -> String {
        var error = newError()
        var out = [CChar](repeating: 0, count: Int(LANTERN_CONSOLE_ID_SIZE))
        try withRandom { try check(lantern_new_console_id($0, &out, &error), error) }
        return String(cString: out)
    }

    /// The ISO 8601 week of a day of the console's own time zone ("2026-W52"), nil for a day that is not.
    public static func isoWeek(year: Int32, month: UInt32, day: UInt32) -> String? {
        var out = [CChar](repeating: 0, count: Int(LANTERN_WEEK_SIZE))
        return lantern_iso_week(year, month, day, &out) ? String(cString: out) : nil
    }
}

/// The agreement that the app keeps, read for a call; nil for none.
private final class Agreement {
    let native: OpaquePointer?

    init(_ native: OpaquePointer?) {
        self.native = native
    }

    /// LANTERN_ABSENT, for one of a newer version of the app, is an error here: it is not to be written over.
    convenience init(json: Data?) throws {
        guard let json else {
            self.init(nil)
            return
        }
        var error = newError()
        var agreed: OpaquePointer?
        let status = json.withUnsafeBytes { raw in
            lantern_telemetry_agreement_read(raw.bindMemory(to: CChar.self).baseAddress, raw.count, nil, &agreed, &error)
        }
        if status == lantern_status(LANTERN_ABSENT) {
            lantern_error_set(&error, lantern_status(LANTERN_ERROR_UNSUPPORTED),
                              "an agreement kept by a newer version of the app")
            throw LanternError(error)
        }
        try check(status, error)
        self.init(agreed)
    }

    deinit {
        lantern_telemetry_agreement_free(native)
    }

    func json() throws -> Data {
        var error = newError()
        var text: OpaquePointer?
        try check(lantern_telemetry_agreement_write(native, nil, &text, &error), error)
        return take(text)
    }
}

/// C strings alive as long as this object.
private final class Texts {
    private var all: [UnsafeMutablePointer<CChar>] = []

    func callAsFunction(_ text: String?) -> UnsafePointer<CChar>? {
        guard let copy = text.flatMap({ strdup($0) }) else { return nil }
        all.append(copy)
        return UnsafePointer(copy)
    }

    deinit {
        all.forEach { free($0) }
    }
}

/// The document of `telemetry`, freed by the caller whatever is thrown.
private func fill(_ draft: inout OpaquePointer?, _ telemetry: Telemetry) throws {
    let text = Texts()
    try withExtendedLifetime(text) {
        var error = newError()
        var app = lantern_client_app_input()
        app.struct_size = MemoryLayout<lantern_client_app_input>.size
        app.name = text(telemetry.appName)
        app.version = text(telemetry.appVersion)
        try check(lantern_telemetry_draft_create(&app, nil, &draft, &error), error)
        if let of = telemetry.system {
            let modules = (of.modules ?? []).map {
                lantern_telemetry_module_input(id: text($0.id), name: text($0.name), version: text($0.version))
            }
            try modules.withUnsafeBufferPointer { list in
                var system = lantern_telemetry_system_input()
                system.struct_size = MemoryLayout<lantern_telemetry_system_input>.size
                system.model = text(of.model)
                system.version = text(of.version)
                system.custom_name = text(of.customName)
                system.custom_version = text(of.customVersion)
                system.has_modules = of.modules != nil
                system.modules = list.baseAddress
                system.module_count = list.count
                try check(lantern_telemetry_draft_set_system(draft, &system, &error), error)
            }
        }
        if let apps = telemetry.apps {
            let list = apps.map {
                lantern_telemetry_app_input(title_id: text($0.titleId), app_id: text($0.appId), type: text($0.type),
                                            version_code: $0.versionCode, version_name: text($0.versionName))
            }
            try check(lantern_telemetry_draft_set_apps(draft, list, list.count, &error), error)
        }
        if let homebrew = telemetry.homebrew {
            let list = homebrew.map {
                lantern_telemetry_homebrew_input(id: text($0.id), name: text($0.name), version: text($0.version),
                                                 has_build: $0.build != nil, build: $0.build ?? 0,
                                                 source: text($0.source))
            }
            try check(lantern_telemetry_draft_set_homebrew(draft, list, list.count, &error), error)
        }
        if let play = telemetry.play {
            let played = play.played.map {
                lantern_telemetry_minutes(title_id: text($0.titleId), week: text($0.week), minutes: $0.minutes)
            }
            let partial = play.partial.map { text($0) }
            try check(lantern_telemetry_draft_set_play(draft, play.firstWeek, play.lastWeek, partial, partial.count,
                                                       played, played.count, &error), error)
        }
        if let transfers = telemetry.transfers {
            let list = transfers.downloads.map { one in
                var native = one.native
                native.week = text(one.week)
                return native
            }
            try check(lantern_telemetry_draft_set_transfers(draft, transfers.week, list, list.count, &error), error)
        }
    }
}

extension Client {
    /// After the handshake. `agreement`: the one kept, nil when the user was never asked. One of a newer
    /// version of the app plans nothing, and stays as it is.
    public func planTelemetry(_ agreement: Data?) throws -> TelemetryPlan {
        let kept: Agreement
        do {
            kept = try Agreement(json: agreement)
        } catch let error as LanternError where error.status == lantern_status(LANTERN_ERROR_UNSUPPORTED) {
            return TelemetryPlan(ask: nil, send: nil)
        }
        return try withPlan(kept) { plan in
            TelemetryPlan(ask: TelemetryChoice { lantern_telemetry_plan_ask(plan, &$0) },
                          send: TelemetryChoice { lantern_telemetry_plan_send(plan, &$0) })
        }
    }

    /// What the user ticked of `TelemetryPlan.ask`, or nothing when they refused, which is not asked again.
    public func answerTelemetry(_ agreement: Data?, sections: Set<TelemetrySection>,
                                uses: Set<TelemetryUse>) throws -> Data {
        try withPlan(Agreement(json: agreement)) { plan in
            var error = newError()
            var given: OpaquePointer?
            try check(lantern_telemetry_plan_answer(plan, sections.bits, uses.bits, random, nil, &given, &error), error)
            return try Agreement(given).json()
        }
    }

    /// Sends what the user agreed to of `telemetry`, and removes the rest first; `done` is false when nothing
    /// may leave, or when they stopped it all elsewhere. `console` is an id of `Lantern.newConsoleId()`, drawn
    /// for this server and this account and kept; `homebrew` is the app's own id.
    public func sendTelemetry(_ agreement: Data, console: String, homebrew: String,
                              _ telemetry: Telemetry) throws -> TelemetryResult {
        let kept = try Agreement(json: agreement)
        var error = newError()
        var draft: OpaquePointer?
        defer { lantern_telemetry_draft_free(draft) }
        try fill(&draft, telemetry)
        var maySend = false
        try withPlan(kept) { try check(lantern_telemetry_plan_prepare($0, draft, &maySend, &error), error) }
        guard maySend else { return TelemetryResult(done: false, agreement: try kept.json()) }
        var entry: OpaquePointer?
        defer { lantern_telemetry_entry_free(entry) }
        let status = lantern_client_send_telemetry(client, console, homebrew,
                                                   lantern_telemetry_draft_document(draft), kept.native, nil, &entry,
                                                   &error)
        if status < 0 && error.effective_code == lantern_code(LANTERN_CODE_GONE) {
            // They stopped it all: nothing asks again (L-5.10-32)
            lantern_telemetry_agreement_stop_all(kept.native)
            return TelemetryResult(done: false, agreement: try kept.json())
        }
        try check(status, error)
        if entry != nil {
            lantern_telemetry_agreement_take(kept.native, entry) // what they stopped elsewhere
        }
        return TelemetryResult(done: true, agreement: try kept.json())
    }

    /// Stops one use, one section or all of it, and erases what the server kept for it. The agreement given
    /// back has the stop, whatever the server answers: `done` false says that it was not told, and is to be
    /// told again before anything else is sent.
    public func stopTelemetry(_ agreement: Data, console: String, homebrew: String,
                              _ what: TelemetryStop = .all) throws -> TelemetryResult {
        let kept = try Agreement(json: agreement)
        var word: UnsafePointer<CChar>? // the library's own
        switch what {
        case .all:
            lantern_telemetry_agreement_stop_all(kept.native)
        case .section(let section):
            lantern_telemetry_agreement_stop(kept.native, section.rawValue, 0)
            word = lantern_telemetry_section_word(section.rawValue)
        case .use(let use):
            lantern_telemetry_agreement_stop(kept.native, 0, use.rawValue)
            word = lantern_telemetry_use_word(use.rawValue)
        }
        var error = newError()
        let status = lantern_client_stop_telemetry(client, console, homebrew, word, &error)
        if status == lantern_status(LANTERN_ERROR_USAGE) {
            throw LanternError(error) // the caller's mistake, never the server's answer
        }
        return TelemetryResult(done: status == lantern_status(LANTERN_OK), agreement: try kept.json())
    }

    private func withPlan<R>(_ kept: Agreement, _ body: (OpaquePointer?) throws -> R) throws -> R {
        var error = newError()
        var plan: OpaquePointer?
        try check(lantern_client_plan_telemetry(client, kept.native, &plan, &error), error)
        defer { lantern_telemetry_plan_free(plan) }
        return try body(plan)
    }
}
