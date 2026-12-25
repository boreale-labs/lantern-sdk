// The shelves of a library, and the lists of games among them (SPEC.md 6.5).
import CLantern
import Foundation

/// Which list of games a section is (LANTERN_RANKING_*).
public enum Ranking: UInt32 {
    /// A shelf like another, a kind of list of a later version included: show it under its `title`.
    case none = 0
    case mostPlayed = 1
    case rising = 2
    case mostInstalled = 4
    case mostDownloaded = 8
}

/// A shelf: its apps' ids, in the order to keep. A ranking may be shown under the app's own words, its first
/// app being the first of the list; `firstWeek` and `lastWeek` ("2026-W51") are what it counts, `calculated`
/// its day, each "" when the server does not say.
public struct Section {
    public let id: String
    public let title: String
    public let ranking: Ranking
    public let firstWeek: String
    public let lastWeek: String
    public let calculated: String
    public let apps: [String]

    init(_ section: OpaquePointer?) {
        let period = lantern_section_get_period(section)
        id = string(lantern_section_get_id(section))
        title = string(lantern_section_get_title(section))
        ranking = Ranking(rawValue: UInt32(lantern_section_ranking(section))) ?? .none
        firstWeek = period == nil ? "" : string(lantern_section_period_get_first_week(period))
        lastWeek = period == nil ? "" : string(lantern_section_period_get_last_week(period))
        calculated = string(lantern_section_get_calculated(section))
        apps = (0..<lantern_section_get_apps_count(section)).map {
            string(lantern_section_get_apps_at(section, $0))
        }
    }
}

extension Client {
    /// GET /sections (SPEC.md 6.5); nil for a document of a newer schema.
    public func sections() throws -> [Section]? {
        var error = newError()
        var sections: OpaquePointer?
        let status = lantern_client_sections(client, &sections, &error)
        if status == lantern_status(LANTERN_ABSENT) {
            return nil
        }
        try check(status, error)
        defer { lantern_sections_free(sections) }
        return (0..<lantern_sections_get_sections_count(sections)).map {
            Section(lantern_sections_get_sections_at(sections, $0))
        }
    }
}
