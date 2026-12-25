// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// Telemetry (SPEC.md § 5.10): what a console tells a server about itself, once its user agreed to it. Test vectors:
// vectors/telemetry.json.
//
// For an app, before it sends anything: PlanTelemetryOf says what to ask its user and what may leave, from what the
// server announces and from the TelemetryAgreement the app keeps; TelemetryPlan.Document makes what is sent, of what
// was agreed to and of nothing else. For whoever reads a document, MinutesPlayed tells what is not known from 0, and
// ReadTelemetry checks one as a server must. The calls are the client's (SendTelemetry and its neighbours); a
// server's side is server.TelemetryRecords.

// The sections and the uses this library knows, in the specification's order: a client neither sends nor agrees to
// another (L-5.10-4). One of TelemetryMainUses at least is needed: downloads and history only add to them.
// TelemetryRankedSections are all that the use `rankings` reads (L-5.10-44), RankingKinds the `kind` of a section that
// is a ranking (SPEC.md § 6.5).
var (
	TelemetrySections = []string{"system", "apps", "homebrew", "play", "transfers"}
	TelemetryUses     = []string{"view", "statistics", "messages", "rankings", "downloads", "history"}
	TelemetryMainUses = []string{"view", "statistics", "messages", "rankings"}

	TelemetryRankedSections = []string{"apps", "play"}
	RankingKinds            = []string{"most-played", "rising", "most-installed", "most-downloaded"}
)

const (
	// TelemetryWeeks is the weeks a document covers at most, WeekMinutes the minutes of one.
	TelemetryWeeks = 12
	WeekMinutes    = 7 * 24 * 60
	// NoLimit is the days of a history kept without a limit, which the screen says so (L-5.10-35).
	NoLimit = -1
)

var (
	// ConsentPattern is a telemetry document's `consent`, ConsoleIDPattern a console's id (SPEC.md § 5.10).
	ConsentPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	ConsoleIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
	profileToken     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	isoWeek          = regexp.MustCompile(`^([0-9]{4})-W([0-9]{2})$`)
)

// Weeks.

// WeekOf is the ISO 8601 week of a day, `2026-W52`: give the day in the console's own time zone.
func WeekOf(day time.Time) string {
	year, week := day.ISOWeek()
	return fmt.Sprintf("%04d-W%02d", year, week)
}

// WeekStart is the Monday of a week such as `2026-W52`, at midnight UTC; false when there is no such week.
func WeekStart(week string) (time.Time, bool) {
	m := isoWeek.FindStringSubmatch(week)
	if m == nil {
		return time.Time{}, false
	}
	year, _ := strconv.Atoi(m[1])
	number, _ := strconv.Atoi(m[2])
	fourth := time.Date(year, 1, 4, 0, 0, 0, 0, time.UTC) // always of the year's first week
	monday := fourth.AddDate(0, 0, 7*(number-1)-(int(fourth.Weekday())+6)%7)
	if year < 1 || WeekOf(monday) != week {
		return time.Time{}, false
	}
	return monday, true
}

// Played is the minutes of a game in a week. Known is false when they are not known, which is never to be shown nor
// counted as 0 (L-5.10-17); Whole is false when the week is covered in part only.
type Played struct {
	Minutes      int64
	Known, Whole bool
}

// MinutesPlayed is what a document says of a game in a week. A week it does not cover is not known (L-5.10-17).
func MinutesPlayed(document *Telemetry, titleID, week string) Played {
	if document == nil || document.Play == nil || !covers(document.Play.FirstWeek, document.Play.LastWeek, week) {
		return Played{}
	}
	played := Played{Known: true, Whole: !slices.Contains(document.Play.Partial, week)}
	for _, t := range document.Play.Titles {
		if t.TitleID == titleID {
			played.Minutes = t.Weeks[week]
			break
		}
	}
	return played
}

// covers is whether week is one of first to last, all of them weeks that exist.
func covers(first, last, week string) bool {
	from, ok1 := WeekStart(first)
	to, ok2 := WeekStart(last)
	day, ok3 := WeekStart(week)
	return ok1 && ok2 && ok3 && !day.Before(from) && !day.After(to)
}

// RankingOf is which of RankingKinds a section is, for an app that shows it under its own words, its first app being the
// first of the list. It is "" for any other, a kind of a later version included: a shelf like another, with its title
// (L-6.5-2). Keep the order of its Apps in both cases (L-6.5-1).
func RankingOf(section *Section) string {
	if section == nil || section.Kind == nil || !slices.Contains(RankingKinds, *section.Kind) {
		return ""
	}
	return *section.Kind
}

// TelemetryRead are the sections that these uses read: `rankings` without view, statistics nor messages reads two of
// them, and nothing else leaves nor is kept for it (L-5.10-44, L-5.10-45).
func TelemetryRead(uses []string) []string {
	if main := ordered(TelemetryMainUses, uses...); len(main) == 1 && main[0] == "rankings" {
		return slices.Clone(TelemetryRankedSections)
	}
	return slices.Clone(TelemetrySections)
}

// A document, checked.

// member is one a telemetry object may have: good is what its value must be.
type member struct {
	key      string
	required bool
	good     func(any) bool
}

func integerUpTo(value any, top int64) bool {
	n, ok := integerOf(value)
	return ok && n >= 0 && n <= top
}

// integerOf is an integer as LoadJSON gives it: 1.0 and 1e2 are none.
func integerOf(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(number), 10, 64)
	return n, err == nil
}

func isCount(value any) bool { return integerUpTo(value, 1<<53-1) }

func isPositive(value any) bool {
	n, _ := integerOf(value)
	return isCount(value) && n > 0
}

func textUpTo(limit int) func(any) bool {
	return func(value any) bool {
		s, ok := value.(string)
		return ok && len(s) <= limit && strings.TrimSpace(s) != "" && !strings.ContainsFunc(s, unicode.IsControl)
	}
}

func matching(match func(string) bool) func(any) bool {
	return func(value any) bool {
		s, ok := value.(string)
		return ok && match(s)
	}
}

func isList(value any) bool   { _, ok := value.([]any); return ok }
func isObject(value any) bool { _, ok := value.(map[string]any); return ok }

var (
	isVersion, isName = textUpTo(64), textUpTo(512)
	isToken           = matching(profileToken.MatchString)
	isCoreID          = matching(CoreIDPattern.MatchString)
	isHomebrew        = matching(IsHomebrewID)
	isWeek            = matching(func(s string) bool { _, ok := WeekStart(s); return ok })
	isSource          = matching(func(s string) bool { return s == "server" || s == "manual" })
)

// members are those of value that the specification defines, checked; the others are dropped (L-5.10-21).
func members(value any, where string, defined ...member) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, &DocumentError{Where: where, Reason: "not an object"}
	}
	out := map[string]any{}
	for _, m := range defined {
		got, present := object[m.key]
		switch {
		case !present && m.required:
			return nil, &DocumentError{Where: where, Reason: "no " + m.key}
		case !present:
		case !m.good(got):
			return nil, &DocumentError{Where: where + "." + m.key, Reason: "not of the form of SPEC.md § 5.10"}
		default:
			if number, ok := integerOf(got); ok { // one text for each number: -0 is 0
				got = json.Number(strconv.FormatInt(number, 10))
			}
			out[m.key] = got
		}
	}
	return out, nil
}

// each is a list whose items read gives, at most limit of them when it is not 0.
func each(value any, where string, limit int, read func(item any, at string) (map[string]any, error)) ([]any, error) {
	list, ok := value.([]any)
	if !ok {
		return nil, &DocumentError{Where: where, Reason: "not a list"}
	}
	if limit != 0 && len(list) > limit {
		return nil, &DocumentError{Where: where, Reason: fmt.Sprintf("above %d items", limit)}
	}
	out := make([]any, 0, len(list))
	for i, item := range list {
		got, err := read(item, fmt.Sprintf("%s[%d]", where, i))
		if err != nil {
			return nil, err
		}
		out = append(out, got)
	}
	return out, nil
}

// wordsOf is a list of lower-case words, each once.
func wordsOf(value any, where string) ([]string, error) {
	list, _ := value.([]any)
	out, seen := make([]string, 0, len(list)), map[string]bool{}
	for _, item := range list {
		word, _ := item.(string)
		if !WordPattern.MatchString(word) || seen[word] {
			return nil, &DocumentError{Where: where, Reason: "not lower-case words, each once"}
		}
		seen[word] = true
		out = append(out, word)
	}
	if !isList(value) || len(list) > 32 {
		return nil, &DocumentError{Where: where, Reason: "not a list of 32 at most"}
	}
	return out, nil
}

func anyOf(words []string) []any {
	out := make([]any, 0, len(words))
	for _, w := range words {
		out = append(out, w)
	}
	return out
}

// once refuses a list whose items hold the same key twice.
func once(items []any, key, where string) error {
	seen := map[any]bool{}
	for _, item := range items {
		id := item.(map[string]any)[key]
		if seen[id] {
			return &DocumentError{Where: where, Reason: "one " + key + " twice"}
		}
		seen[id] = true
	}
	return nil
}

func readTelemetrySystem(value any, where string) (any, error) {
	out, err := members(value, where, member{"model", false, isToken}, member{"version", false, isVersion},
		member{"custom", false, isObject}, member{"modules", false, isList})
	if err != nil {
		return nil, err
	}
	if custom, present := out["custom"]; present {
		if out["custom"], err = members(custom, where+".custom", member{"name", true, isToken}, member{"version", false, isVersion}); err != nil {
			return nil, err
		}
	}
	if modules, present := out["modules"]; present {
		out["modules"], err = each(modules, where+".modules", 64, func(item any, at string) (map[string]any, error) {
			return members(item, at, member{"name", true, isName}, member{"id", false, isHomebrew}, member{"version", false, isVersion})
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readTelemetryApps(value any, where string) (any, error) {
	out, err := each(value, where, 0, func(item any, at string) (map[string]any, error) {
		return members(item, at, member{"title_id", true, isCoreID}, member{"app_id", true, isCoreID},
			member{"type", true, matching(WordPattern.MatchString)}, member{"version_code", true, isCount},
			member{"version_name", false, isVersion})
	})
	if err != nil {
		return nil, err
	}
	return out, once(out, "app_id", where)
}

func readTelemetryHomebrew(value any, where string) (any, error) {
	return each(value, where, 0, func(item any, at string) (map[string]any, error) {
		out, err := members(item, at, member{"id", false, isHomebrew}, member{"name", false, isName},
			member{"version", false, isVersion}, member{"build", false, isCount}, member{"source", false, isSource})
		if err != nil {
			return nil, err
		}
		if out["id"] == nil && out["name"] == nil {
			return nil, &DocumentError{Where: at, Reason: "a homebrew has its id or, without one, its name"}
		}
		return out, nil
	})
}

func readTelemetryPlay(value any, where string) (any, error) {
	out, err := members(value, where, member{"first_week", true, isWeek}, member{"last_week", true, isWeek},
		member{"titles", true, isList}, member{"partial", false, isList})
	if err != nil {
		return nil, err
	}
	first, last := out["first_week"].(string), out["last_week"].(string)
	from, _ := WeekStart(first)
	to, _ := WeekStart(last)
	if to.Before(from) || !to.Before(from.AddDate(0, 0, 7*TelemetryWeeks)) {
		return nil, &DocumentError{Where: where, Reason: fmt.Sprintf("covers 1 to %d weeks, first_week to last_week", TelemetryWeeks)}
	}
	if partial, present := out["partial"].([]any); present {
		seen := map[string]bool{}
		for _, item := range partial {
			week, _ := item.(string)
			if !covers(first, last, week) || seen[week] {
				return nil, &DocumentError{Where: where + ".partial", Reason: "weeks that play covers, each once"}
			}
			seen[week] = true
		}
	}
	titles, err := each(out["titles"], where+".titles", 0, func(item any, at string) (map[string]any, error) {
		title, err := members(item, at, member{"title_id", true, isCoreID}, member{"weeks", true, isObject})
		if err != nil {
			return nil, err
		}
		weeks := map[string]any{}
		for week, minutes := range title["weeks"].(map[string]any) {
			if !covers(first, last, week) || !integerUpTo(minutes, WeekMinutes) {
				return nil, &DocumentError{Where: at + ".weeks", Reason: fmt.Sprintf("minutes, %d at most, by week that play covers", WeekMinutes)}
			}
			n, _ := integerOf(minutes)
			weeks[week] = json.Number(strconv.FormatInt(n, 10))
		}
		title["weeks"] = weeks
		return title, nil
	})
	if err != nil {
		return nil, err
	}
	out["titles"] = titles
	return out, once(titles, "title_id", where+".titles")
}

// readTelemetryTransfers leaves out a cause this library does not know, and a group of a link or a storage it does not
// know, and takes the rest (L-5.10-63).
func readTelemetryTransfers(value any, where string) (any, error) {
	out, err := members(value, where, member{"first_week", true, isWeek}, member{"last_week", true, isWeek}, member{"groups", true, isList})
	if err != nil {
		return nil, err
	}
	from, _ := WeekStart(out["first_week"].(string))
	to, _ := WeekStart(out["last_week"].(string))
	if to.Before(from) || !to.Before(from.AddDate(0, 0, 7*TransferWeeks)) {
		return nil, &DocumentError{Where: where, Reason: fmt.Sprintf("covers 1 to %d weeks, first_week to last_week", TransferWeeks)}
	}
	isWord := matching(WordPattern.MatchString)
	isBars := func(v any) bool { return integerUpTo(v, 3) }
	where += ".groups"
	groups, seen := []any{}, map[[2]any]bool{}
	for i, item := range out["groups"].([]any) {
		at := fmt.Sprintf("%s[%d]", where, i)
		group, err := members(item, at, member{"link", false, isWord}, member{"bars", false, isBars}, member{"storage", false, isWord},
			member{"downloads", true, isPositive}, member{"rate", true, isPositive}, member{"slowed_by", true, isObject})
		if err != nil {
			return nil, err
		}
		link, linked := group["link"].(string)
		storage, stored := group["storage"].(string)
		if linked && !slices.Contains(TransferLinks, link) || stored && !slices.Contains(TransferStorages, storage) {
			continue
		}
		if _, present := group["bars"]; present && link != "wifi" {
			return nil, &DocumentError{Where: at, Reason: "bars goes with the link wifi alone"}
		}
		causes, slowed := map[string]any{}, int64(0)
		for cause, n := range group["slowed_by"].(map[string]any) {
			if !WordPattern.MatchString(cause) || !isPositive(n) {
				return nil, &DocumentError{Where: at + ".slowed_by", Reason: "a number of downloads, 1 or more, by cause"}
			}
			if slices.Contains(SlowCauses, cause) {
				count, _ := integerOf(n)
				causes[cause], slowed = n, slowed+count // six numbers of 53 bits at most
			}
		}
		if downloads, _ := integerOf(group["downloads"]); slowed > downloads {
			return nil, &DocumentError{Where: at + ".slowed_by", Reason: "more downloads than the group has"}
		}
		if of := [2]any{group["link"], group["storage"]}; seen[of] {
			return nil, &DocumentError{Where: where, Reason: "one link and storage twice"}
		}
		seen[[2]any{group["link"], group["storage"]}] = true
		group["slowed_by"] = causes
		groups = append(groups, group)
	}
	out["groups"] = groups
	return out, nil
}

var telemetryReaders = map[string]func(value any, where string) (any, error){
	"system": readTelemetrySystem, "apps": readTelemetryApps, "homebrew": readTelemetryHomebrew, "play": readTelemetryPlay,
	"transfers": readTelemetryTransfers,
}

// ReadTelemetry is what a telemetry document says, checked as a server must (L-5.10-20) and without what SPEC.md
// § 5.10 does not define (L-5.10-21), its `schema` with them. value is as LoadJSON gives it; a *DocumentError, which
// names a field and never what it holds, when it is no such document.
func ReadTelemetry(value any) (map[string]any, error) {
	const where = "telemetry"
	out, err := members(value, where, member{"consent", true, matching(ConsentPattern.MatchString)}, member{"uses", true, isList},
		member{"app", true, isObject}, member{"refused", false, isList})
	if err != nil {
		return nil, err
	}
	given := value.(map[string]any)
	uses, err := wordsOf(out["uses"], where+".uses")
	if err != nil {
		return nil, err
	}
	if !share(uses, TelemetryMainUses) {
		return nil, &DocumentError{Where: where + ".uses", Reason: "one of view, statistics, messages and rankings at least"}
	}
	if slices.Contains(uses, "rankings") {
		accounts := given["rankings_accounts"]
		if !isPositive(accounts) {
			return nil, &DocumentError{Where: where + ".rankings_accounts", Reason: "rankings needs the number of accounts its user was told"}
		}
		out["rankings_accounts"] = accounts
	}
	if slices.Contains(uses, "history") {
		days, present := given["history_days"]
		if !present || (days != nil && !isPositive(days)) {
			return nil, &DocumentError{Where: where + ".history_days", Reason: "history needs the days its user was told, or null without a limit"}
		}
		out["history_days"] = days
	}
	refused := []string{}
	if list, present := out["refused"]; present {
		if refused, err = wordsOf(list, where+".refused"); err != nil {
			return nil, err
		}
	}
	out["refused"] = anyOf(refused)
	if out["app"], err = members(out["app"], where+".app", member{"name", true, isName}, member{"version", true, isName}); err != nil {
		return nil, err
	}
	for _, section := range TelemetrySections {
		got, present := given[section]
		if !present {
			continue
		}
		if slices.Contains(refused, section) {
			return nil, &DocumentError{Where: where + "." + section, Reason: "both sent and refused"}
		}
		if out[section], err = telemetryReaders[section](got, where+"."+section); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// share is whether two lists have an item in common.
func share(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool { return slices.Contains(b, x) })
}

// The agreement.

// NewConsoleID draws a console's id (L-5.10-19), of 128 random bits. Draw one for each server and each account of it,
// never from the hardware nor from the account, and keep it; the apps of one author may share it on one console.
func NewConsoleID() string { return base64.RawURLEncoding.EncodeToString(rnd.Bytes(16)) }

// longerHistory is whether a history of a days is longer than one of b.
func longerHistory(a, b int64) bool { return b != NoLimit && (a == NoLimit || a > b) }

// TelemetryChoice is sections and uses. HistoryDays counts only with the use `history`: the days it is kept, NoLimit
// without a limit, 0 when there is none. RankingsAccounts counts only with the use `rankings`: how many accounts a game
// needs to be in a list that every user of the server sees, 0 when there is none. The screen says both, and at 1 or 2
// that others may guess who plays (L-5.10-58).
type TelemetryChoice struct {
	Sections, Uses   []string
	HistoryDays      int64
	RankingsAccounts int64
}

func (c TelemetryChoice) has(use string) bool { return slices.Contains(c.Uses, use) }

// TelemetryAgreement is what a user agreed to, for one server, one account and one app: what the app keeps (it is
// written as JSON), and nobody else's (L-5.10-13). Told is what the screen named, Accepted what they accepted of it,
// Consent the word drawn when they did, "" before. The zero value is that of a user who was never asked.
//
// It is made by TelemetryPlan.Answered, and changed by Without, Taking and Ended: it never grows otherwise. Forget it
// when the user signs out (§ 5.10): pairing again asks again.
type TelemetryAgreement struct {
	Consent  string
	Told     TelemetryChoice
	Accepted TelemetryChoice
}

// Without is the agreement once its user stopped these uses or sections: they are not asked again. Tell the server
// too, before anything else is sent: client.StopTelemetry (L-5.10-11, L-5.10-12).
func (a TelemetryAgreement) Without(choices ...string) TelemetryAgreement {
	left := func(words []string) []string {
		return slices.DeleteFunc(slices.Clone(words), func(w string) bool { return slices.Contains(choices, w) })
	}
	a.Accepted.Sections, a.Accepted.Uses = left(a.Accepted.Sections), left(a.Accepted.Uses)
	if !a.Accepted.has("history") {
		a.Accepted.HistoryDays = 0
	}
	if !a.Accepted.has("rankings") {
		a.Accepted.RankingsAccounts = 0
	}
	return a
}

// Ended is the agreement once its user stopped it all, here or elsewhere: the server's 410 says so (ErrGone,
// L-5.10-32).
func (a TelemetryAgreement) Ended() TelemetryAgreement {
	return a.Without(slices.Concat(a.Accepted.Sections, a.Accepted.Uses)...)
}

// Taking is the agreement with what its user stopped at the server, as the entry says: their own choice too
// (L-5.10-32).
func (a TelemetryAgreement) Taking(entry *TelemetryEntry) TelemetryAgreement {
	return a.Without(entry.Stopped...)
}

func (c TelemetryChoice) document() map[string]any {
	out := map[string]any{"sections": anyOf(c.Sections), "uses": anyOf(c.Uses)}
	switch c.HistoryDays {
	case 0:
	case NoLimit:
		out["history_days"] = nil
	default:
		out["history_days"] = c.HistoryDays
	}
	if c.RankingsAccounts > 0 {
		out["rankings_accounts"] = c.RankingsAccounts
	}
	return out
}

// MarshalJSON writes the agreement, to keep it on the device.
func (a TelemetryAgreement) MarshalJSON() ([]byte, error) {
	out := a.Accepted.document()
	out["schema"], out["told"] = int64(Schema), a.Told.document()
	if a.Consent != "" {
		out["consent"] = a.Consent
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads what MarshalJSON wrote; a *DocumentError otherwise. It is a *NewerSchemaError (ErrNewerSchema)
// for what a newer version wrote: nothing is agreed then, and it is not to be written over.
func (a *TelemetryAgreement) UnmarshalJSON(data []byte) error {
	const where = "agreement"
	value, err := LoadJSON(data, LoadOptions{Where: where})
	if err != nil {
		return err
	}
	isDays := func(v any) bool { return v == nil || isCount(v) }
	defined := []member{{"sections", true, isList}, {"uses", true, isList}, {"history_days", false, isDays},
		{"rankings_accounts", false, isPositive}}
	doc, err := members(value, where, append(defined, member{"told", true, isObject}, member{"schema", false, isCount},
		member{"consent", false, matching(ConsentPattern.MatchString)})...)
	if err != nil {
		return err
	}
	if schema, _ := integerOf(doc["schema"]); schema > Schema {
		return &NewerSchemaError{What: "telemetry agreement", Schema: schema}
	}
	told, err := members(doc["told"], where+".told", defined...)
	if err != nil {
		return err
	}
	choice := func(doc map[string]any, where string) (c TelemetryChoice, err error) {
		if c.Sections, err = wordsOf(doc["sections"], where+".sections"); err != nil {
			return c, err
		}
		if days, present := doc["history_days"]; present && days == nil {
			c.HistoryDays = NoLimit
		} else {
			c.HistoryDays, _ = integerOf(days)
		}
		c.RankingsAccounts, _ = integerOf(doc["rankings_accounts"])
		c.Uses, err = wordsOf(doc["uses"], where+".uses")
		return c, err
	}
	var out TelemetryAgreement
	out.Consent, _ = doc["consent"].(string)
	if out.Accepted, err = choice(doc, where); err != nil {
		return err
	}
	if out.Told, err = choice(told, where+".told"); err != nil {
		return err
	}
	if _, present := told["history_days"]; !present {
		out.Told.HistoryDays = out.Accepted.HistoryDays
	}
	if _, present := told["rankings_accounts"]; !present {
		out.Told.RankingsAccounts = out.Accepted.RankingsAccounts
	}
	*a = out
	return nil
}

// TelemetryPlan is what PlanTelemetry found: Ask, what to ask the user, nil when there is nothing to; Send, what may
// leave, nil when nothing may; Refused, the sections the server wants that they were asked for and refused.
type TelemetryPlan struct {
	Ask, Send *TelemetryChoice
	Refused   []string
	Agreed    TelemetryAgreement
}

// ordered is what some holds of every, in its order.
func ordered(every []string, some ...string) []string {
	out := []string{}
	for _, x := range every {
		if slices.Contains(some, x) {
			out = append(out, x)
		}
	}
	return out
}

// PlanTelemetry is what an app asks its user, and what it may send (L-5.10-4, L-5.10-6, L-5.10-10), from the
// handshake's `telemetry` (nil without), from `limits.telemetry_history_days` (NoLimit when it is absent), from
// `limits.rankings_accounts` (0 when it is absent: read as 1, never as a safer number, L-5.10-47), and from the
// agreement it kept, its zero value before the first. PlanTelemetryOf takes the handshake itself.
//
// Rankings of fewer accounts than its user was told are asked again, alone, and left out of what is sent until they
// answer (L-5.10-50).
func PlanTelemetry(telemetry *HandshakeTelemetry, historyDays, rankingsAccounts int64, agreed TelemetryAgreement) TelemetryPlan {
	rankingsAccounts = max(rankingsAccounts, 1)
	var wanted, offered []string
	if telemetry != nil {
		wanted, offered = ordered(TelemetrySections, telemetry.Sections...), ordered(TelemetryUses, telemetry.Uses...)
	}
	told, accepted := agreed.Told, agreed.Accepted
	refused := []string{}
	ask := TelemetryChoice{Sections: []string{}, Uses: []string{}}
	for _, s := range wanted {
		if !slices.Contains(told.Sections, s) {
			ask.Sections = append(ask.Sections, s)
		} else if !slices.Contains(accepted.Sections, s) {
			refused = append(refused, s)
		}
	}
	plan := TelemetryPlan{Refused: refused, Agreed: agreed}
	if !share(offered, TelemetryMainUses) {
		return plan
	}
	fewer := accepted.has("rankings") && rankingsAccounts < orMost(accepted.RankingsAccounts)
	uses := []string{} // those that may leave
	for _, u := range offered {
		longer := u == "history" && accepted.has(u) && longerHistory(historyDays, accepted.HistoryDays) &&
			longerHistory(historyDays, told.HistoryDays) // not again what they refused
		lower := u == "rankings" && fewer && rankingsAccounts < orMost(told.RankingsAccounts) // nor here
		if !told.has(u) || longer || lower {
			ask.Uses = append(ask.Uses, u)
		}
		if accepted.has(u) && (u != "rankings" || !fewer) {
			uses = append(uses, u)
		}
	}
	if ask.has("history") {
		ask.HistoryDays = historyDays
	}
	if ask.has("rankings") {
		ask.RankingsAccounts = rankingsAccounts
	}
	if len(ask.Sections) > 0 || len(ask.Uses) > 0 {
		plan.Ask = &ask
	}
	send := TelemetryChoice{Sections: ordered(ordered(wanted, accepted.Sections...), TelemetryRead(uses)...), Uses: uses}
	if send.has("history") {
		send.HistoryDays = accepted.HistoryDays
	}
	if send.has("rankings") {
		send.RankingsAccounts = accepted.RankingsAccounts
	}
	if agreed.Consent != "" && share(send.Uses, TelemetryMainUses) {
		plan.Send = &send
	}
	return plan
}

// orMost is a number of accounts, or more than any when it is not known (0).
func orMost(accounts int64) int64 {
	if accounts == 0 {
		return math.MaxInt64
	}
	return accounts
}

// PlanTelemetryOf is PlanTelemetry for the handshake a client read: nothing is asked nor sent where the family is
// at 0.
func PlanTelemetryOf(hello *Handshake, agreed TelemetryAgreement) TelemetryPlan {
	if hello == nil || hello.Features["telemetry"] != Schema {
		return PlanTelemetry(nil, NoLimit, 0, agreed)
	}
	days, accounts := int64(NoLimit), int64(0)
	if l := hello.Limits; l != nil && l.TelemetryHistoryDays != nil {
		days = *l.TelemetryHistoryDays
	}
	if l := hello.Limits; l != nil && l.RankingsAccounts != nil {
		accounts = *l.RankingsAccounts
	}
	return PlanTelemetry(hello.Telemetry, days, accounts, agreed)
}

// Answered is the agreement once the user answered what Ask named: with sections and uses, what they accepted of it;
// with neither, they refused, and are not asked again (L-5.10-9). What they agreed to before stands. An error when
// there was nothing to ask, or for what they were not asked.
//
// The screen names the server, each section, each use, how long a history is kept, who reads it, and for the rankings
// that every user sees them and how many accounts a game needs (L-5.10-58); no choice is shown as already made; and
// refusing is on it too, in one act, with the same weight (L-5.10-6 to L-5.10-8).
func (p TelemetryPlan) Answered(sections, uses []string) (TelemetryAgreement, error) {
	if p.Ask == nil {
		return p.Agreed, errors.New("lantern: there was nothing to ask")
	}
	if !within(sections, p.Ask.Sections) || !within(uses, p.Ask.Uses) {
		return p.Agreed, errors.New("lantern: only what the user was asked can be agreed to")
	}
	add := func(old TelemetryChoice, sections, uses []string) TelemetryChoice {
		out := TelemetryChoice{Sections: ordered(TelemetrySections, slices.Concat(old.Sections, sections)...),
			Uses: ordered(TelemetryUses, slices.Concat(old.Uses, uses)...), HistoryDays: old.HistoryDays,
			RankingsAccounts: old.RankingsAccounts}
		if slices.Contains(uses, "history") {
			out.HistoryDays = p.Ask.HistoryDays
		}
		if slices.Contains(uses, "rankings") {
			out.RankingsAccounts = p.Ask.RankingsAccounts
		}
		return out
	}
	out := TelemetryAgreement{Consent: p.Agreed.Consent, Told: add(p.Agreed.Told, p.Ask.Sections, p.Ask.Uses),
		Accepted: add(p.Agreed.Accepted, sections, uses)}
	if len(sections) > 0 || len(uses) > 0 { // drawn each time they agree to something, and only then (L-5.10-14)
		out.Consent = base64.RawURLEncoding.EncodeToString(rnd.Bytes(16))
	}
	return out, nil
}

func within(some, every []string) bool {
	return !slices.ContainsFunc(some, func(x string) bool { return !slices.Contains(every, x) })
}

// TelemetryContent is what an app read of its console. A section that it could not read stays nil, which says that it
// is not known; one with nothing in it is an empty list (L-5.10-16).
type TelemetryContent struct {
	System   *TelemetrySystem
	Apps     []TelemetryApp
	Homebrew []TelemetryHomebrew
	Play     *TelemetryPlay
	// Transfers is what slowed the downloads: TransfersOf makes it.
	Transfers *TelemetryTransfers
}

// Document is the document to send, of what the plan lets leave and of nothing else: a section of content that its
// user did not agree to, or that the server does not want, is left out, and so is a field that SPEC.md § 5.10 does not
// define. It is nil, without an error, when nothing may be sent; a *DocumentError for what a server would refuse.
//
// Never put in it a day or an hour, a user's name or which user played, a serial number, an address, a region, a
// language or the space left (L-5.10-18).
func (p TelemetryPlan) Document(app ClientApp, content TelemetryContent) (*Telemetry, error) {
	if p.Send == nil || p.Agreed.Consent == "" {
		return nil, nil
	}
	schema := int64(Schema)
	made := Telemetry{Schema: &schema, Consent: p.Agreed.Consent, Uses: slices.Clone(p.Send.Uses),
		Refused: append([]string{}, p.Refused...), App: app}
	if p.Send.has("history") {
		if p.Send.HistoryDays == NoLimit {
			made.Nulls = map[string]bool{"history_days": true}
		} else {
			days := p.Send.HistoryDays
			made.HistoryDays = &days
		}
	}
	if p.Send.has("rankings") {
		accounts := p.Send.RankingsAccounts
		made.RankingsAccounts = &accounts
	}
	for _, section := range p.Send.Sections {
		switch section {
		case "system":
			made.System = content.System
		case "apps":
			made.Apps = content.Apps
		case "homebrew":
			made.Homebrew = content.Homebrew
		case "play":
			made.Play = content.Play
		case "transfers":
			made.Transfers = content.Transfers
		}
	}
	return p.Check(&made)
}

// Check is a document as it may leave: checked again against the agreement and what the server announces, and without
// what SPEC.md § 5.10 does not define. An error when nothing may be sent, when the document goes beyond what was
// agreed to, or (a *DocumentError) when a server would refuse it. The client does it for each document it sends.
func (p TelemetryPlan) Check(document *Telemetry) (*Telemetry, error) {
	if p.Send == nil {
		return nil, errors.New("lantern: no telemetry leaves: the server does not offer it, or its user did not agree")
	}
	raw, err := document.MarshalJSON()
	if err != nil {
		return nil, err
	}
	value, err := LoadJSON(raw, LoadOptions{Where: "telemetry"})
	if err != nil {
		return nil, err
	}
	doc, err := ReadTelemetry(value)
	if err != nil {
		return nil, err
	}
	days, _ := integerOf(doc["history_days"])
	if doc["history_days"] == nil {
		days = NoLimit
	}
	beyond := doc["consent"] != p.Agreed.Consent || !within(document.Uses, p.Send.Uses) ||
		(slices.Contains(document.Uses, "history") && longerHistory(days, p.Send.HistoryDays))
	if slices.Contains(document.Uses, "rankings") {
		accounts, _ := integerOf(doc["rankings_accounts"])
		beyond = beyond || accounts != p.Send.RankingsAccounts
	}
	read := TelemetryRead(document.Uses)
	for _, section := range TelemetrySections {
		_, sent := doc[section]
		beyond = beyond || (sent && (!slices.Contains(p.Send.Sections, section) || !slices.Contains(read, section)))
	}
	if beyond {
		return nil, errors.New("lantern: this telemetry is not what its user agreed to: make it with TelemetryPlan.Document")
	}
	doc["schema"] = int64(Schema)
	if raw, err = json.Marshal(doc); err != nil {
		return nil, err
	}
	return Parse[Telemetry](raw)
}
