// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a server keeps of its accounts' telemetry (SPEC.md § 5.10), and the rules it keeps it by.
//
// A TelemetryStore holds it: MemoryTelemetry in memory, sqlitestore.Telemetry in a file. TelemetrySettings is what
// the server's owner decides: the sections it wants, the uses it makes of them, none by default, and how long.
// TelemetryRecords does the protocol's work on a store: what is in effect, what was stopped, the history, and what
// goes by itself; a server's own pages read telemetry with the methods of Server.Telemetry.

// telemetryMost is the largest `limits.telemetry_size`.
const telemetryMost = 4 << 20

// telemetryParts are the parts of a document whose changes a history holds; it holds `play` by week.
var telemetryParts = []string{"app", "system", "apps", "homebrew"}

// TelemetrySettings are what the server's owner decides of telemetry (L-5.10-3). Zero values are the defaults.
type TelemetrySettings struct {
	// Sections are those the server wants: all of them when nil.
	Sections []string
	// Uses are what it does with them, each of which it must name and none that it does not make (L-5.10-2). Without
	// one, telemetry is off.
	Uses []string
	// Size is `limits.telemetry_size`, in bytes: 64 KiB to 4 MiB, default 1 MiB.
	Size int
	// Days is `limits.telemetry_days`, how long the last document of a console is kept: 30 to 366, default 180.
	Days int
	// HistoryDays is `limits.telemetry_history_days`: 1 or more, default 365, lantern.NoLimit to keep a history
	// without a limit.
	HistoryDays int64
	// RankingsAccounts is `limits.rankings_accounts`, with the use `rankings`: how many accounts a game needs to be in a
	// list, 1 or more, default 5. 1 suits people who know each other, 10 is advised where they do not. Who agreed to a
	// higher number is not counted until they agree again (L-5.10-49).
	RankingsAccounts int
	// Rankings are the lists given, of lantern.RankingKinds: all of them when nil.
	Rankings []string
	// Unranked are the games that no list shows.
	Unranked []Game
	// Entries is how many an account may have, one for each console and app (default 64): 413 beyond, and none is
	// dropped.
	Entries int
	// What the server asks for (L-5.10-65 to L-5.10-83): Required, the sections and uses without which no device
	// uses the server, and Proposed, those a client may show as already chosen, saying that the server proposes them.
	// Both are empty by default, and stay so until the owner sets them (L-5.10-67): every choice is then optional, as
	// before. Each names sections and uses that the server offers, none is in both, and Required holds one of view,
	// statistics, messages and rankings at least (L-5.10-68). An app that does not know `asks` cannot pair with a
	// server that requires something: its owner chose so. In European law a box ticked in advance is no consent, nor
	// is one that access depends on: these are the owner's to decide, and to answer for.
	Required, Proposed []string
	// HeldFrom, in UTC: the devices paired by then are held to what is required only from then; give it where a
	// choice becomes required on a server that already has devices (L-5.10-78). The zero time is none.
	HeldFrom time.Time
}

// telemetryGrace is what a device has to send its first entry, once paired, before it may be held (L-5.10-77).
const telemetryGrace = 24 * time.Hour

// asksChosen is (required, proposed) as `asks` gives them, in the text's order; an error when the owner's choices do
// not stand: one that the server does not offer, one in both, or a required without a main use (L-5.10-68).
func asksChosen(required, proposed, sections, uses []string) ([]string, []string, error) {
	offered := common(slices.Concat(lantern.TelemetrySections, lantern.TelemetryUses), slices.Concat(sections, uses))
	for _, choice := range slices.Concat(required, proposed) {
		if !slices.Contains(offered, choice) {
			return nil, nil, fmt.Errorf("lantern: telemetry required and proposed are among the sections and uses that the server offers, not %q", choice)
		}
	}
	for _, choice := range required {
		if slices.Contains(proposed, choice) {
			return nil, nil, fmt.Errorf("lantern: a telemetry choice is required or proposed, not both: %q", choice)
		}
	}
	if len(required) > 0 && len(common(lantern.TelemetryMainUses, required)) == 0 {
		return nil, nil, errors.New("lantern: telemetry required holds view, statistics, messages or rankings: a document needs one")
	}
	return common(offered, required), common(offered, proposed), nil
}

// asksLacking are the required uses that a pairing request's `agreed` lacks (L-5.10-73); a section never is
// (L-5.10-74).
func asksLacking(required, agreed []string) []string {
	return slices.DeleteFunc(common(lantern.TelemetryUses, required), func(use string) bool { return slices.Contains(agreed, use) })
}

// asksMet is whether a device meets what its server requires, by the entries that it sent last, as kept: one at
// least, each with every required use in effect and no required section refused or stopped (L-5.10-75).
func asksMet(required []string, entries []StoredTelemetry) bool {
	for _, e := range entries {
		for _, choice := range required {
			if slices.Contains(lantern.TelemetryUses, choice) && !slices.Contains(e.Uses, choice) {
				return false
			}
			if slices.Contains(lantern.TelemetrySections, choice) && (slices.Contains(e.Refused, choice) || slices.Contains(e.Stopped, choice)) {
				return false
			}
		}
	}
	return len(entries) > 0
}

// asksHeld is whether a server may hold a device (L-5.10-77, L-5.10-82, L-5.10-83): never one that meets what is
// required, one whose token has not the scope `account`, which can send no entry, one paired by heldFrom before that
// time (the zero time: none), nor one without an entry within a day of its pairing.
func asksHeld(required []string, entries []StoredTelemetry, paired, now, heldFrom time.Time, account bool) bool {
	if len(required) == 0 || !account || asksMet(required, entries) {
		return false
	}
	if !heldFrom.IsZero() && !paired.After(heldFrom) && now.Before(heldFrom) {
		return false
	}
	return len(entries) > 0 || now.Sub(paired) >= telemetryGrace
}

func (t TelemetrySettings) withDefaults() (TelemetrySettings, error) {
	if t.Sections == nil {
		t.Sections = lantern.TelemetrySections
	}
	if t.Rankings == nil {
		t.Rankings = lantern.RankingKinds
	}
	for _, f := range []struct {
		what        string
		some, every []string
	}{{"sections", t.Sections, lantern.TelemetrySections}, {"uses", t.Uses, lantern.TelemetryUses}, {"rankings", t.Rankings, lantern.RankingKinds}} {
		for _, x := range f.some {
			if !slices.Contains(f.every, x) {
				return t, fmt.Errorf("lantern: telemetry %s are of %v, not %q", f.what, f.every, x)
			}
		}
	}
	t.Sections = common(lantern.TelemetrySections, t.Sections)
	t.Uses = common(lantern.TelemetryUses, t.Uses)
	t.Rankings, t.Unranked = common(lantern.RankingKinds, t.Rankings), slices.Clone(t.Unranked)
	var err error
	if t.Required, t.Proposed, err = asksChosen(t.Required, t.Proposed, t.Sections, t.Uses); err != nil {
		return t, err
	}
	t.HeldFrom = t.HeldFrom.UTC()
	if len(t.Uses) > 0 && len(common(lantern.TelemetryMainUses, t.Uses)) == 0 {
		return t, errors.New("lantern: telemetry uses hold view, statistics, messages or rankings: the others only add to them")
	}
	if t.ranks() && len(common(lantern.TelemetryRankedSections, t.Sections)) == 0 {
		return t, errors.New("lantern: telemetry sections hold play or apps for the use rankings, which reads no other")
	}
	for _, f := range []struct {
		v   *int
		def int
	}{{&t.Size, 1 << 20}, {&t.Days, 180}, {&t.Entries, 64}, {&t.RankingsAccounts, 5}} {
		if *f.v == 0 {
			*f.v = f.def
		}
	}
	if t.HistoryDays == 0 {
		t.HistoryDays = 365
	}
	if t.Size < 1<<16 || t.Size > telemetryMost || t.Days < 30 || t.Days > 366 || t.Entries < 1 || t.RankingsAccounts < 1 ||
		(t.HistoryDays < 1 && t.HistoryDays != lantern.NoLimit) {
		return t, errors.New("lantern: telemetry settings: Size is 64 KiB to 4 MiB, Days 30 to 366, HistoryDays 1 or more or lantern.NoLimit, Entries and RankingsAccounts 1 or more (SPEC.md § 5.10)")
	}
	return t, nil
}

// ranks is whether the use `rankings` is made of it.
func (t TelemetrySettings) ranks() bool { return slices.Contains(t.Uses, "rankings") }

// TelemetryKey is what an entry is of: an account, one of its consoles, an app.
type TelemetryKey struct {
	User, Console, Homebrew string
}

// StoredTelemetry is an entry as a TelemetryStore keeps it, without its document.
type StoredTelemetry struct {
	TelemetryKey
	Platform string
	// Consent names the agreement it was sent under.
	Consent  string
	Received time.Time // UTC, to the minute
	// Device is the name of the device that sent it, DeviceID its id.
	Device, DeviceID string
	// Uses are those in effect, Sections those kept, Refused those its user refused, Stopped what they stopped since.
	Uses, Sections, Refused, Stopped []string
	// Size is the document's, in bytes, and HistorySize the history's.
	Size, HistorySize int64
	// Since is the first day of its history (`2026-12-21`), empty when it has none.
	Since string
	// HistoryDays is what its user agreed to: lantern.NoLimit without a limit, 0 without a history.
	HistoryDays int64
	// RankingsAccounts is the number of accounts its user was told: 0 without the use `rankings`.
	RankingsAccounts int64
	// Seq is the order it was received in, which the store gives.
	Seq int64
}

// TelemetryHistory is what changed on a console, by the day the server learned of it (L-5.10-38).
type TelemetryHistory struct {
	// Changes are the oldest first.
	Changes []TelemetryChange `json:"changes"`
	// Play is the minutes by game of each week that was over: a week that is not in it is not known, never 0.
	Play map[string]map[string]int64 `json:"play"`
}

// TelemetryChange is a change of a part of the document (`app`, `system`, `apps` or `homebrew`): of one of its items,
// what it was and what it became, either of them absent. Known is false, and neither is there, from when the part is
// not known any more; it is nil otherwise.
type TelemetryChange struct {
	Day    string          `json:"day"`
	Part   string          `json:"part"`
	Known  *bool           `json:"known,omitempty"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

// TelemetryStore is where a server keeps its accounts' telemetry (Options.Telemetry): an entry for each account,
// console and app, its document, its history, and the agreements that ended. It keeps them and applies none of the
// protocol's rules, which TelemetryRecords does under its own lock. A document and a history are JSON, given back as
// they came. MemoryTelemetry holds them in memory, sqlitestore.Telemetry in a file.
type TelemetryStore interface {
	// Entries are the account's, or everyone's when user is empty, the first received first.
	Entries(ctx context.Context, user string) ([]StoredTelemetry, error)
	// Document is an entry's, as saved; nil without such an entry.
	Document(ctx context.Context, key TelemetryKey) ([]byte, error)
	// History is an entry's; nil when it has none.
	History(ctx context.Context, key TelemetryKey) ([]byte, error)
	// Save keeps an entry whole, in place of the one of the same key, and forgets that an agreement had ended for it;
	// a nil history is none. It gives the entry with its Seq: 0 asks for the next one, which the store never gives
	// twice; another is kept.
	Save(ctx context.Context, entry StoredTelemetry, document, history []byte) (StoredTelemetry, error)
	// Drop erases an entry, its document and its history. With ended, its Consent, that alone is remembered
	// (L-5.10-29).
	Drop(ctx context.Context, key TelemetryKey, ended string) error
	// Ended is the consent of the agreement that ended for this key; empty when none did.
	Ended(ctx context.Context, key TelemetryKey) (string, error)
	// Forget erases all of an account, what it stopped included (SPEC.md § 5.7).
	Forget(ctx context.Context, user string) error
	// Rankings are the rankings last kept, as JSON; nil when there are none. They are kept with the rest, so that a
	// server that starts again does not count twice in a week (L-5.10-54).
	Rankings(ctx context.Context) ([]byte, error)
	// KeepRankings keeps these rankings in place of the last; nil erases them.
	KeepRankings(ctx context.Context, rankings []byte) error
}

type keptTelemetry struct {
	entry             StoredTelemetry
	document, history []byte
}

// MemoryTelemetry is a TelemetryStore in memory.
type MemoryTelemetry struct {
	mu    sync.Mutex
	kept  map[TelemetryKey]keptTelemetry
	ended map[TelemetryKey]string
	seq   int64

	rankings []byte
}

// NewMemoryTelemetry is an empty store.
func NewMemoryTelemetry() *MemoryTelemetry {
	return &MemoryTelemetry{kept: map[TelemetryKey]keptTelemetry{}, ended: map[TelemetryKey]string{}}
}

// Entries implements TelemetryStore.
func (m *MemoryTelemetry) Entries(_ context.Context, user string) ([]StoredTelemetry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StoredTelemetry
	for key, k := range m.kept {
		if user == "" || key.User == user {
			out = append(out, k.entry)
		}
	}
	slices.SortFunc(out, func(a, b StoredTelemetry) int { return int(a.Seq - b.Seq) })
	return out, nil
}

// Document implements TelemetryStore.
func (m *MemoryTelemetry) Document(_ context.Context, key TelemetryKey) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.kept[key].document), nil
}

// History implements TelemetryStore.
func (m *MemoryTelemetry) History(_ context.Context, key TelemetryKey) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.kept[key].history), nil
}

// Save implements TelemetryStore.
func (m *MemoryTelemetry) Save(_ context.Context, entry StoredTelemetry, document, history []byte) (StoredTelemetry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry.Seq == 0 {
		m.seq++
		entry.Seq = m.seq
	}
	m.kept[entry.TelemetryKey] = keptTelemetry{entry, bytes.Clone(document), bytes.Clone(history)}
	delete(m.ended, entry.TelemetryKey)
	return entry, nil
}

// Drop implements TelemetryStore.
func (m *MemoryTelemetry) Drop(_ context.Context, key TelemetryKey, ended string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kept, key)
	if ended != "" {
		m.ended[key] = ended
	}
	return nil
}

// Ended implements TelemetryStore.
func (m *MemoryTelemetry) Ended(_ context.Context, key TelemetryKey) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ended[key], nil
}

// Forget implements TelemetryStore.
func (m *MemoryTelemetry) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.kept, func(k TelemetryKey, _ keptTelemetry) bool { return k.User == user })
	maps.DeleteFunc(m.ended, func(k TelemetryKey, _ string) bool { return k.User == user })
	return nil
}

// Rankings implements TelemetryStore.
func (m *MemoryTelemetry) Rankings(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.rankings), nil
}

// KeepRankings implements TelemetryStore.
func (m *MemoryTelemetry) KeepRankings(_ context.Context, rankings []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rankings = bytes.Clone(rankings)
	return nil
}

// The rules.

// common is what some holds of every, in its order.
func common(every, some []string) []string {
	out := []string{}
	for _, x := range every {
		if slices.Contains(some, x) {
			out = append(out, x)
		}
	}
	return out
}

// inEffect are the uses that hold (L-5.10-22): none without one of view, statistics, messages and rankings, and not
// `rankings` where its user was told more accounts than the server asks for now (L-5.10-49), or no number (0).
func inEffect(uses []string, settings TelemetrySettings, told int64) []string {
	kept := common(common(lantern.TelemetryUses, uses), settings.Uses)
	if told < 1 || told > int64(settings.RankingsAccounts) {
		kept = slices.DeleteFunc(kept, func(u string) bool { return u == "rankings" })
	}
	if len(common(lantern.TelemetryMainUses, kept)) == 0 {
		return []string{}
	}
	return kept
}

// unread are the sections that these uses do not read (L-5.10-44).
func unread(uses []string) []string {
	read := lantern.TelemetryRead(uses)
	return slices.DeleteFunc(slices.Clone(lantern.TelemetrySections), func(s string) bool { return slices.Contains(read, s) })
}

// shorter is the fewer of two durations in days.
func shorter(a, b int64) int64 {
	if a == lantern.NoLimit || (b != lantern.NoLimit && b < a) {
		return b
	}
	return a
}

// loaded is what a store kept of a document: {} for what it no longer has.
func loaded(raw []byte) (map[string]any, error) {
	out := map[string]any{}
	if len(raw) == 0 {
		return out, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return out, dec.Decode(&out)
}

// historyText is a history as it is kept and measured.
func historyText(h *TelemetryHistory) ([]byte, error) {
	kept := *h
	kept.Changes = orEmpty(kept.Changes)
	if kept.Play == nil {
		kept.Play = map[string]map[string]int64{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(kept)
	return bytes.TrimRight(b.Bytes(), "\n"), err
}

// telemetryItems are the texts of a part of a document, by what tells its items apart.
func telemetryItems(part string, value any) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	items, isList := value.([]any)
	if !isList && value != nil {
		items = []any{value}
	}
	for _, item := range items {
		text, err := lantern.Canonical(item) // one text for the same value
		if err != nil {
			return nil, err
		}
		name, fields := part, map[string]any{}
		if isList {
			fields, _ = item.(map[string]any)
			name = fmt.Sprint(fields["app_id"])
		}
		if part == "homebrew" {
			if name = fmt.Sprint(fields["id"]); fields["id"] == nil {
				name = fmt.Sprintf("name:%v", fields["name"])
			}
		}
		out[name] = text
	}
	return out, nil
}

// without is the history without these sections.
func (h *TelemetryHistory) without(sections []string) *TelemetryHistory {
	out := &TelemetryHistory{Play: h.Play}
	for _, c := range h.Changes {
		if !slices.Contains(sections, c.Part) {
			out.Changes = append(out.Changes, c)
		}
	}
	if slices.Contains(sections, "play") {
		out.Play = nil
	}
	return out
}

// TelemetryRecords is the telemetry of a server's accounts, on its store, by its owner's settings (Server.Telemetry).
// It is safe from several goroutines.
//
// Whoever is not the account itself reads through a use: Entries, Document and History then give only what that use is
// in effect for (L-5.10-27); a server's own pages alone do. Everything old goes when something is read or sent, and at
// Sweep, for a server to call once a day.
type TelemetryRecords struct {
	store    TelemetryStore
	accounts Accounts
	now      func() time.Time
	// unchosen is called under mu when the use `messages` of an entry stops, by whatever way, before anything of it is
	// erased: the messages chosen by it name its console no more (L-5.9-51).
	unchosen func(context.Context, StoredTelemetry) error

	mu       sync.Mutex
	settings TelemetrySettings
	swept    time.Time
	// changed is whether the histories may still hold a section the server no longer wants: until the next sweep.
	changed bool
}

func newTelemetryRecords(store TelemetryStore, settings TelemetrySettings, accounts Accounts, now func() time.Time, unchosen func(context.Context, StoredTelemetry) error) (*TelemetryRecords, error) {
	settings, err := settings.withDefaults()
	if err != nil {
		return nil, err
	}
	return &TelemetryRecords{store: store, settings: settings, accounts: accounts, now: func() time.Time { return now().UTC() }, unchosen: unchosen, changed: true}, nil
}

// Settings are what the server's owner decided.
func (t *TelemetryRecords) Settings() TelemetrySettings {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.settings
}

// SetSettings changes them while the server runs: what is no longer offered is erased at once (L-5.10-42). Without a
// use, no document is taken, and what is kept is still listed, given and erased by its user (L-5.10-5).
func (t *TelemetryRecords) SetSettings(ctx context.Context, settings TelemetrySettings) error {
	settings, err := settings.withDefaults()
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.settings, t.changed = settings, true
	return t.sweepLocked(ctx)
}

// offered is whether the family is above 0: turned off, it stays there while something is kept (L-5.10-5). It is too
// when the store fails, for the route to say so.
func (t *TelemetryRecords) offered() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.settings.Uses) > 0 {
		return true
	}
	ctx := context.Background()
	if err := t.sweepWhenDueLocked(ctx); err != nil {
		return true
	}
	entries, err := t.store.Entries(ctx, "")
	return err != nil || len(entries) > 0
}

// What the server asks for.

// Asks is the handshake's `asks`, the same for every caller (L-4.2-19, L-5.10-65), with what an account reads in
// `telemetry` and in `limits` (L-5.10-66); nil while its owner proposes and requires nothing.
func (t *TelemetryRecords) Asks() *lantern.Asks {
	s := t.Settings()
	if len(s.Required) == 0 && len(s.Proposed) == 0 {
		return nil
	}
	said := &lantern.TelemetryAsks{Sections: orEmpty(s.Sections), Uses: orEmpty(s.Uses), Required: orEmpty(s.Required), Proposed: orEmpty(s.Proposed)}
	if slices.Contains(s.Uses, "history") && s.HistoryDays != lantern.NoLimit { // absent as they are in `limits`
		said.HistoryDays = ptr(s.HistoryDays)
	}
	if s.ranks() {
		said.RankingsAccounts = ptr(int64(s.RankingsAccounts))
	}
	if !s.HeldFrom.IsZero() {
		said.HeldFrom = ptr(utc(s.HeldFrom))
	}
	return &lantern.Asks{Telemetry: said}
}

// lacking are the uses the server requires that a pairing request's `agreed` lacks: with any, no code (L-5.10-73).
func (t *TelemetryRecords) lacking(agreed []string) []string {
	return asksLacking(t.Settings().Required, agreed)
}

// Holds is whether the device is held to what the server requires (L-5.10-75): paired, when it was; account,
// whether its token has that scope. A held device is answered `403` `agreement_required` everywhere but on the
// handshake, the account's routes and telemetry, until it meets what is required again (L-5.10-76); holding erases
// nothing and revokes nothing.
func (t *TelemetryRecords) Holds(ctx context.Context, user, deviceID string, paired time.Time, account bool) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	required := t.settings.Required
	if len(required) == 0 || !account {
		return false, nil
	}
	entries, err := t.ofLocked(ctx, user)
	if err != nil {
		return false, err
	}
	entries = slices.DeleteFunc(entries, func(e StoredTelemetry) bool { return e.DeviceID != deviceID })
	return asksHeld(required, entries, paired, t.now(), t.settings.HeldFrom, account), nil
}

// What goes by itself.

// Sweep erases what is too old, what a device that is gone sent, and what the owner no longer offers.
func (t *TelemetryRecords) Sweep(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sweepLocked(ctx)
}

func (t *TelemetryRecords) sweepLocked(ctx context.Context) error {
	if _, err := t.settledLocked(ctx, ""); err != nil {
		return err
	}
	if !t.settings.ranks() { // the lists go at once with the use (L-5.10-56)
		kept, err := t.store.Rankings(ctx)
		if err == nil && kept != nil {
			err = t.store.KeepRankings(ctx, nil)
		}
		if err != nil {
			return err
		}
	}
	t.swept, t.changed = t.now(), false
	return nil
}

// sweepWhenDueLocked sweeps once a minute at most: an entry read is settled in any case.
func (t *TelemetryRecords) sweepWhenDueLocked(ctx context.Context) error {
	if !t.changed && t.now().Sub(t.swept).Abs() < time.Minute {
		return nil
	}
	return t.sweepLocked(ctx)
}

// devicesOf are the ids of the devices of an account, or of everyone's, that still have a token.
func (t *TelemetryRecords) devicesOf(ctx context.Context, user string) (map[string]bool, error) {
	devices, err := t.accounts.Devices(ctx, user)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(devices))
	for _, d := range devices {
		known[d.ID] = true
	}
	return known, nil
}

// settledLocked are the account's entries, or everyone's, once what is to go is gone, the first received first.
func (t *TelemetryRecords) settledLocked(ctx context.Context, user string) ([]StoredTelemetry, error) {
	known, err := t.devicesOf(ctx, user)
	if err != nil {
		return nil, err
	}
	entries, err := t.store.Entries(ctx, user)
	if err != nil {
		return nil, err
	}
	out := make([]StoredTelemetry, 0, len(entries))
	for _, e := range entries {
		kept, err := t.settleLocked(ctx, e, known)
		if err != nil {
			return nil, err
		}
		if kept != nil {
			out = append(out, *kept)
		}
	}
	return out, nil
}

// ofLocked are the account's entries as they stand now, the last received first.
func (t *TelemetryRecords) ofLocked(ctx context.Context, user string) ([]StoredTelemetry, error) {
	if err := t.sweepWhenDueLocked(ctx); err != nil {
		return nil, err
	}
	entries, err := t.settledLocked(ctx, user)
	slices.Reverse(entries)
	return entries, err
}

// findLocked is the entry of key; nil when there is none.
func (t *TelemetryRecords) findLocked(ctx context.Context, key TelemetryKey) (*StoredTelemetry, error) {
	entries, err := t.ofLocked(ctx, key.User)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(entries, func(e StoredTelemetry) bool { return e.TelemetryKey == key }); i >= 0 {
		return &entries[i], nil
	}
	return nil, nil
}

// settleLocked is an entry once what is to go is gone; nil when all of it is.
func (t *TelemetryRecords) settleLocked(ctx context.Context, e StoredTelemetry, known map[string]bool) (*StoredTelemetry, error) {
	s, was := t.settings, e
	if !known[e.DeviceID] { // signed out or revoked: as if all was stopped (L-5.10-33)
		user, err := t.accounts.User(ctx, e.User)
		switch {
		case err != nil:
			return nil, err
		case user == nil:
			return nil, t.store.Forget(ctx, e.User)
		}
		return nil, t.dropLocked(ctx, e, e.Consent)
	}
	uses, days := inEffect(e.Uses, s, e.RankingsAccounts), shorter(e.HistoryDays, s.HistoryDays)
	endless := slices.Contains(uses, "history") && e.Since != "" && days == lantern.NoLimit
	if e.Received.Before(t.now().AddDate(0, 0, -s.Days).Truncate(time.Minute)) && !endless { // L-5.10-34
		return nil, t.dropLocked(ctx, e, "")
	}
	// A server that makes other uses of telemetry, none of which is this entry's, keeps nothing of the document; the
	// entry stays, for what was stopped is left out as long as the agreement is the same (L-5.10-30).
	wanted := s.Sections
	if len(uses) == 0 && len(s.Uses) > 0 {
		wanted = nil
	}
	read := lantern.TelemetryRead(uses)
	unwanted := slices.DeleteFunc(slices.Clone(lantern.TelemetrySections), func(x string) bool { return slices.Contains(wanted, x) && slices.Contains(read, x) })
	first := t.firstDay(days)
	aged := e.Since != "" && (t.changed || e.Since < first)
	if slices.Equal(uses, e.Uses) && len(common(unwanted, e.Sections)) == 0 && !aged {
		return &e, nil
	}
	document, err := t.documentLocked(ctx, e.TelemetryKey)
	if err != nil {
		return nil, err
	}
	for _, section := range unwanted {
		delete(document, section)
	}
	var history *TelemetryHistory
	if e.Since != "" && slices.Contains(uses, "history") {
		if history, err = t.historyLocked(ctx, e.TelemetryKey); err != nil {
			return nil, err
		}
		if history == nil {
			history = &TelemetryHistory{}
		}
		history = history.without(unwanted).trimmed(first)
		e.Since = max(e.Since, first)
	} else {
		e.Since = ""
	}
	e.Uses = uses
	kept, err := t.saveLocked(ctx, &was, e, document, history)
	return &kept, err
}

func (t *TelemetryRecords) documentLocked(ctx context.Context, key TelemetryKey) (map[string]any, error) {
	raw, err := t.store.Document(ctx, key)
	if err != nil {
		return nil, err
	}
	return loaded(raw)
}

func (t *TelemetryRecords) historyLocked(ctx context.Context, key TelemetryKey) (*TelemetryHistory, error) {
	raw, err := t.store.History(ctx, key)
	if err != nil || raw == nil {
		return nil, err
	}
	out := &TelemetryHistory{}
	return out, json.Unmarshal(raw, out)
}

func (t *TelemetryRecords) today() string { return t.now().Format(time.DateOnly) }

// firstDay is the first day a history of days holds; "" without a limit.
func (t *TelemetryRecords) firstDay(days int64) string {
	if days == lantern.NoLimit || days > 366*1000 { // further than any day kept
		return ""
	}
	return t.now().AddDate(0, 0, -int(days)).Format(time.DateOnly)
}

// trimmed is the history without what is older than first (L-5.10-36).
func (h *TelemetryHistory) trimmed(first string) *TelemetryHistory {
	out := &TelemetryHistory{Play: map[string]map[string]int64{}}
	for _, c := range h.Changes {
		if c.Day >= first {
			out.Changes = append(out.Changes, c)
		}
	}
	for week, minutes := range h.Play {
		if start, ok := lantern.WeekStart(week); ok && start.Format(time.DateOnly) >= first {
			out.Play[week] = minutes
		}
	}
	return out
}

// dropLocked erases an entry; ended: as TelemetryStore.Drop.
func (t *TelemetryRecords) dropLocked(ctx context.Context, e StoredTelemetry, ended string) error {
	if slices.Contains(e.Uses, "messages") {
		if err := t.unchosen(ctx, e); err != nil {
			return err
		}
	}
	return t.store.Drop(ctx, e.TelemetryKey, ended)
}

// saveLocked keeps an entry in place of was, nil for a first one.
func (t *TelemetryRecords) saveLocked(ctx context.Context, was *StoredTelemetry, e StoredTelemetry, document map[string]any, history *TelemetryHistory) (StoredTelemetry, error) {
	if was != nil && slices.Contains(was.Uses, "messages") && !slices.Contains(e.Uses, "messages") {
		if err := t.unchosen(ctx, *was); err != nil {
			return e, err
		}
	}
	text, err := lantern.Canonical(document)
	if err != nil {
		return e, err
	}
	var held []byte
	if history != nil {
		if held, err = historyText(history); err != nil {
			return e, err
		}
	}
	e.Sections = slices.DeleteFunc(slices.Clone(lantern.TelemetrySections), func(s string) bool { _, kept := document[s]; return !kept })
	e.Size, e.HistorySize = int64(len(text)), int64(len(held))
	if !slices.Contains(e.Uses, "rankings") {
		e.RankingsAccounts = 0
	}
	return t.store.Save(ctx, e, text, held)
}

// settle erases what is to go of an account's telemetry, or, once a minute at most, of everyone's when user is empty:
// for what depends on it.
func (t *TelemetryRecords) settle(ctx context.Context, user string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if user == "" {
		return t.sweepWhenDueLocked(ctx)
	}
	_, err := t.ofLocked(ctx, user)
	return err
}

// Reading.

// Entries are the account's, or everyone's when user is empty, the last received first; with use, those it is in
// effect for.
func (t *TelemetryRecords) Entries(ctx context.Context, user, use string) ([]StoredTelemetry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, err := t.ofLocked(ctx, user)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(e StoredTelemetry) bool { return use != "" && !slices.Contains(e.Uses, use) }), nil
}

// Document is the document kept, as it would be sent, its uses those in effect; nil without such an entry, or, with
// use, when it is not in effect, and for `rankings` what that use reads (L-5.10-44). Without use, it is for the account
// itself alone.
func (t *TelemetryRecords) Document(ctx context.Context, key TelemetryKey, use string) (*lantern.Telemetry, error) {
	_, document, err := t.entry(ctx, key, use)
	return document, err
}

// keptSections is a document as a store keeps it. An app is always kept: only the sections may be missing.
type keptSections struct {
	App      lantern.ClientApp           `json:"app"`
	System   *lantern.TelemetrySystem    `json:"system"`
	Apps     []lantern.TelemetryApp      `json:"apps"`
	Homebrew []lantern.TelemetryHomebrew `json:"homebrew"`
	Play     *lantern.TelemetryPlay      `json:"play"`
	// Transfers is in no history: from one document to the next, it would tell the days of its downloads (L-5.10-64).
	Transfers *lantern.TelemetryTransfers `json:"transfers"`
}

func (t *TelemetryRecords) sectionsLocked(ctx context.Context, key TelemetryKey) (kept keptSections, err error) {
	raw, err := t.store.Document(ctx, key)
	if err != nil {
		return kept, err
	}
	return kept, json.Unmarshal(raw, &kept)
}

// entry is an entry and its document, as Document gives it.
func (t *TelemetryRecords) entry(ctx context.Context, key TelemetryKey, use string) (*StoredTelemetry, *lantern.Telemetry, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, err := t.findLocked(ctx, key)
	if err != nil || e == nil || (use != "" && !slices.Contains(e.Uses, use)) {
		return nil, nil, err
	}
	kept, err := t.sectionsLocked(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	if use == "rankings" {
		kept.System, kept.Homebrew, kept.Transfers = nil, nil, nil
	}
	document := &lantern.Telemetry{Schema: ptr(int64(lantern.Schema)), Consent: e.Consent, Uses: orEmpty(e.Uses), Refused: orEmpty(e.Refused),
		App: kept.App, System: kept.System, Apps: kept.Apps, Homebrew: kept.Homebrew, Play: kept.Play, Transfers: kept.Transfers}
	if e.Since != "" {
		if e.HistoryDays == lantern.NoLimit {
			document.Nulls = map[string]bool{"history_days": true}
		} else {
			document.HistoryDays = ptr(e.HistoryDays)
		}
	}
	if e.RankingsAccounts > 0 {
		document.RankingsAccounts = ptr(e.RankingsAccounts)
	}
	return e, document, nil
}

// History is the history of a console for an app; nil when there is none, or, with use (`view`, `statistics` or
// `messages`), when that is not in effect; the rankings read none. Without use, it is for the account itself alone
// (L-5.10-39).
func (t *TelemetryRecords) History(ctx context.Context, key TelemetryKey, use string) (*TelemetryHistory, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, err := t.findLocked(ctx, key)
	if err != nil || e == nil || e.Since == "" || use == "rankings" || (use != "" && !slices.Contains(e.Uses, use)) {
		return nil, err
	}
	return t.historyLocked(ctx, key)
}

// choosing gives to write those of an account's entries that a message may still be chosen by, as they stand now: the use
// `messages` is in effect, under the agreement they were read with. None stops until write returns, so that a message is
// written whole before, or not for it (L-5.9-51).
func (t *TelemetryRecords) choosing(ctx context.Context, user string, asked []StoredTelemetry, write func([]StoredTelemetry) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, err := t.ofLocked(ctx, user)
	if err != nil {
		return err
	}
	return write(slices.DeleteFunc(entries, func(e StoredTelemetry) bool {
		return !slices.Contains(e.Uses, "messages") ||
			!slices.ContainsFunc(asked, func(a StoredTelemetry) bool { return a.TelemetryKey == e.TelemetryKey && a.Consent == e.Consent })
	}))
}

// doc is an entry as its account reads it.
func (t *TelemetryRecords) doc(e StoredTelemetry) lantern.TelemetryEntry {
	out := lantern.TelemetryEntry{Platform: e.Platform, Console: e.Console, Homebrew: e.Homebrew, Received: utc(e.Received), Size: e.Size,
		Device: e.Device, DeviceID: e.DeviceID, Uses: orEmpty(e.Uses), Sections: orEmpty(e.Sections), Refused: orEmpty(e.Refused), Stopped: orEmpty(e.Stopped)}
	if e.Since != "" {
		out.History = &lantern.TelemetryEntryHistory{Since: e.Since}
		if days := shorter(e.HistoryDays, t.Settings().HistoryDays); days != lantern.NoLimit {
			out.History.Days = &days
		}
	}
	return out
}

// Writing.

// put keeps a document that lantern.ReadTelemetry gave, in place of the one before: e's key, platform and device say
// whose it is. It gives the entry, and whether it is the first. A *Problem for one that is not taken, and what was
// kept stays.
func (t *TelemetryRecords) put(ctx context.Context, e StoredTelemetry, doc map[string]any) (StoredTelemetry, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	refuse := func(p *Problem) (StoredTelemetry, bool, error) { return StoredTelemetry{}, false, p }
	fail := func(err error) (StoredTelemetry, bool, error) { return StoredTelemetry{}, false, err }
	s, key := t.settings, e.TelemetryKey
	known, err := t.devicesOf(ctx, e.User)
	if err != nil {
		return fail(err)
	}
	if !known[e.DeviceID] { // gone since its request came
		return refuse(unauthorized("Unknown, revoked or expired token.", true))
	}
	mine, err := t.ofLocked(ctx, e.User)
	if err != nil {
		return fail(err)
	}
	var old *StoredTelemetry
	if i := slices.IndexFunc(mine, func(o StoredTelemetry) bool { return o.TelemetryKey == key }); i >= 0 {
		old = &mine[i]
	}
	ended, err := t.store.Ended(ctx, key)
	if err != nil {
		return fail(err)
	}
	e.Consent, _ = doc["consent"].(string)
	if ended == e.Consent { // L-5.10-31
		return refuse(Gone("Its user stopped this telemetry: nothing more is taken until they agree again."))
	}
	if old != nil && old.Consent == e.Consent {
		e.Stopped = old.Stopped
	}
	stopped := func(x string) bool { return slices.Contains(e.Stopped, x) }
	if told, ok := doc["rankings_accounts"].(json.Number); ok {
		if e.RankingsAccounts, err = told.Int64(); err != nil {
			return fail(err)
		}
	}
	e.Uses = inEffect(slices.DeleteFunc(stringsOf(doc["uses"]), stopped), s, e.RankingsAccounts)
	if len(e.Uses) == 0 { // L-5.10-23
		return refuse(NewProblem(403, "forbidden", "This server makes none of these uses of telemetry."))
	}
	if old == nil && len(mine) >= s.Entries {
		return refuse(NewProblem(413, "too_large", fmt.Sprintf("This account has %d entries of telemetry here: stop one first.", s.Entries)))
	}
	document := map[string]any{"app": doc["app"]}
	for _, section := range common(s.Sections, lantern.TelemetryRead(e.Uses)) {
		if value, sent := doc[section]; sent && !stopped(section) {
			document[section] = value
		}
	}
	e.Received = t.now().Truncate(time.Minute)
	e.Refused = slices.DeleteFunc(stringsOf(doc["refused"]), func(x string) bool { return !slices.Contains(s.Sections, x) })
	var history *TelemetryHistory
	if slices.Contains(e.Uses, "history") {
		e.HistoryDays = lantern.NoLimit
		if days, ok := doc["history_days"].(json.Number); ok {
			if e.HistoryDays, err = days.Int64(); err != nil {
				return fail(err)
			}
		}
		if history, e.Since, err = t.nextHistoryLocked(ctx, old, e, document); err != nil {
			return fail(err)
		}
	}
	kept, err := t.saveLocked(ctx, old, e, document, history)
	return kept, old == nil, err
}

// nextHistoryLocked is the history with what changed since the last document, dated by the day this one came
// (L-5.10-38), and its first day. It starts from nothing after a document without it (L-5.10-37).
func (t *TelemetryRecords) nextHistoryLocked(ctx context.Context, old *StoredTelemetry, e StoredTelemetry, document map[string]any) (*TelemetryHistory, string, error) {
	today := t.today()
	since, had, before := today, (*TelemetryHistory)(nil), map[string]any{}
	if old != nil && old.Since != "" {
		var err error
		if had, err = t.historyLocked(ctx, old.TelemetryKey); err != nil {
			return nil, "", err
		}
		if had != nil {
			since = old.Since
			if before, err = t.documentLocked(ctx, old.TelemetryKey); err != nil {
				return nil, "", err
			}
		}
	}
	if had == nil {
		had = &TelemetryHistory{}
	}
	left := slices.Concat(e.Refused, unread(e.Uses)) // refused or read no more, a section goes from the history too
	next := had.without(left)
	next.Play = maps.Clone(next.Play)
	if next.Play == nil {
		next.Play = map[string]map[string]int64{}
	}
	for _, part := range telemetryParts {
		if slices.Contains(left, part) {
			continue
		}
		if _, sent := document[part]; !sent { // not known is no change (L-5.10-16)
			if _, was := before[part]; was {
				next.Changes = append(next.Changes, TelemetryChange{Day: today, Part: part, Known: ptr(false)})
			}
			continue
		}
		was, err := telemetryItems(part, before[part])
		if err != nil {
			return nil, "", err
		}
		now, err := telemetryItems(part, document[part])
		if err != nil {
			return nil, "", err
		}
		every := maps.Clone(was)
		maps.Copy(every, now)
		for _, item := range slices.Sorted(maps.Keys(every)) {
			if !bytes.Equal(was[item], now[item]) {
				next.Changes = append(next.Changes, TelemetryChange{Day: today, Part: part, Before: was[item], After: now[item]})
			}
		}
	}
	maps.Copy(next.Play, weeksOver(document["play"]))
	first := t.firstDay(shorter(e.HistoryDays, t.settings.HistoryDays))
	return next.trimmed(first), max(since, first), nil
}

// Stopping.

// Stop stops one entry: erased, and only the agreement that ended is remembered, so that a console asleep does not
// put it back (L-5.10-29).
func (t *TelemetryRecords) Stop(ctx context.Context, key TelemetryKey) error {
	return t.stop(ctx, key.User, func(e StoredTelemetry) bool { return e.TelemetryKey == key })
}

// StopAll is Stop for all of an account's entries.
func (t *TelemetryRecords) StopAll(ctx context.Context, user string) error {
	return t.stop(ctx, user, func(StoredTelemetry) bool { return true })
}

func (t *TelemetryRecords) stop(ctx context.Context, user string, which func(StoredTelemetry) bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, err := t.ofLocked(ctx, user)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if which(e) {
			if err := t.dropLocked(ctx, e, e.Consent); err != nil {
				return err
			}
		}
	}
	return nil
}

// StopChoice stops a use or a section of an entry, and erases what was kept for it alone (L-5.10-28); false without
// such an entry.
func (t *TelemetryRecords) StopChoice(ctx context.Context, key TelemetryKey, choice string) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, err := t.findLocked(ctx, key)
	if err != nil || e == nil {
		return false, err
	}
	uses := inEffect(slices.DeleteFunc(slices.Clone(e.Uses), func(u string) bool { return u == choice }), t.settings, e.RankingsAccounts)
	if slices.Contains(e.Uses, choice) && len(uses) == 0 {
		return true, t.dropLocked(ctx, *e, e.Consent)
	}
	document, err := t.documentLocked(ctx, key)
	if err != nil {
		return false, err
	}
	var history *TelemetryHistory
	if slices.Contains(uses, "history") {
		if history, err = t.historyLocked(ctx, key); err != nil {
			return false, err
		}
	}
	over := append(unread(uses), choice) // what the uses that stay do not read goes too
	for _, section := range common(lantern.TelemetrySections, over) {
		delete(document, section)
	}
	if history != nil {
		history = history.without(over)
	} else {
		e.Since = ""
	}
	was := *e
	e.Uses = uses
	if !slices.Contains(e.Stopped, choice) {
		e.Stopped = append(slices.Clone(e.Stopped), choice)
	}
	_, err = t.saveLocked(ctx, &was, *e, document, history)
	return true, err
}

// deviceGone is a device that signed out or was revoked: what it sent last goes, as if all was stopped (L-5.10-33).
func (t *TelemetryRecords) deviceGone(ctx context.Context, user, deviceID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, err := t.store.Entries(ctx, user)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.DeviceID == deviceID {
			if err := t.dropLocked(ctx, e, e.Consent); err != nil {
				return err
			}
		}
	}
	return nil
}

// forget is an account deleted (SPEC.md § 5.7): even what it stopped.
func (t *TelemetryRecords) forget(ctx context.Context, user string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.store.Forget(ctx, user)
}

func stringsOf(value any) []string {
	list, _ := value.([]any)
	out := []string{}
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// weeksOver are the minutes by game of the weeks a document covers whole: those of a week that is not over would only
// grow.
func weeksOver(value any) map[string]map[string]int64 {
	out := map[string]map[string]int64{}
	play, _ := value.(map[string]any)
	first, _ := play["first_week"].(string)
	last, _ := play["last_week"].(string)
	day, ok1 := lantern.WeekStart(first)
	end, ok2 := lantern.WeekStart(last)
	if !ok1 || !ok2 {
		return out
	}
	partial := stringsOf(play["partial"])
	titles, _ := play["titles"].([]any)
	for ; !day.After(end); day = day.AddDate(0, 0, 7) {
		week := lantern.WeekOf(day)
		if slices.Contains(partial, week) {
			continue
		}
		out[week] = map[string]int64{}
		for _, item := range titles {
			title, _ := item.(map[string]any)
			weeks, _ := title["weeks"].(map[string]any)
			minutes, _ := weeks[week].(json.Number)
			if n, err := minutes.Int64(); err == nil && n > 0 {
				out[week][fmt.Sprint(title["title_id"])] = n
			}
		}
	}
	return out
}
