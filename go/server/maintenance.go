// SPDX-License-Identifier: MIT

package server

import (
	"container/list"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// A maintenance, on the server's side (SPEC.md § 4.4): what the server's owner plans, and when it ends by itself.

const (
	// readings is how many readings of files are remembered, to let those begun before a maintenance end.
	readings = 20_000
	// betweenRanges is how long after the last range was sent a file read in ranges is still being read, at slowest bytes
	// per second.
	betweenRanges = 10 * time.Minute
	slowest       = 1_000_000
	// longestLook is the longest delay of a timer: the clock may be set meanwhile.
	longestLook = 30 * time.Second
	// longestDuration is the longest a PlannedMaintenance's own durations are.
	longestDuration = 10 * 365 * 24 * time.Hour
)

// PlannedMaintenance is a maintenance as planned. Its zero value is one that starts now, for a day at most, with the
// events open. Maintenance.Planned gives the one to keep, whose JSON gives it back.
type PlannedMaintenance struct {
	// Start is when it begins, now when zero.
	Start time.Time `json:"start"`
	// End is when the server expects to be back; zero when nobody knows: it then ends Longest after its start.
	End time.Time `json:"end,omitzero"`
	// Text is a few words for the server's people, 512 bytes at most, in Options.Language; TextIn the same by language
	// (`en`, `fr`…), which holds over Text.
	Text   string            `json:"text,omitempty"`
	TextIn map[string]string `json:"text_in,omitempty"`
	// Open are the families that go on (`peers` leaves the grants, and so the mirrors): `events` when nil, none when
	// empty.
	Open []string `json:"open"`
	// Grace is how long after the start the files begun before it still go on: 15 minutes when 0, not at all when
	// negative.
	Grace time.Duration `json:"grace"`
	// Spread is the time over which the consoles come back, one minute (the default) to an hour, in whole seconds: a minute
	// suits a few consoles, 15 minutes a thousand.
	Spread time.Duration `json:"spread"`
	// Longest is how long it lasts without an End, a day when 0.
	Longest time.Duration `json:"longest"`
	// CloseToAdmin closes it to the scope admin too. By default everything goes on for it, so that the owner looks before
	// the others come back.
	CloseToAdmin bool `json:"close_to_admin,omitempty"`
	// AccountsUnread says that the accounts cannot be read (they are being restored): a token is then answered 503, never
	// 401, on the handshake too, and nobody is known to be an administrator (L-4.4-5).
	AccountsUnread bool `json:"accounts_unread,omitempty"`
}

func (p *PlannedMaintenance) ends() time.Time {
	if !p.End.IsZero() {
		return p.End
	}
	return p.Start.Add(p.Longest)
}

func (p *PlannedMaintenance) localized() localized { return localized{p.Text, p.TextIn} }

func (p *PlannedMaintenance) clone() *PlannedMaintenance {
	out := *p
	out.TextIn, out.Open = maps.Clone(p.TextIn), slices.Clone(p.Open)
	return &out
}

// withDefaults is p as it is kept, or why SPEC.md § 4.4 does not allow it.
func (p PlannedMaintenance) withDefaults(now time.Time) (*PlannedMaintenance, error) {
	if p.Start.IsZero() {
		p.Start = now
	}
	p.Start = p.Start.UTC().Round(0) // as it is read again, once kept
	if !p.End.IsZero() {
		if p.End = p.End.UTC().Round(0); !p.End.After(p.Start) {
			return nil, errors.New("lantern: a maintenance ends after its start")
		}
	}
	if p.Grace == 0 {
		p.Grace = 15 * time.Minute
	}
	if p.Spread == 0 {
		p.Spread = time.Minute
	}
	if p.Longest == 0 {
		p.Longest = 24 * time.Hour
	}
	if p.Longest < 0 || p.Longest > longestDuration || p.Grace > longestDuration || p.Spread < time.Minute || p.Spread > time.Hour || p.Spread%time.Second != 0 {
		return nil, errors.New("lantern: Longest is above 0, and Spread a minute to an hour, in whole seconds (SPEC.md § 4.4)")
	}
	if p.Open == nil {
		p.Open = []string{"events"}
	}
	open := make([]string, 0, len(p.Open))
	for _, family := range p.Open {
		if !slices.Contains(lantern.Families, family) {
			return nil, fmt.Errorf("lantern: Open names families of the handshake's features, not %q", family)
		}
		if !slices.Contains(open, family) {
			open = append(open, family)
		}
	}
	p.Open = open
	texts := slices.Collect(maps.Values(p.TextIn))
	if p.Text != "" {
		texts = append(texts, p.Text)
	}
	for _, text := range texts {
		if strings.TrimSpace(text) == "" || lantern.Printable(text, lantern.MaintenanceTextLimit) != text {
			return nil, fmt.Errorf("lantern: a maintenance's text is %d bytes at most in each language, without control characters", lantern.MaintenanceTextLimit)
		}
	}
	return p.clone(), nil
}

type reading struct {
	key   [2]string // who reads, and the file
	until time.Time
}

// the state of a maintenance
const (
	maintenanceNone = iota
	maintenancePlanned
	maintenanceActive
)

// Maintenance is the maintenance of a server: none, planned, or under way. It is safe for concurrent use.
//
//	s.Maintenance().Plan(server.PlannedMaintenance{End: time.Now().Add(time.Hour), Text: "The shelf moves to a larger disk."})
//	…
//	s.Maintenance().Stop()
//
// Planned gives what the host keeps, to give it back to Plan when it starts again: a restart neither ends a maintenance
// nor makes it longer (L-4.4-11). Each process of a server has a Maintenance of its own: plan it in every one, with the
// same Start.
type Maintenance struct {
	now func() time.Time

	telling sync.Mutex // held while the listeners are told: who follows meanwhile waits until they were

	mu        sync.Mutex
	planned   *PlannedMaintenance // never changed once kept
	version   int                 // one more for each change
	told      [2]int              // the version and the state last told
	spread    time.Duration
	listeners []func(active bool, spread time.Duration)
	timer     *time.Timer
	read      map[[2]string]*list.Element // of order, whose values are *reading
	order     *list.List                  // the oldest first
}

// NewMaintenance is none, by the clock now (time.Now when nil). A server makes its own when Options.Maintenance is nil.
func NewMaintenance(now func() time.Time) *Maintenance {
	if now == nil {
		now = time.Now
	}
	return &Maintenance{now: now, spread: time.Minute, read: map[[2]string]*list.Element{}, order: list.New()}
}

// Plan plans a maintenance, or changes it, and gives it with its defaults. An error, and nothing changes, for what
// SPEC.md § 4.4 does not allow.
func (m *Maintenance) Plan(p PlannedMaintenance) (*PlannedMaintenance, error) {
	planned, err := p.withDefaults(m.now())
	if err != nil {
		return nil, err
	}
	m.change(planned)
	return planned.clone(), nil
}

// Stop says that it is over, or called off.
func (m *Maintenance) Stop() { m.change(nil) }

func (m *Maintenance) change(planned *PlannedMaintenance) {
	m.mu.Lock()
	if !reflect.DeepEqual(planned, m.planned) {
		m.planned = planned
		m.version++
	}
	if planned != nil {
		m.spread = planned.Spread
	}
	m.mu.Unlock()
	m.Follow()
	m.watch()
}

// at is the maintenance at a time and its state; nil once it is over. m.mu is held.
func (m *Maintenance) at(now time.Time) (*PlannedMaintenance, int) {
	switch {
	case m.planned == nil || !now.Before(m.planned.ends()):
		return nil, maintenanceNone
	case now.Before(m.planned.Start):
		return m.planned, maintenancePlanned
	}
	return m.planned, maintenanceActive
}

func (m *Maintenance) current() (*PlannedMaintenance, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.at(m.now())
}

// Planned is the maintenance planned or under way, a copy to keep; nil without one.
func (m *Maintenance) Planned() *PlannedMaintenance {
	if planned, _ := m.current(); planned != nil {
		return planned.clone()
	}
	return nil
}

// Active is whether one is under way.
func (m *Maintenance) Active() bool {
	_, state := m.current()
	return state == maintenanceActive
}

// Listen has told called when a maintenance is planned, changed, begun, ended or called off (L-4.4-13), before any
// answer says so. It must not call Plan, Stop nor Follow, which wait for it.
func (m *Maintenance) Listen(told func(active bool, spread time.Duration)) {
	m.mu.Lock()
	m.listeners = append(m.listeners, told)
	m.mu.Unlock()
	m.watch()
}

// Follow tells the listeners what began, ended or changed since they were last told. The server does it at each request,
// and a timer at the time planned.
func (m *Maintenance) Follow() {
	m.telling.Lock()
	defer m.telling.Unlock()
	m.mu.Lock()
	planned, state := m.at(m.now())
	if planned == nil {
		m.planned = nil
	}
	now := [2]int{m.version, state}
	if state == maintenanceNone {
		now = [2]int{} // over and called off are the same
	}
	same, spread, listeners := now == m.told, m.spread, slices.Clone(m.listeners)
	m.told = now
	m.mu.Unlock()
	if same {
		return
	}
	for _, told := range listeners {
		tellMaintenance(told, state == maintenanceActive, spread)
	}
}

// tellMaintenance calls a listener, whose panic neither ends nor keeps a maintenance.
func tellMaintenance(told func(bool, time.Duration), active bool, spread time.Duration) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("lantern: a listener of the maintenance failed", "error", p)
		}
	}()
	told(active, spread)
}

// watch tells the start and the end at their time, whoever asks something of the server.
func (m *Maintenance) watch() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	now := m.now()
	planned, state := m.at(now)
	due := now
	switch {
	case len(m.listeners) == 0:
		return
	case state != m.told[1]: // it came since the listeners were told
	case planned == nil:
		return
	case state == maintenanceActive:
		due = planned.ends()
	default:
		due = planned.Start
	}
	m.timer = time.AfterFunc(min(max(due.Sub(now), 10*time.Millisecond), longestLook), func() {
		m.Follow()
		m.watch()
	})
}

// document is `maintenance` for one answer, without its text and what is open; its Retry is drawn anew (L-4.4-9). nil
// without one.
func (m *Maintenance) document() *lantern.Maintenance {
	m.mu.Lock()
	now := m.now()
	planned, state := m.at(now)
	m.mu.Unlock()
	if planned == nil {
		return nil
	}
	doc := &lantern.Maintenance{Active: state == maintenanceActive, Start: ptr(utc(planned.Start))}
	if end := planned.End.Truncate(time.Second); !planned.End.IsZero() && end.After(now) && end.After(planned.Start.Truncate(time.Second)) {
		doc.End = ptr(utc(end))
	}
	if doc.Active {
		left, spread := int64((planned.ends().Sub(now)+time.Second-1)/time.Second), int64(planned.Spread/time.Second)
		if left > 900 { // far from the end, often enough to find a server that is back early; near it, after it
			doc.Retry = ptr(draw(300, 300+max(600, spread)))
		} else {
			doc.Retry = ptr(draw(left+1, left+spread))
		}
	}
	return doc
}

func draw(least, most int64) int64 {
	return least + rand.Int64N(min(most, lantern.MaintenanceRetryLimit)-least+1)
}

// reads notes that length bytes of file are sent to caller: it had begun it, if a maintenance starts.
func (m *Maintenance) reads(caller, file string, length int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{caller, file}
	until := m.now().Add(betweenRanges + time.Duration(min(length/slowest, 1<<30))*time.Second)
	if e := m.read[key]; e != nil {
		if known := e.Value.(*reading); known.until.Before(until) {
			known.until = until
		}
		m.order.MoveToBack(e)
		return
	}
	m.read[key] = m.order.PushBack(&reading{key, until})
	if m.order.Len() > readings {
		delete(m.read, m.order.Remove(m.order.Front()).(*reading).key)
	}
}

// begun is whether caller was reading file when the maintenance under way started, and may go on: within its Grace
// (L-4.4-10).
func (m *Maintenance) begun(caller, file string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	planned, _ := m.at(now)
	if planned == nil || !now.Before(planned.Start.Add(planned.Grace)) {
		return false
	}
	e := m.read[[2]string{caller, file}]
	return e != nil && e.Value.(*reading).until.After(planned.Start)
}

// Maintenance is what the server's owner plans, starts and ends (SPEC.md § 4.4).
func (s *Server) Maintenance() *Maintenance { return s.maintenance }

// maintenanceFor is the handshake's `maintenance` as this caller reads it (nil: nothing to say), and its text's language.
// To who is offered nothing beyond pairing, only that one is under way (L-4.4-6).
func (s *Server) maintenanceFor(c *caller, wanted []string) (said *lantern.Maintenance, language string) {
	planned, said := s.maintenance.Planned(), s.maintenance.document()
	if planned == nil || said == nil {
		return nil, ""
	}
	features, offered := s.features(c), []string{}
	for _, family := range lantern.Families {
		if features[family] > 0 {
			offered = append(offered, family)
		}
	}
	if !slices.ContainsFunc(offered, func(family string) bool { return family != "pairing" && family != "signatures" }) {
		if !said.Active {
			return nil, ""
		}
		return &lantern.Maintenance{Active: true, Retry: said.Retry}, ""
	}
	if said.Active {
		said.Open = slices.DeleteFunc(offered, func(family string) bool { return !s.goesOn(planned, c, family) })
	}
	text := planned.localized()
	if text.empty() {
		return said, ""
	}
	language = text.language(wanted, s.language)
	said.Text = ptr(text.in(language))
	return said, language
}

func (s *Server) goesOn(planned *PlannedMaintenance, c *caller, family string) bool {
	return !planned.CloseToAdmin && slices.Contains(c.scopes, "admin") || slices.Contains(planned.Open, family)
}

// closes is whether a maintenance under way closes family, one of the routes', to this caller.
func (s *Server) closes(c *caller, family string) bool {
	planned, state := s.maintenance.current()
	if state != maintenanceActive {
		return false
	}
	if family == "sign_out" {
		family = "account"
	}
	family, _, _ = strings.Cut(family, ".")
	return !s.goesOn(planned, c, family)
}

func maintenanceProblem(said *lantern.Maintenance, language string) *Problem {
	p := NewProblem(http.StatusServiceUnavailable, "maintenance", "This server is in maintenance; try again later.")
	if said.Text != nil {
		p.Detail = *said.Text
	}
	p.Title, p.Language, p.Maintenance = "Maintenance", language, said
	p.Header = http.Header{"Retry-After": {strconv.FormatInt(deref64(said.Retry), 10)}}
	return p
}

func deref64(n *int64) int64 {
	if n == nil {
		return lantern.MaintenanceRetry
	}
	return *n
}

// sending is a file of which length bytes are about to be sent.
type sending struct {
	file   string
	length int64
}

// checkOpen is the 503 of a maintenance that closes family to this caller (L-4.4-3), nil when it goes on. A file that was
// begun before goes on for a while (L-4.4-10).
func (s *Server) checkOpen(r *http.Request, c *caller, family string, sent *sending) *Problem {
	if sent != nil {
		who := s.streamKey(r)
		if !s.maintenance.Active() {
			if sent.length > 0 {
				s.maintenance.reads(who, sent.file, sent.length)
			}
			return nil
		}
		if s.maintenance.begun(who, sent.file) {
			return nil
		}
	}
	if !s.closes(c, family) {
		return nil
	}
	said, language := s.maintenanceFor(c, languagesOf(r))
	if said == nil || !said.Active { // it has just ended
		return nil
	}
	return maintenanceProblem(said, language)
}

// CheckOpen is the 503 of a maintenance that closes family (one of lantern.Families) to the caller of r (SPEC.md § 4.4,
// L-4.4-3), nil when it goes on; the 401 of a token the server does not know. The server does it for its own routes; a
// host does it for those it adds, once it checked the caller, and before it answers. file, which may be empty, is the id
// of a file of which length bytes are about to be sent: it goes on when it was begun before (L-4.4-10).
func (s *Server) CheckOpen(r *http.Request, family, file string, length int64) *Problem {
	s.maintenance.Follow()
	c, p := s.account(r)
	if p != nil {
		return p
	}
	if file == "" {
		return s.checkOpen(r, c, family, nil)
	}
	return s.checkOpen(r, c, family, &sending{file, length})
}

// WriteProblem answers r with p, as the server answers its own errors: for a host's own routes.
func (s *Server) WriteProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	s.writeProblem(w, r, p)
}
