// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The routes of telemetry (SPEC.md § 5.10): the caller's account's, and nobody else's (L-5.10-25). A platform named
// keeps nothing out of what they list, give or erase: a person stops from any of their devices.

func (s *Server) setupTelemetry(opts Options) error {
	if opts.Telemetry == nil {
		if t := opts.TelemetrySettings; t.Sections != nil || t.Uses != nil || t.Size != 0 || t.Days != 0 || t.HistoryDays != 0 || t.Entries != 0 ||
			t.RankingsAccounts != 0 || t.Rankings != nil || t.Unranked != nil || t.Required != nil || t.Proposed != nil || !t.HeldFrom.IsZero() {
			return errors.New("lantern: TelemetrySettings needs Options.Telemetry")
		}
		if s.messages != nil { // nothing is shared any more (L-5.9-51)
			return s.messages.Untarget(context.Background(), TelemetryKey{})
		}
		return nil
	}
	if opts.Accounts == nil {
		return errors.New("lantern: telemetry is an account's: it needs Options.Accounts")
	}
	records, err := newTelemetryRecords(opts.Telemetry, opts.TelemetrySettings, opts.Accounts, s.now, s.unchosen)
	s.telemetry = records
	return err
}

// Telemetry is what the accounts' consoles said of themselves, for the server's own pages; nil without
// Options.Telemetry.
func (s *Server) Telemetry() *TelemetryRecords { return s.telemetry }

// announceTelemetry says in the handshake what the server wants, what it does with it and how long it keeps it
// (L-5.10-1): no telemetry_history_days says that there is no limit (L-5.10-35).
func (s *Server) announceTelemetry(hello *lantern.Handshake) {
	t := s.telemetry.Settings()
	hello.Telemetry = &lantern.HandshakeTelemetry{Sections: t.Sections, Uses: t.Uses}
	hello.Limits.TelemetrySize, hello.Limits.TelemetryDays = ptr(int64(t.Size)), ptr(int64(t.Days))
	if slices.Contains(t.Uses, "history") && t.HistoryDays != lantern.NoLimit {
		hello.Limits.TelemetryHistoryDays = ptr(t.HistoryDays)
	}
	if t.ranks() { // L-5.10-46
		hello.Limits.RankingsAccounts = ptr(int64(t.RankingsAccounts))
	}
}

// handleTelemetry is GET and DELETE <base>/v1/telemetry.
func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) *Problem {
	user := callerOf(r).name
	if r.Method == http.MethodDelete {
		if _, p := query(r); p != nil {
			return p
		}
		if err := s.telemetry.StopAll(r.Context(), user); err != nil {
			return s.fail(r, err)
		}
		return noContent(w, r)
	}
	entries, err := s.telemetry.Entries(r.Context(), user, "")
	if err != nil {
		return s.fail(r, err)
	}
	pg, p := adminPage(s, r, entries, func(e StoredTelemetry) sortKey { return sortKey{-e.Seq} }, scope("telemetry", user))
	if p != nil {
		return p
	}
	out := lantern.TelemetryEntries{Schema: lantern.Schema, Items: []lantern.TelemetryEntry{}, Total: ptr(int64(pg.total))}
	for _, e := range pg.items {
		out.Items = append(out.Items, s.telemetry.doc(e))
	}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

func telemetryKeyOf(r *http.Request) (TelemetryKey, *Problem) {
	args := argsOf(r)
	if !lantern.ConsoleIDPattern.MatchString(args[0]) || !lantern.IsHomebrewID(args[1]) {
		return TelemetryKey{}, badRequest("A console's id is 22 to 64 letters, digits, _ and -, and an app's is a homebrew's (SPEC.md § 5.10).")
	}
	return TelemetryKey{User: callerOf(r).name, Console: args[0], Homebrew: args[1]}, nil
}

// handleTelemetryOne is GET, PUT and DELETE <base>/v1/telemetry/{console}/{homebrew}.
func (s *Server) handleTelemetryOne(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	key, p := telemetryKeyOf(r)
	if p != nil {
		return p
	}
	switch r.Method {
	case http.MethodDelete:
		if err := s.telemetry.Stop(r.Context(), key); err != nil {
			return s.fail(r, err)
		}
		return noContent(w, r)
	case http.MethodPut:
		return s.putTelemetry(w, r, q, key)
	}
	entry, document, err := s.telemetry.entry(r.Context(), key, "")
	if err != nil {
		return s.fail(r, err)
	}
	if entry == nil {
		return NotFound("Nothing is kept of this console for this app.")
	}
	if c := callerOf(r); c.cap != nil { // as the account's activity (L-5.10-26)
		hide, err := s.hider(r, c)
		if err != nil {
			return s.fail(r, err)
		}
		document.Apps = slices.DeleteFunc(document.Apps, func(a lantern.TelemetryApp) bool { return hide(entry.Platform, a.TitleID) })
		if document.Play != nil {
			document.Play.Titles = slices.DeleteFunc(document.Play.Titles, func(t lantern.TelemetryPlayTitles) bool { return hide(entry.Platform, t.TitleID) })
		}
	}
	doc := s.telemetry.doc(*entry)
	doc.Schema, doc.Telemetry = ptr(int64(lantern.Schema)), document
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

func (s *Server) putTelemetry(w http.ResponseWriter, r *http.Request, q map[string]string, key TelemetryKey) *Problem {
	platform, p := platformOf(r, q, true)
	if p != nil {
		return p
	}
	raw, p := documentOf(r, s.telemetry.Settings().Size, nil)
	if p != nil {
		return p
	}
	doc, err := lantern.ReadTelemetry(raw)
	if err != nil { // it says which field, and nothing of what it held
		return badRequest("Not a telemetry document: " + err.Error() + ".")
	}
	c := callerOf(r)
	device := c.device
	if device == "" {
		device = c.deviceID
	}
	entry, first, err := s.telemetry.put(r.Context(), StoredTelemetry{TelemetryKey: key, Platform: platform, Device: device, DeviceID: c.deviceID}, doc)
	if err != nil {
		return s.fail(r, err)
	}
	status := http.StatusOK
	if first {
		status = http.StatusCreated
	}
	out := s.telemetry.doc(entry)
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, status, out)
	return nil
}

// handleTelemetryChoice is DELETE <base>/v1/telemetry/{console}/{homebrew}/{choice}, a use or a section.
func (s *Server) handleTelemetryChoice(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	key, p := telemetryKeyOf(r)
	if p != nil {
		return p
	}
	choice := argsOf(r)[2]
	if !slices.Contains(lantern.TelemetryUses, choice) && !slices.Contains(lantern.TelemetrySections, choice) {
		return NotFound("Neither a use nor a section of telemetry.")
	}
	found, err := s.telemetry.StopChoice(r.Context(), key, choice)
	if err != nil {
		return s.fail(r, err)
	}
	if !found {
		return NotFound("Nothing is kept of this console for this app.")
	}
	return noContent(w, r)
}

// telemetrySent is whether the request sends a document, whose size has its own limit.
func (s *Server) telemetrySent(r *http.Request) bool {
	return s.telemetry != nil && r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, s.base+"/v1/telemetry/")
}
