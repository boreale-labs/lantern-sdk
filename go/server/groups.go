// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// One account's devices together (SPEC.md § 28): the letterbox of Options.Groups. A store holds, for each account,
// homebrew, device and name, the last sealed document taken, as sent, and reads none: it has no key. The server does the
// protocol's work: who may take part, the turns, the limits and what is erased. Nothing here is in the account's
// activity, and no event tells of it.

// GroupHomebrewsLimit is the most homebrews whose groups one device takes part in (L-28-10).
const GroupHomebrewsLimit = 8

const (
	// groupBody is one request: 16 documents in base64, and room.
	groupBody       = 512 << 10
	groupSealedText = (lantern.GroupSealedLimit + 2) / 3 * 4
)

// StoredGroupDocument is a sealed document as it was sent (Sealed, its base64), and Change, the store's count when it
// was kept: what an answer's `since` is compared with.
type StoredGroupDocument struct {
	User, Homebrew, DeviceID, Name string
	Seq                            int64
	Sealed                         string
	Change                         int64
}

// GroupStore is what the server keeps of its accounts' groups. The server calls it under one lock of its own.
// NewMemoryGroups is one; package sqlitestore keeps them in a file.
type GroupStore interface {
	// Documents are what an account's devices keep, every homebrew.
	Documents(ctx context.Context, user string) ([]StoredGroupDocument, error)
	// Keep keeps each in place of the one of its account, homebrew, device and name, with the next change, set by the
	// store: all of them, or none.
	Keep(ctx context.Context, documents []StoredGroupDocument) error
	// Change is the change of the last document kept, never one given before.
	Change(ctx context.Context) (int64, error)
	// Saw notes when a device last passed, to the minute.
	Saw(ctx context.Context, deviceID, at string) error
	// Seen is what Saw noted, "" when it noted nothing.
	Seen(ctx context.Context, deviceID string) (string, error)
	// Users are the accounts whose devices keep something.
	Users(ctx context.Context) ([]string, error)
	// Erase erases an account's documents, of one homebrew or of all when homebrew is "", of one device or of all when
	// deviceID is "".
	Erase(ctx context.Context, user, homebrew, deviceID string) error
	// Clear erases everything: its owner turned the family off (L-28-12).
	Clear(ctx context.Context) error
}

// MemoryGroups are groups held in memory: gone with the process, which L-28-40 has its devices send again.
type MemoryGroups struct {
	mu        sync.Mutex
	documents map[[4]string]StoredGroupDocument
	seen      map[string]string
	change    int64
}

var _ GroupStore = (*MemoryGroups)(nil)

// NewMemoryGroups is an empty MemoryGroups.
func NewMemoryGroups() *MemoryGroups {
	// From the clock: a `since` from before a restart stays behind what is kept after it.
	return &MemoryGroups{documents: map[[4]string]StoredGroupDocument{}, seen: map[string]string{}, change: time.Now().UnixMilli()}
}

// Documents implements GroupStore.
func (m *MemoryGroups) Documents(_ context.Context, user string) ([]StoredGroupDocument, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StoredGroupDocument
	for _, d := range m.documents {
		if d.User == user {
			out = append(out, d)
		}
	}
	return out, nil
}

// Keep implements GroupStore.
func (m *MemoryGroups) Keep(_ context.Context, documents []StoredGroupDocument) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range documents {
		m.change++
		d.Change = m.change
		m.documents[[4]string{d.User, d.Homebrew, d.DeviceID, d.Name}] = d
	}
	return nil
}

// Change implements GroupStore.
func (m *MemoryGroups) Change(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.change, nil
}

// Saw implements GroupStore.
func (m *MemoryGroups) Saw(_ context.Context, deviceID, at string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen[deviceID] = at
	return nil
}

// Seen implements GroupStore.
func (m *MemoryGroups) Seen(_ context.Context, deviceID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen[deviceID], nil
}

// Users implements GroupStore.
func (m *MemoryGroups) Users(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, d := range m.documents {
		out = append(out, d.User)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Erase implements GroupStore.
func (m *MemoryGroups) Erase(_ context.Context, user, homebrew, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	still := map[string]bool{}
	for key, d := range m.documents {
		if d.User == user && (homebrew == "" || d.Homebrew == homebrew) && (deviceID == "" || d.DeviceID == deviceID) {
			delete(m.documents, key)
		} else {
			still[d.DeviceID] = true
		}
	}
	for id := range m.seen {
		if !still[id] {
			delete(m.seen, id)
		}
	}
	return nil
}

// Clear implements GroupStore.
func (m *MemoryGroups) Clear(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.documents)
	clear(m.seen)
	return nil
}

func (s *Server) setupGroups(opts Options) error {
	if opts.Groups == nil {
		return nil
	}
	if opts.Accounts == nil {
		return errors.New("lantern: a group is an account's: Options.Groups needs Options.Accounts")
	}
	s.groups = opts.Groups
	s.SetGroupsNew(!opts.GroupsClosed)
	return s.SetGroupsOn(context.Background(), !opts.GroupsOff)
}

// GroupsOn is the owner's switch of one account's devices together (SPEC.md § 28).
func (s *Server) GroupsOn() bool { return !s.groupsOff.Load() }

// SetGroupsOn turns the family on or off, from the next request. Turned off, everything the devices left is erased
// (L-28-12).
func (s *Server) SetGroupsOn(ctx context.Context, on bool) error {
	s.groupsMu.Lock()
	defer s.groupsMu.Unlock()
	s.groupsOff.Store(!on)
	if !on && s.groups != nil {
		return s.groups.Clear(ctx)
	}
	return nil
}

// GroupsNew is whether the server takes a device that keeps nothing in a group yet.
func (s *Server) GroupsNew() bool { return !s.groupsClosed.Load() }

// SetGroupsNew closes the groups to new devices, or opens them again, from the next request: closed, those that take
// part go on, and the handshake says `limits.groups_new` at false (L-28-5).
func (s *Server) SetGroupsNew(open bool) { s.groupsClosed.Store(!open) }

// eraseGroups erases what an account's devices left, or one of them.
func (s *Server) eraseGroups(ctx context.Context, user, homebrew, deviceID string) error {
	if s.groups == nil {
		return nil
	}
	s.groupsMu.Lock()
	defer s.groupsMu.Unlock()
	return s.groups.Erase(ctx, user, homebrew, deviceID)
}

// sweepGroups erases what devices without an access left, once a minute at most: a token revoked or expired without
// the server (L-28-12).
func (s *Server) sweepGroups(ctx context.Context) error {
	if s.groups == nil || !s.purges.due("groups", s.now(), false) {
		return nil
	}
	s.groupsMu.Lock()
	defer s.groupsMu.Unlock()
	users, err := s.groups.Users(ctx)
	if err != nil {
		return err
	}
	for _, user := range users {
		if _, err := s.sweepGroupsOfLocked(ctx, user); err != nil {
			return err
		}
	}
	return nil
}

// sweepGroupsOfLocked is sweepGroups for one account, at once; it gives the devices that have an access. s.groupsMu is
// held.
func (s *Server) sweepGroupsOfLocked(ctx context.Context, user string) (map[string]bool, error) {
	documents, err := s.groups.Documents(ctx, user)
	if err != nil {
		return nil, err
	}
	devices, err := s.accounts.Devices(ctx, user) // read last: a device just paired is there
	if err != nil {
		return nil, err
	}
	live, now := map[string]bool{}, s.now()
	for _, d := range devices {
		if d.Live(now) {
			live[d.ID] = true
		}
	}
	gone := map[string]bool{}
	for _, d := range documents {
		if !live[d.DeviceID] && !gone[d.DeviceID] {
			gone[d.DeviceID] = true
			if err := s.groups.Erase(ctx, user, "", d.DeviceID); err != nil {
				return nil, err
			}
		}
	}
	return live, nil
}

func groupHomebrew(r *http.Request) (string, *Problem) {
	if _, p := query(r); p != nil {
		return "", p
	}
	id := argsOf(r)[0]
	if !lantern.IsHomebrewID(id) {
		return "", badRequest("Not a homebrew's id (SPEC.md § 8.1).")
	}
	return id, nil
}

func badGroup() *Problem {
	return badRequest("documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).")
}

func groupTooLarge(detail string) *Problem { return NewProblem(413, "too_large", detail) }

// groupSent is one document sent. What is not sealed is refused, and never kept (L-28-9).
func groupSent(value any) (StoredGroupDocument, *Problem) {
	var none StoredGroupDocument
	doc, ok := value.(map[string]any)
	if !ok {
		return none, badGroup()
	}
	name, named := doc["name"].(string)
	number, numbered := doc["seq"].(json.Number)
	sealed, isText := doc["sealed"].(string)
	seq, err := number.Int64()
	if !named || !lantern.IsGroupName(name) || !numbered || err != nil || seq < 1 || seq > lantern.GroupSeqLimit || !isText {
		return none, badGroup()
	}
	big := "A sealed document is " + strconv.Itoa(lantern.GroupSealedLimit) + " bytes at most (SPEC.md § 28)."
	if len(sealed) > groupSealedText {
		return none, groupTooLarge(big)
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || strings.ContainsAny(sealed, "\r\n") {
		return none, badGroup()
	}
	if len(raw) > lantern.GroupSealedLimit {
		return none, groupTooLarge(big)
	}
	if lantern.GroupKeyIDOf(raw) == "" {
		return none, badRequest("A group's document begins with LTNGRP01 (SPEC.md § 28).")
	}
	return StoredGroupDocument{Name: name, Seq: seq, Sealed: sealed}, nil
}

// handleGroupExchange is POST <base>/v1/groups/{homebrew}: what changed comes in, what the other devices of the caller's
// account left goes out, and no other account's, administrators included (L-28-8).
func (s *Server) handleGroupExchange(w http.ResponseWriter, r *http.Request) *Problem {
	homebrew, p := groupHomebrew(r)
	if p != nil {
		return p
	}
	body, p := documentOf(r, groupBody, map[string]int{"sealed": groupBody})
	if p != nil {
		return p
	}
	since, isText := body["since"].(string)
	if body["since"] != nil && !isText {
		return badRequest("since is a string (SPEC.md § 28).")
	}
	list, ok := body["documents"].([]any)
	if !ok || len(list) > lantern.GroupNamesLimit {
		return badGroup()
	}
	c := callerOf(r)
	sent := make([]StoredGroupDocument, 0, len(list))
	names := map[string]bool{}
	for _, each := range list {
		d, p := groupSent(each)
		if p != nil {
			return p
		}
		if names[d.Name] {
			return badGroup()
		}
		names[d.Name] = true
		d.User, d.Homebrew, d.DeviceID = c.name, homebrew, c.deviceID
		sent = append(sent, d)
	}
	doc, err := s.groupExchange(r.Context(), c, homebrew, since, sent)
	if err != nil {
		return s.fail(r, err)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

func (s *Server) groupExchange(ctx context.Context, c *caller, homebrew, since string, sent []StoredGroupDocument) (*lantern.GroupExchange, error) {
	s.groupsMu.Lock()
	defer s.groupsMu.Unlock()
	if !s.GroupsOn() { // turned off since the request was let in
		return nil, NotFound("This server does not offer it.")
	}
	// A token revoked or expired elsewhere, the caller's own included (L-28-12).
	live, err := s.sweepGroupsOfLocked(ctx, c.name)
	if err != nil {
		return nil, err
	}
	if !live[c.deviceID] {
		return nil, unauthorized("Unknown, revoked or expired token.", true)
	}
	count, err := s.groups.Change(ctx)
	if err != nil {
		return nil, err
	}
	// A `since` this server no longer knows gives everything, and no error.
	var seenUpTo int64
	if after, ok := strings.CutPrefix(since, "g_"); ok {
		if n, err := strconv.ParseUint(after, 10, 63); err == nil && int64(n) <= count {
			seenUpTo = int64(n)
		}
	}
	kept, err := s.groups.Documents(ctx, c.name)
	if err != nil {
		return nil, err
	}
	mine := groupMine(kept, homebrew, c.deviceID)
	if len(sent) > 0 {
		if len(mine) == 0 && !s.GroupsNew() { // L-28-5
			return nil, NewProblem(403, "forbidden", "This server takes no new device in a group (SPEC.md § 28).")
		}
		homebrews := map[string]bool{}
		for _, d := range kept {
			if d.DeviceID == c.deviceID && d.Homebrew != homebrew {
				homebrews[d.Homebrew] = true
			}
		}
		if len(homebrews) >= GroupHomebrewsLimit {
			return nil, groupTooLarge("A device takes part in " + strconv.Itoa(GroupHomebrewsLimit) + " homebrews' groups at most.")
		}
		names := map[string]bool{}
		for name := range mine {
			names[name] = true
		}
		for _, d := range sent {
			names[d.Name] = true
		}
		if len(names) > lantern.GroupNamesLimit {
			return nil, groupTooLarge("A device keeps " + strconv.Itoa(lantern.GroupNamesLimit) + " names for one homebrew at most.")
		}
	}
	// One sent again, or older, is ignored, not refused (L-28-7).
	newer := slices.DeleteFunc(slices.Clone(sent), func(d StoredGroupDocument) bool {
		have, ok := mine[d.Name]
		return ok && d.Seq <= have.Seq
	})
	if len(newer) > 0 {
		if err := s.groups.Keep(ctx, newer); err != nil {
			return nil, err
		}
		if kept, err = s.groups.Documents(ctx, c.name); err != nil {
			return nil, err
		}
		if count, err = s.groups.Change(ctx); err != nil {
			return nil, err
		}
		mine = groupMine(kept, homebrew, c.deviceID)
	}
	if len(mine) > 0 {
		now := s.now().UTC().Format("2006-01-02T15:04") + ":00Z"
		was, err := s.groups.Seen(ctx, c.deviceID)
		if err != nil {
			return nil, err
		}
		if was != now {
			if err := s.groups.Saw(ctx, c.deviceID, now); err != nil {
				return nil, err
			}
		}
	}
	kept = slices.DeleteFunc(kept, func(d StoredGroupDocument) bool { return d.Homebrew != homebrew })
	slices.SortFunc(kept, func(a, b StoredGroupDocument) int {
		if by := strings.Compare(a.DeviceID, b.DeviceID); by != 0 {
			return by
		}
		return strings.Compare(a.Name, b.Name)
	})
	own := lantern.GroupExchangeDevices{DeviceID: c.deviceID, Current: true, Documents: []lantern.GroupExchangeDevicesDocuments{}}
	var others []lantern.GroupExchangeDevices
	for _, d := range kept {
		if d.DeviceID == c.deviceID {
			own.Documents = append(own.Documents, lantern.GroupExchangeDevicesDocuments{Name: d.Name, Seq: d.Seq})
			continue
		}
		if len(others) == 0 || others[len(others)-1].DeviceID != d.DeviceID {
			entry := lantern.GroupExchangeDevices{DeviceID: d.DeviceID, Documents: []lantern.GroupExchangeDevicesDocuments{}}
			at, err := s.groups.Seen(ctx, d.DeviceID)
			if err != nil {
				return nil, err
			}
			if at != "" {
				entry.Seen = &at
			}
			others = append(others, entry)
		}
		if d.Change > seenUpTo {
			last := &others[len(others)-1]
			last.Documents = append(last.Documents, lantern.GroupExchangeDevicesDocuments{Name: d.Name, Seq: d.Seq, Sealed: ptr(d.Sealed)})
		}
	}
	return &lantern.GroupExchange{Schema: lantern.Schema, Since: "g_" + strconv.FormatInt(count, 10),
		Devices: append([]lantern.GroupExchangeDevices{own}, others...)}, nil
}

// groupMine is what a device keeps for a homebrew, by name.
func groupMine(kept []StoredGroupDocument, homebrew, deviceID string) map[string]StoredGroupDocument {
	mine := map[string]StoredGroupDocument{}
	for _, d := range kept {
		if d.Homebrew == homebrew && d.DeviceID == deviceID {
			mine[d.Name] = d
		}
	}
	return mine
}

// handleGroupLeave is DELETE <base>/v1/groups/{homebrew}/devices/current: what the calling device keeps there.
func (s *Server) handleGroupLeave(w http.ResponseWriter, r *http.Request) *Problem {
	homebrew, p := groupHomebrew(r)
	if p != nil {
		return p
	}
	c := callerOf(r)
	if err := s.eraseGroups(r.Context(), c.name, homebrew, c.deviceID); err != nil {
		return s.fail(r, err)
	}
	return noContent(w, r)
}

// handleGroupErase is DELETE <base>/v1/groups/{homebrew}: what every device of the account keeps there.
func (s *Server) handleGroupErase(w http.ResponseWriter, r *http.Request) *Problem {
	homebrew, p := groupHomebrew(r)
	if p != nil {
		return p
	}
	if err := s.eraseGroups(r.Context(), callerOf(r).name, homebrew, ""); err != nil {
		return s.fail(r, err)
	}
	return noContent(w, r)
}
