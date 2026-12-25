// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"maps"
	"slices"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Messages whose readers were chosen by the telemetry they share for it (SPEC.md § 5.9, § 5.10): the server's own pages
// choose, each message says so, and whoever stops is chosen no more.
//
// The lock of telemetry is always taken before messagesMu, never while it is held.

// messageTargetsMost is the most consoles a message names, the most its document may.
const messageTargetsMost = 64

// Target is a console a message was chosen for by its telemetry (L-5.9-48): Console and Homebrew, those of its entry
// (SPEC.md § 5.10), and Device, the name of the device that sent it.
type Target struct {
	Console, Homebrew, Device string
}

// Targets implements MessageStore.
func (m *MemoryMessages) Targets(_ context.Context, user string) (map[string][]Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]Target{}
	for _, o := range m.messages {
		if targets, targeted := m.targets[o.ID]; targeted && (user == "" || o.User == user) {
			out[o.ID] = slices.Clone(targets)
		}
	}
	return out, nil
}

// Untarget implements MessageStore.
func (m *MemoryMessages) Untarget(_ context.Context, key TelemetryKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.messages {
		if targets, targeted := m.targets[o.ID]; targeted && (key.User == "" || o.User == key.User) {
			m.targets[o.ID] = slices.DeleteFunc(targets, func(t Target) bool {
				return key.User == "" || t.Console == key.Console && t.Homebrew == key.Homebrew
			})
		}
	}
	return nil
}

// unchosen is a console that may be chosen no more: the messages that were for it say so no longer (L-5.9-51). Called
// under the telemetry's lock.
func (s *Server) unchosen(ctx context.Context, e StoredTelemetry) error {
	if s.messages == nil {
		return nil
	}
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	return s.messages.Untarget(ctx, e.TelemetryKey)
}

// settleTargets takes out of the messages of an account, or of everyone when user is empty, the consoles whose
// telemetry is to go by itself: before messagesMu is taken.
func (s *Server) settleTargets(ctx context.Context, user string) error {
	if s.telemetry == nil {
		return nil
	}
	return s.telemetry.settle(ctx, user)
}

// targetsDoc are the consoles a message names: each once, whichever of its apps it was chosen by.
func targetsDoc(targets []Target) (out []lantern.MessageTarget) {
	for _, t := range targets {
		if len(out) < messageTargetsMost && !slices.ContainsFunc(out, func(o lantern.MessageTarget) bool { return o.Console == t.Console }) {
			out = append(out, lantern.MessageTarget{Console: t.Console, Device: t.Device})
		}
	}
	return out
}

// WriteToConsoles writes to the accounts of the consoles chosen by their telemetry, as WriteMessage does, for a
// server's own pages: one message for each account, by name, that says it was chosen and for which consoles
// (L-5.9-48). The draft has no User, Everyone nor ReplyTo.
//
// consoles are entries that Server.Telemetry().Entries gave with the use `messages`: that use is the only agreement to
// be chosen. One that stopped it since, or agreed anew, is left out, and an account with none left gets nothing
// (L-5.9-51): count what is given back. The same ClientID again gives the same messages, and writes those that a cut
// kept from being written. With an error, what is given back was written.
func (s *Server) WriteToConsoles(ctx context.Context, d MessageDraft, consoles []StoredTelemetry) ([]StoredMessage, error) {
	if s.messages == nil {
		return nil, errNoMessages
	}
	if s.telemetry == nil {
		return nil, errors.New("lantern: WriteToConsoles needs Options.Telemetry")
	}
	if d.User != "" || d.Everyone || d.ReplyTo != "" {
		return nil, errors.New("lantern: WriteToConsoles writes to the accounts of the consoles: no User, Everyone nor ReplyTo")
	}
	if d.ClientID == "" {
		d.ClientID = randomID("", 18)
	}
	if !clientIDPattern.MatchString(d.ClientID) {
		return nil, badRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.")
	}
	byUser := map[string][]StoredTelemetry{}
	for _, e := range consoles {
		byUser[e.User] = append(byUser[e.User], e)
	}
	defer s.underway.begin().end()
	send := d.ClientID
	var out []StoredMessage
	for _, user := range slices.Sorted(maps.Keys(byUser)) {
		d.User, d.ClientID = user, lantern.SHA256Hex([]byte(send+"\n"+user))
		doc, err := d.document()
		if err != nil {
			return out, err
		}
		var kept StoredMessage
		var made bool
		var to []string
		written := false
		err = s.telemetry.choosing(ctx, user, byUser[user], func(chosen []StoredTelemetry) error {
			if len(chosen) == 0 {
				return nil
			}
			if found, err := s.accounts.User(ctx, user); err != nil || found == nil {
				return err
			}
			targets := make([]Target, len(chosen))
			for i, e := range chosen {
				targets[i] = Target{Console: e.Console, Homebrew: e.Homebrew, Device: e.Device}
			}
			var err error
			kept, made, to, err = s.keepAsServer(ctx, doc, d.By, targets)
			written = err == nil
			return err
		})
		if err != nil {
			return out, err
		}
		if made { // said once the telemetry's lock is released
			s.messageEvent(ctx, to, &kept)
		}
		if written {
			out = append(out, kept)
		}
	}
	return out, nil
}
