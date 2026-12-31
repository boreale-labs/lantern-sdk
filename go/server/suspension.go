// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Why an access is suspended and until when (SPEC.md § 5.11).

// Suspension is why an access is suspended and until when (SPEC.md § 5.11), as its account or its device keeps it.
// The zero value says nothing: a suspension without a reason, lifted by hand, the messages open.
type Suspension struct {
	// Reason is what whoever runs the server wrote for the one suspended to read: never a private note. Plain text of
	// 512 bytes of UTF-8 at most, a line feed its only control character; empty when there is none. Language is its
	// tag, empty when not said.
	Reason   string
	Language string
	// Until is when the server lifts the suspension by itself; the zero time is when somebody does.
	Until time.Time
	// NoMessages closes the account's messages, which a suspension keeps open otherwise (L-5.11-8).
	NoMessages bool
}

// SuspensionKeeper is what an AccountAdmin also implements to keep why an account is suspended (SPEC.md § 5.11).
// MemoryAccounts implements it. Such a store also erases the suspension in UpdateUser whenever a state is given
// (L-5.11-13), gives it in its User and, for a device, in its Device, and holds a key until Hold.Until. Without it,
// the administration API refuses a suspension that says anything.
type SuspensionKeeper interface {
	// SetSuspension says why a frozen account is suspended, or erases that with nil; an active one keeps none. False
	// for an unknown name.
	SetSuspension(ctx context.Context, name string, suspension *Suspension) (bool, error)
}

// lasting is whether something suspended is still so at now: a suspension whose Until has passed is lifted (L-5.11-4).
func lasting(suspended bool, s *Suspension, now time.Time) bool {
	return suspended && (s == nil || s.Until.IsZero() || s.Until.After(now))
}

// Frozen reports whether the account is suspended at now: its State `frozen`, and its suspension not over.
func (u User) Frozen(now time.Time) bool { return lasting(u.State == "frozen", u.Suspension, now) }

// Frozen reports whether the device is suspended at now: Suspended, and its suspension not over.
func (d Device) Frozen(now time.Time) bool { return lasting(d.Suspended, d.Suspension, now) }

// cloneSuspension is a copy that the caller may change.
func cloneSuspension(s *Suspension) *Suspension {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

// wire is `account.suspension`: what was written for the one suspended to read, and no more.
func (s *Suspension) wire(of string) *lantern.Suspension {
	doc := &lantern.Suspension{Of: of}
	if s == nil {
		return doc
	}
	if s.Reason != "" {
		doc.Reason = ptr(s.Reason)
	}
	if s.Language != "" {
		doc.Language = ptr(s.Language)
	}
	if !s.Until.IsZero() {
		doc.Until = ptr(utc(s.Until))
	}
	return doc
}

// reasonSize is the longest reason of a suspension, in bytes of UTF-8 (SPEC.md § 5.11).
const reasonSize = 512

var (
	languageTag = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)
	untilForm   = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
)

// suspensionGiven is the `suspension` an administrator gives with `state: frozen`; 400 on another form (L-5.11-3).
func suspensionGiven(value any, now time.Time) (*Suspension, *Problem) {
	doc, ok := value.(map[string]any)
	if !ok {
		return nil, badRequest("suspension is an object (SPEC.md § 5.11).")
	}
	out := &Suspension{}
	if said := doc["reason"]; said != nil {
		reason, ok := said.(string)
		if !ok || strings.TrimSpace(reason) == "" || len(reason) > reasonSize || !utf8.ValidString(reason) ||
			strings.ContainsFunc(reason, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) {
			return nil, badRequest("reason is a text of 1 to 512 bytes, a line feed its only control character.")
		}
		out.Reason = reason
	}
	if said := doc["language"]; said != nil {
		tag, ok := said.(string)
		if !ok || len(tag) > 35 || !languageTag.MatchString(tag) {
			return nil, badRequest("language is a language tag.")
		}
		out.Language = tag
	}
	if said := doc["until"]; said != nil {
		text, ok := said.(string)
		until, err := time.Parse(time.RFC3339, text)
		if !ok || !untilForm.MatchString(text) || err != nil || !until.After(now) {
			return nil, badRequest("until is a time to come, as 2026-12-07T00:00:00Z.")
		}
		out.Until = until
	}
	if said := doc["messages"]; said != nil {
		messages, ok := said.(bool)
		if !ok {
			return nil, badRequest("messages is true or false.")
		}
		out.NoMessages = !messages
	}
	return out, nil
}
