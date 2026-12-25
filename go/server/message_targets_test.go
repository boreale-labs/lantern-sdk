// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the server's own pages choose, the message
// says so, and whoever stops is chosen no more.

const sendID = "a-client-id-of-the-page"

// chooser is a household whose server's own pages choose by telemetry whom to write to.
type chooser struct {
	*household
	messages server.MessageStore
}

func newChooser(t *testing.T, messages server.MessageStore) *chooser {
	t.Helper()
	store := server.NewMemoryTelemetry()
	d := &household{desk: newDesk(t, server.Options{Telemetry: store, TelemetrySettings: allUses, Messages: messages,
		MessageParts: server.AllMessageParts()}), store: store}
	d.records = d.s.Telemetry()
	d.pair("et_lea2", "lea", everyday, server.IssueOptions{})
	d.pair("et_lea3", "lea", everyday, server.IssueOptions{})
	return &chooser{d, messages}
}

// onBothMessages runs a test over the messages in memory, then in a file.
func onBothMessages(t *testing.T, test func(t *testing.T, d *chooser)) {
	t.Run("memory", func(t *testing.T) { test(t, newChooser(t, server.NewMemoryMessages())) })
	t.Run("sqlite", func(t *testing.T) {
		store, err := sqlitestore.OpenMessages(filepath.Join(t.TempDir(), "messages"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		test(t, newChooser(t, store))
	})
}

func (d *chooser) choose(use string) []server.StoredTelemetry {
	d.t.Helper()
	entries, err := d.records.Entries(context.Background(), "", use)
	if err != nil {
		d.t.Fatal(err)
	}
	return entries
}

// tell writes to these consoles, and gives the ids of the messages.
func (d *chooser) tell(consoles []server.StoredTelemetry, draft server.MessageDraft) (ids []string) {
	d.t.Helper()
	draft.Body = "Hello"
	kept, err := d.s.WriteToConsoles(context.Background(), draft, consoles)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, m := range kept {
		ids = append(ids, m.ID)
	}
	return ids
}

// named are the consoles that the last message of the account names, sorted, each with its device.
func (d *chooser) named(token string) string {
	d.t.Helper()
	last := d.desk.messages(token).Items[0]
	if last.Targeted == nil || !*last.Targeted || last.Body != "Hello" {
		d.t.Fatalf("not a message that was chosen: %+v", last)
	}
	var out []string
	for _, t := range last.Targets {
		out = append(out, t.Console+" "+t.Device)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (d *chooser) expect(what, got, want string) {
	d.t.Helper()
	if got != want {
		d.t.Errorf("%s: %q, not %q", what, got, want)
	}
}

// Once for an account, however many of its consoles are chosen, and by no other use. L-5.9-48
func TestAMessageSaysThatItWasChosenAndForWhichConsoles(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.sent("et_lea2", otherEntry, changedBy(nil), 201)
		d.sent("et_lea2", "/telemetry/"+theOther+"/"+theNotes, changedBy(nil), 201) // the same console by another of its apps
		d.sent("et_noa", oneEntry, changedBy(uses("view")), 201)                    // shared, and not to be chosen by
		if all, chosen := d.choose(""), d.choose("messages"); len(all) != 4 || len(chosen) != 3 {
			t.Fatalf("%d entries, %d to choose from", len(all), len(chosen))
		}
		made := d.tell(d.choose(""), server.MessageDraft{}) // whatever it is given, that use is the agreement
		if len(made) != 1 || len(d.desk.messages("et_noa").Items) != 0 {
			t.Errorf("written: %q", made)
		}
		both := theOther + " lea2's console, " + theConsole + " lea's console"
		d.expect("named", d.named("et_lea"), both)
		d.expect("named to another device", d.named("et_lea2"), both)
		if shown := (lantern.Abilities{}).Show(&d.desk.messages("et_lea").Items[0]); !shown.Stop {
			t.Error("the app is not told to lead to stopping it") // L-5.9-50
		}
		r := d.as("et_ada", "GET", "/admin/messages", nil)
		r.valid(t, "admin-messages")
		var page lantern.AdminMessages
		if r.json(t, &page); len(page.Items) != 1 || page.Items[0].Targeted == nil || len(page.Items[0].Targets) != 2 {
			t.Errorf("to the administrators: %s", r.body)
		}
		if _, err := d.s.WriteMessage(context.Background(), server.MessageDraft{Everyone: true, Body: "Everyone"}); err != nil {
			t.Fatal(err)
		}
		if last := d.desk.messages("et_lea").Items[0]; last.Targeted != nil || last.Targets != nil {
			t.Errorf("one that was not chosen: %+v", last)
		}
	})
}

func TestEachAccountHasItsOwnMessage(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		ctx := context.Background()
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.sent("et_noa", otherEntry, changedBy(nil), 201)
		chosen, draft := d.choose("messages"), server.MessageDraft{ClientID: sendID, Level: "quiet", Author: "Ada"}
		lea := slices.DeleteFunc(slices.Clone(chosen), func(e server.StoredTelemetry) bool { return e.User != "lea" })
		first := d.tell(lea, draft) // a send cut short
		made := d.tell(chosen, draft)
		if len(made) != 2 || made[0] != first[0] || !slices.Equal(d.tell(chosen, draft), made) {
			t.Errorf("the same send again: %q, then %q", first, made)
		}
		d.expect("lea's", d.named("et_lea"), theConsole+" lea's console")
		d.expect("noa's", d.named("et_noa"), theOther+" noa's console")
		if m := d.desk.messages("et_lea").Items[0]; *m.Level != "quiet" || *m.Author != "Ada" {
			t.Errorf("the draft's: %+v", m)
		}
		for status, bad := range map[int][]server.MessageDraft{
			409: {{ClientID: sendID, Body: "Another"}},
			400: {{ClientID: "short", Body: "Hello"}, {Level: "loud", Body: "Hello"}, {Body: " "}},
		} {
			for _, draft := range bad {
				var p *server.Problem
				if kept, err := d.s.WriteToConsoles(ctx, draft, chosen); !errors.As(err, &p) || p.Status != status || len(kept) != 0 {
					t.Errorf("%+v: %v %v", draft, kept, err)
				}
			}
		}
		for _, bad := range []server.MessageDraft{{User: "lea", Body: "Hello"}, {Everyone: true, Body: "Hello"}, {ReplyTo: made[0], Body: "Hello"}} {
			if _, err := d.s.WriteToConsoles(ctx, bad, chosen); err == nil {
				t.Errorf("%+v was written", bad)
			}
		}
		if none := d.tell(nil, server.MessageDraft{}); len(none) != 0 || len(d.desk.messages("et_lea").Items) != 1 || len(d.desk.messages("et_noa").Items) != 1 {
			t.Errorf("for no console: %q", none)
		}
	})
}

// Nor is it by a message prepared before; the message stays, without it. L-5.9-51
func TestAConsoleThatStopsIsChosenNoMore(t *testing.T) {
	for how, stop := range map[string]func(d *chooser){
		"the use":   func(d *chooser) { d.erase("et_lea", oneEntry+"/messages", 204) },
		"the entry": func(d *chooser) { d.erase("et_lea", oneEntry, 204) },
		"all":       func(d *chooser) { d.erase("et_lea", "/telemetry", 204) },
		"a new document without it": func(d *chooser) {
			d.sent("et_lea", oneEntry, changedBy(map[string]any{"uses": []string{"view"}, "consent": secondOne}), 200)
		},
		"signing out": func(d *chooser) { d.erase("et_lea", "/account/devices/current", 204) },
		"the device revoked": func(d *chooser) {
			if _, err := d.accounts.Revoke(context.Background(), d.ids["et_lea"]); err != nil { // not through the server
				d.t.Fatal(err)
			}
		},
		"the owner":     func(d *chooser) { d.set(server.TelemetrySettings{Uses: []string{"view"}}) },
		"telemetry off": func(d *chooser) { d.set(server.TelemetrySettings{}) },
		"its age": func(d *chooser) {
			d.set(server.TelemetrySettings{Uses: lantern.TelemetryUses, Days: 30})
			d.clk.advance(40 * day)
		},
		"its only use left": func(d *chooser) {
			d.erase("et_lea", oneEntry+"/view", 204)
			d.erase("et_lea", oneEntry+"/messages", 204)
		},
	} {
		t.Run(how, func(t *testing.T) {
			onBothMessages(t, func(t *testing.T, d *chooser) {
				d.sent("et_lea", oneEntry, changedBy(nil), 201)
				prepared := d.choose("messages")
				d.tell(prepared, server.MessageDraft{})
				d.expect("before", d.named("et_lea3"), theConsole+" lea's console")
				stop(d)
				d.expect("after", d.named("et_lea3"), "")
				if made := d.tell(prepared, server.MessageDraft{}); len(made) != 0 || len(d.desk.messages("et_lea3").Items) != 1 {
					t.Errorf("written after: %q", made)
				}
			})
		})
	}
}

const day = 24 * time.Hour

// L-5.9-51
func TestOnlyWhatStoppedIsTakenOut(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.sent("et_lea", notesEntry, changedBy(nil), 201)
		d.sent("et_lea2", otherEntry, changedBy(nil), 201)
		d.sent("et_noa", oneEntry, changedBy(nil), 201) // the same id, for another account
		d.tell(d.choose("messages"), server.MessageDraft{})
		d.erase("et_lea", oneEntry+"/view", 204)     // not the use
		d.erase("et_lea", oneEntry+"/messages", 204) // by one app: the other still lets it be chosen
		d.expect("by another app", d.named("et_lea"), theOther+" lea2's console, "+theConsole+" lea's console")
		d.erase("et_lea", notesEntry, 204)
		d.expect("by none", d.named("et_lea"), theOther+" lea2's console")
		d.expect("another account's", d.named("et_noa"), theConsole+" noa's console")
	})
}

func TestAnAgreementMadeAnewIsAnotherChoice(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		prepared := d.choose("messages")
		d.tell(prepared, server.MessageDraft{})
		d.erase("et_lea", "/telemetry", 204)
		d.sent("et_lea", oneEntry, changedBy(map[string]any{"consent": secondOne}), 201)
		d.expect("the message of before", d.named("et_lea"), "")
		if made := d.tell(prepared, server.MessageDraft{}); len(made) != 0 {
			t.Errorf("by the agreement of before: %q", made)
		}
		if made := d.tell(d.choose("messages"), server.MessageDraft{}); len(made) != 1 {
			t.Errorf("by the new one: %q", made)
		}
		d.expect("the new message", d.named("et_lea"), theConsole+" lea's console")
	})
}

func TestAnAccountDeletedGetsNothing(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		prepared := d.choose("messages")
		d.tell(prepared, server.MessageDraft{})
		d.erase("et_ada", "/admin/users/lea?confirm=lea", 204)
		made := d.tell(prepared, server.MessageDraft{})
		if targets, err := d.messages.Targets(context.Background(), ""); err != nil || len(made) != 0 || len(targets) != 0 {
			t.Errorf("%q %+v %v", made, targets, err)
		}
	})
}

// Its account is told, as of any other message.
func TestAMessageToConsolesIsAnEvent(t *testing.T) {
	d := newDesk(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30}, Telemetry: server.NewMemoryTelemetry(), TelemetrySettings: allUses})
	c := &chooser{household: &household{desk: d, records: d.s.Telemetry()}}
	c.sent("et_lea", oneEntry, changedBy(nil), 201)
	w := &watch{keep: d.keep}
	stream, _ := w.ready("et_lea", "/events")
	made := c.tell(c.choose("messages"), server.MessageDraft{})
	if got, want := stream.until("message").data, fmt.Sprintf(`{"from":"server","id":%q,"level":"info","schema":1,"unread":1}`, made[0]); got != want {
		t.Errorf("%s, not %s", got, want)
	}
}

// A server started again without its telemetry shares nothing any more. L-5.9-51
func TestNoTargetWithoutTelemetry(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		ctx := context.Background()
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		chosen := d.choose("messages")
		made := d.tell(chosen, server.MessageDraft{})
		again := newDesk(t, server.Options{Messages: d.messages})
		if targets, err := d.messages.Targets(ctx, ""); err != nil || len(targets) != 1 || len(targets[made[0]]) != 0 {
			t.Errorf("%+v %v", targets, err)
		}
		if _, err := again.s.WriteToConsoles(ctx, server.MessageDraft{Body: "Hello"}, chosen); err == nil || !strings.Contains(err.Error(), "Telemetry") {
			t.Error(err)
		}
	})
}

// stuck is a store of messages that takes no console out.
type stuck struct{ server.MessageStore }

func (stuck) Untarget(context.Context, server.TelemetryKey) error {
	return errors.New("the disk is full")
}

// What cannot be taken out of the messages is not said to be stopped: the entry stays, to be stopped again.
func TestAStopThatTheMessagesDidNotTakeIsNotOne(t *testing.T) {
	d := newChooser(t, stuck{server.NewMemoryMessages()})
	d.sent("et_lea", oneEntry, changedBy(nil), 201)
	for _, path := range []string{oneEntry, oneEntry + "/messages", "/telemetry"} {
		d.erase("et_lea", path, 500)
	}
	if kept := d.kept(); len(kept) != 1 || !slices.Contains(kept[0].Uses, "messages") {
		t.Errorf("%+v", kept)
	}
}

// No lock is waited for by two at once, and whoever stopped is in no message.
func TestWritingWhileConsolesStop(t *testing.T) {
	onBothMessages(t, func(t *testing.T, d *chooser) {
		const rounds = 60
		ctx := context.Background()
		ask := func(token, method, path string, body any) {
			if r := d.json(token, method, path, body); r.StatusCode >= 500 {
				t.Errorf("%s %s: %d %s", method, path, r.StatusCode, r.body)
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range rounds {
				ask("et_lea", "PUT", oneEntry, changedBy(map[string]any{"consent": fmt.Sprintf("an-agreement-of-round-%03d", i)}))
				ask("et_lea", "DELETE", oneEntry+"/view", nil)
				if err := d.records.StopAll(ctx, "lea"); err != nil {
					t.Error(err)
				}
			}
		})
		for range 2 {
			wg.Go(func() {
				for range rounds {
					chosen, err := d.records.Entries(ctx, "", "messages")
					if err == nil {
						_, err = d.s.WriteToConsoles(ctx, server.MessageDraft{Body: "Hello"}, chosen)
					}
					if err != nil {
						t.Error(err)
					}
					ask("et_lea2", "GET", "/messages", nil)
					ask("et_ada", "GET", "/admin/messages", nil)
				}
			})
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("two wait for each other")
		}
		targets, err := d.messages.Targets(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		for id, named := range targets {
			if len(named) != 0 {
				t.Errorf("%s still names %+v", id, named)
			}
		}
	})
}
