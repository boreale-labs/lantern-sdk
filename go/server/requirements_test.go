// SPDX-License-Identifier: MIT

package server_test

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// Requirements of the specification that no other test of the server covers.

// invited asks to pair with an invitation's code, over the fixture's own address.
func (f *fixture) invited(code string, scopes ...string) response {
	f.t.Helper()
	body, err := json.Marshal(map[string]any{"schema": 1, "device": "A Switch", "scopes": scopes, "invitation": code})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
}

// L-5.2-5
func TestPairingCodeIsShownInGroups(t *testing.T) {
	f, _, _ := private(t, server.Options{})
	form := regexp.MustCompile(`^[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){1,7}$`)
	seen := map[string]bool{}
	for range 20 {
		r := f.do("POST", "/api/lantern/v1/pairing", []byte(`{"schema":1,"device":"Lea's Switch","scopes":["library"]}`), "Content-Type", "application/json")
		var code lantern.PairingCode
		r.json(t, &code)
		if !form.MatchString(code.Code) {
			t.Errorf("the code %q", code.Code)
		}
		seen[code.Code] = true
	}
	if len(seen) != 20 {
		t.Errorf("%d codes for 20 pairings", len(seen))
	}
}

// L-5.5-3
func TestInvitationsGuessedAreLimited(t *testing.T) {
	k := newKeep(t, server.Options{})
	var inv lantern.Invitation
	k.json("et_lea", "POST", "/admin/invitations", map[string]any{"schema": 1, "user": "sam", "scopes": []string{"library"},
		"expires": k.clk.now().Add(time.Hour).Format("2006-01-02T15:04:05Z"), "devices": 1}).json(t, &inv)
	guesses := 0
	var last response
	for ; guesses < 25; guesses++ { // below the limit of the pairing requests themselves
		if last = k.invited("2222-2222-2222-2222", "library"); last.StatusCode != 410 {
			break
		}
	}
	last.problem(t, 429, "slow_down")
	wait, err := strconv.Atoi(last.Header.Get("Retry-After"))
	if guesses == 0 || err != nil || wait < 1 {
		t.Fatalf("after %d guesses, Retry-After %q", guesses, last.Header.Get("Retry-After"))
	}
	// even the right code is not read before then, and is still good after
	k.invited(inv.Code, "library").problem(t, 429, "slow_down")
	k.clk.advance(time.Duration(wait) * time.Second)
	if r := k.invited(inv.Code, "library"); r.StatusCode != 200 {
		t.Errorf("after Retry-After: %d %s", r.StatusCode, r.body)
	}
}

// L-5.7-4
func TestApprovalGrantsNoMoreThanAskedAndHeld(t *testing.T) {
	k := newKeep(t, server.Options{})
	granted := func(asked []string, decision map[string]any) []string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"schema": 1, "device": "A Switch", "scopes": asked})
		if err != nil {
			t.Fatal(err)
		}
		var code lantern.PairingCode
		k.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").json(t, &code)
		var waiting lantern.AdminPairings
		k.as("et_lea", "GET", "/admin/pairings", nil).json(t, &waiting)
		if len(waiting.Items) != 1 {
			t.Fatalf("waiting: %+v", waiting)
		}
		decision["schema"], decision["decision"] = 1, "approve"
		if r := k.json("et_lea", "POST", "/admin/pairings/"+waiting.Items[0].ID, decision); r.StatusCode != 204 {
			t.Fatalf("approve: %d %s", r.StatusCode, r.body)
		}
		k.clk.advance(10 * time.Second)
		var token lantern.PairingToken
		k.do("GET", code.Poll, nil).json(t, &token)
		slices.Sort(token.Scopes)
		return token.Scopes
	}
	// sam holds saves, which the device did not ask for; it asked for admin, which sam does not hold
	if got := granted([]string{"library", "admin"}, map[string]any{"user": "sam", "scopes": []string{"library", "saves", "admin"}}); !slices.Equal(got, []string{"library"}) {
		t.Errorf("more than asked, or than held: %v", got)
	}
	// without scopes, those asked for; without user, the admin's own account
	if got := granted([]string{"library", "admin"}, map[string]any{"user": "sam"}); !slices.Equal(got, []string{"library"}) {
		t.Errorf("the scopes asked for, of sam's: %v", got)
	}
	if got := granted([]string{"library", "admin"}, map[string]any{}); !slices.Equal(got, []string{"admin", "library"}) {
		t.Errorf("the admin's own account: %v", got)
	}
}

// L-11-6
func TestEachChangeOfARequestIsAnEvent(t *testing.T) {
	w := newWatch(t, server.Options{})
	sam, _ := w.ready("et_sam", "/events")
	lea, _ := w.ready("et_lea", "/events") // an admin
	told := func(field string, value any) {
		t.Helper()
		for name, s := range map[string]*stream{"the account": sam, "the admin": lea} {
			var data map[string]any
			if err := json.Unmarshal([]byte(s.until("request").data), &data); err != nil || data[field] != value {
				t.Errorf("%s is told %v, not %s %v (%v)", name, data, field, value, err)
			}
		}
	}
	ask := func(title string) string {
		t.Helper()
		var made lantern.TitleRequest
		w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": title}).json(t, &made)
		return made.ID
	}
	declined := ask("0100FFFF00010000")
	told("status", "open")
	w.json("et_lea", "POST", "/admin/requests/"+declined, map[string]any{"schema": 1, "decision": "decline"})
	told("status", "declined")
	done := ask("0100FFFF00020000")
	told("status", "open")
	w.json("et_lea", "POST", "/admin/requests/"+done, map[string]any{"schema": 1, "decision": "done"})
	told("status", "done")
	withdrawn := ask("0100FFFF00030000")
	told("status", "open")
	if r := w.as("et_sam", "DELETE", "/requests/"+withdrawn, nil); r.StatusCode != 204 {
		t.Fatalf("withdraw: %d", r.StatusCode)
	}
	told("deleted", true)
}

// L-18.1-2, L-18.1-10
func TestMissedEventsComeBeforeTheFirstHeartbeat(t *testing.T) {
	w := newWatch(t, server.Options{})
	_, start := w.ready("et_sam", "/events")
	titles := []string{"0100ABCD00010000", "0100ABCD00020000", "0100ABCD00030000"}
	for _, title := range titles {
		w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": title})
	}
	again, id := w.ready("et_sam", "/events?since="+url.QueryEscape(start))
	if id != start {
		t.Errorf("ready begins from %s, not from the token given", id)
	}
	for _, title := range titles {
		if b, ok := again.next(3 * time.Second); !ok || b.comment || b.event != "request" || !strings.Contains(b.data, title) {
			t.Fatalf("%+v instead of the request of %s", b, title)
		}
	}
	if b, ok := again.next(7 * time.Second); !ok || !b.comment {
		t.Errorf("caught up, then a heartbeat: %+v", b)
	}
}

// L-20.5-1
func TestErasingForgetsTheDeletionsToo(t *testing.T) {
	w := newWatch(t, server.Options{})
	gen := w.generation("et_sam")
	const other = "switch/0100CD3400020000"
	w.write("et_sam", "wishes", gen, map[string]any{"key": wishKey, "value": wish(wishKey), "updated": "2026-12-04T11:00:00.000Z"},
		map[string]any{"key": other, "value": wish(other), "updated": "2026-12-04T11:00:00.000Z"})
	w.write("et_sam", "wishes", gen, map[string]any{"key": wishKey, "deleted": true, "updated": "2026-12-04T11:30:00.000Z"})
	var doc syncDoc
	w.sync("et_sam", "GET", "/sync/wishes?since=0", nil).json(t, &doc)
	if len(doc.Items) != 2 {
		t.Fatalf("an item and a deletion: %+v", doc)
	}
	if r := w.sync("et_sam", "DELETE", "/sync/wishes", nil); r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	doc = syncDoc{}
	r := w.sync("et_sam", "GET", "/sync/wishes?since=0", nil)
	r.json(t, &doc)
	if r.StatusCode != 200 || len(doc.Items) != 0 || doc.Generation == gen || doc.Generation == "" {
		t.Errorf("%d %s", r.StatusCode, r.body)
	}
}
