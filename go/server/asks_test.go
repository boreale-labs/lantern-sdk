// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2): the server's side, and the client
// against it.

// requiring is a server whose owner requires the section system and the use view, and proposes play and statistics.
func requiring(more func(*server.TelemetrySettings)) server.TelemetrySettings {
	s := server.TelemetrySettings{Uses: []string{"view", "statistics", "history"}, Required: []string{"view", "system"},
		Proposed: []string{"statistics", "play"}}
	if more != nil {
		more(&s)
	}
	return s
}

// ask is a pairing request of nobody's, with fields more.
func (d *household) ask(more map[string]any) response {
	d.t.Helper()
	body, err := json.Marshal(with(map[string]any{"schema": 1, "device": "Deck", "scopes": []string{"library"}}, more))
	if err != nil {
		d.t.Fatal(err)
	}
	return d.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
}

// member is a member of a document as it was sent.
func member(t *testing.T, r response, name string) any {
	t.Helper()
	var doc map[string]any
	r.json(t, &doc)
	return doc[name]
}

// L-5.10-67: no `asks` by default, and a pairing as before.
func TestAsksNothingIsProposedNorRequiredUntilTheOwnerSaysSo(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), allUses)
	if d.hello("et_lea").Asks != nil || d.hello("").Asks != nil || d.records.Asks() != nil {
		t.Error("asks without the owner's word")
	}
	if s := d.records.Settings(); len(s.Required) != 0 || len(s.Proposed) != 0 || !s.HeldFrom.IsZero() {
		t.Errorf("%+v", s)
	}
	if r := d.ask(nil); r.StatusCode != 200 {
		t.Errorf("a pairing as before: %d %s", r.StatusCode, r.body)
	}
	if held, err := d.s.HeldDevices(context.Background(), ""); err != nil || len(held) != 0 {
		t.Errorf("held %v %v", held, err)
	}
}

// L-4.2-19, L-5.10-65, L-5.10-66: before any token, with what an account reads in `telemetry` and `limits`.
func TestAsksIsTheSameForEveryCaller(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), requiring(func(s *server.TelemetrySettings) {
		s.HeldFrom = time.Date(2027, 1, 12, 1, 0, 0, 0, time.FixedZone("", 3600))
	}))
	account, nobody, without := d.hello("et_lea"), d.hello(""), d.hello("et_deck")
	if account.Asks == nil || !reflect.DeepEqual(account.Asks, nobody.Asks) || !reflect.DeepEqual(account.Asks, without.Asks) {
		t.Fatalf("%+v %+v %+v", account.Asks, nobody.Asks, without.Asks)
	}
	said := account.Asks.Telemetry
	d.equal("sections", said.Sections, account.Telemetry.Sections...)
	d.equal("uses", said.Uses, "view", "statistics", "history")
	d.equal("required, in the text's order", said.Required, "system", "view")
	d.equal("proposed, in the text's order", said.Proposed, "play", "statistics")
	if said.HistoryDays == nil || *said.HistoryDays != *account.Limits.TelemetryHistoryDays || said.RankingsAccounts != nil ||
		said.HeldFrom == nil || *said.HeldFrom != "2027-01-12T00:00:00Z" {
		t.Errorf("%+v", said)
	}
	if nobody.Telemetry != nil { // what a token alone reads stays its own (L-5.10-1)
		t.Error("telemetry is announced to nobody")
	}
	d.set(server.TelemetrySettings{Uses: lantern.TelemetryUses, Required: []string{"rankings", "play"}, HistoryDays: lantern.NoLimit, RankingsAccounts: 3})
	ranked := d.hello("").Asks.Telemetry
	if ranked.RankingsAccounts == nil || *ranked.RankingsAccounts != 3 || ranked.HistoryDays != nil || ranked.HeldFrom != nil || ranked.Proposed == nil {
		t.Errorf("absent as they are in limits: %+v", ranked)
	}
	d.set(server.TelemetrySettings{Proposed: []string{"system"}}) // telemetry off, and a section proposed for the day it is on
	if got := d.hello("").Asks; got == nil || len(got.Telemetry.Uses) != 0 {
		t.Errorf("%+v", got)
	}
}

// L-5.10-68
func TestAsksChoicesThatDoNotStand(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), requiring(nil))
	before := d.records.Settings()
	for name, bad := range map[string]server.TelemetrySettings{
		"no main use": {Uses: []string{"view", "statistics"}, Required: []string{"system"}},
		"not offered": {Uses: []string{"view", "statistics"}, Required: []string{"view", "messages"}},
		"in both":     {Uses: []string{"view", "statistics"}, Required: []string{"view"}, Proposed: []string{"view"}},
		"unknown":     {Uses: []string{"view", "statistics"}, Proposed: []string{"weather"}},
		"off":         {Required: []string{"view"}},
		"not wanted":  {Uses: []string{"view"}, Sections: []string{"play"}, Required: []string{"view", "system"}},
	} {
		if err := d.records.SetSettings(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "telemetry") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: uid, Name: "x", Accounts: d.accounts, Telemetry: d.store,
			TelemetrySettings: bad}); err == nil || !strings.Contains(err.Error(), "telemetry") {
			t.Errorf("%s starts a server: %v", name, err)
		}
	}
	if !reflect.DeepEqual(d.records.Settings(), before) {
		t.Error("the settings changed")
	}
	if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: uid, Name: "x", Accounts: d.accounts,
		TelemetrySettings: server.TelemetrySettings{HeldFrom: time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC)}}); err == nil || !strings.Contains(err.Error(), "needs Options.Telemetry") {
		t.Errorf("held_from without a store: %v", err)
	}
}

// L-5.10-73, L-5.10-74: `403` `agreement_required` with `asks` and no code, an invitation's too, and not spent; never
// for a section.
func TestAsksAPairingWithoutWhatIsRequired(t *testing.T) {
	ctx := context.Background()
	d := newHousehold(t, server.NewMemoryTelemetry(), requiring(nil))
	invitation, err := d.accounts.CreateInvitation(ctx, server.Invitation{User: "lea", Scopes: []string{"library"}, Expires: d.clk.now().Add(time.Hour), Devices: 1})
	if err != nil {
		t.Fatal(err)
	}
	asks := member(t, d.do("GET", "/.well-known/lantern", nil), "asks")
	for _, fields := range []map[string]any{
		nil,
		{"agreed": []string{}},
		{"agreed": []string{"system"}},
		{"agreed": []string{"system"}, "invitation": invitation.Code},
	} {
		r := d.ask(fields)
		r.problem(t, 403, "agreement_required")
		if got := member(t, r, "asks"); asks == nil || !reflect.DeepEqual(got, asks) {
			t.Errorf("asks %v, not the handshake's %v", got, asks)
		}
		if detail, _ := member(t, r, "detail").(string); !strings.Contains(detail, "update") || member(t, r, "title") != "Agreement required" {
			t.Errorf("%s", r.body)
		}
	}
	if waiting := d.s.Pairing().Waiting(); len(waiting) != 0 {
		t.Errorf("a code was given: %+v", waiting)
	}
	if left, err := d.accounts.Invitations(ctx); err != nil || len(left) != 1 || left[0].ID != invitation.ID || left[0].Used != 0 { // before an invitation is spent
		t.Errorf("invitations %+v %v", left, err)
	}
	d.ask(map[string]any{"agreed": "view"}).problem(t, 400, "bad_request")
	d.ask(map[string]any{"agreed": []int{1}}).problem(t, 400, "bad_request")
	if r := d.ask(map[string]any{"agreed": []string{"view"}}); r.StatusCode != 200 { // without the section, which the app may not read
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	d.clk.advance(time.Second)
	if r := d.ask(map[string]any{"agreed": []string{"view", "system", "play", "weather"}}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	// What is required of it, in the text's order.
	waiting := d.s.Pairing().Waiting()
	if len(waiting) != 2 || !slices.Equal(waiting[0].Agreed, []string{"view"}) || !slices.Equal(waiting[1].Agreed, []string{"system", "view"}) || waiting[0].Seen {
		t.Fatalf("%+v", waiting)
	}
	listed := d.as("et_ada", "GET", "/admin/pairings", nil)
	listed.valid(t, "admin-pairings")
	var page lantern.AdminPairings
	listed.json(t, &page)
	if len(page.Items) != 2 || !slices.Equal(page.Items[0].Agreed, []string{"view"}) || !slices.Equal(page.Items[1].Agreed, []string{"system", "view"}) {
		t.Errorf("%s", listed.body)
	}
	if r := d.ask(map[string]any{"agreed": []string{"view"}, "invitation": invitation.Code}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if left, _ := d.accounts.Invitations(ctx); len(left) != 0 {
		t.Errorf("the invitation was not spent: %+v", left)
	}
}

// L-5.10-75, L-5.10-76: `403` everywhere but on the handshake, the account's routes and telemetry, and as before from
// the moment it meets it again; nothing is erased nor revoked.
func TestAsksADeviceIsHeldToWhatIsRequired(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, requiring(nil))
		held := func() []string {
			t.Helper()
			devices, err := d.s.HeldDevices(ctx, "lea")
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, device := range devices {
				ids = append(ids, device.ID)
			}
			return ids
		}
		status := func(token, method, path string, want int) {
			t.Helper()
			if r := d.as(token, method, path, nil); r.StatusCode != want {
				t.Errorf("%s %s as %s: %d, not %d: %s", method, path, token, r.StatusCode, want, r.body)
			}
		}
		// lea's second device paired today: a day is given. Her first one paired weeks ago, and sent nothing.
		status("et_lea2", "GET", "/apps", 200)
		d.equal("held", held(), d.ids["et_lea"])
		d.sent("et_lea2", oneEntry, changedBy(uses("statistics")), 201) // an entry, without the use `view`
		r := d.as("et_lea2", "GET", "/apps", nil)
		r.problem(t, 403, "agreement_required")
		if asks := member(t, d.do("GET", "/.well-known/lantern", nil), "asks"); asks == nil || !reflect.DeepEqual(member(t, r, "asks"), asks) {
			t.Errorf("%s", r.body)
		}
		if got := held(); !slices.Contains(got, d.ids["et_lea2"]) || len(got) != 2 {
			t.Errorf("held %v", got)
		}
		status("et_lea2", "GET", "/titles", 403)
		status("et_lea2", "POST", "/apps/missing", 403)
		status("et_ada", "GET", "/apps", 200)  // this device alone; and one without the scope `account` is never held
		status("et_deck", "GET", "/apps", 200) // L-5.10-83
		for _, path := range []string{"/account", "/account/devices", "/telemetry", oneEntry} {
			status("et_lea2", "GET", path, 200)
		}
		if hello := d.hello("et_lea2"); hello.Account.State != "active" || len(d.kept()) != 1 {
			t.Errorf("holding erases nothing and revokes nothing: %+v, %d kept", hello.Account, len(d.kept()))
		}
		d.sent("et_lea2", oneEntry, changedBy(map[string]any{"uses": []string{"view", "statistics"}, "consent": secondOne}), 200) // agreed again
		status("et_lea2", "GET", "/apps", 200)
		d.equal("held", held(), d.ids["et_lea"])
		d.sent("et_lea2", oneEntry, changedBy(map[string]any{"uses": []string{"view"}, "refused": []string{"system"}, "system": nil,
			"consent": "Qd7pLm2XvB9sTk4HzN6cRw"}), 200) // a required section refused
		status("et_lea2", "GET", "/apps", 403)
		d.erase("et_lea2", oneEntry, 204)
		status("et_lea2", "GET", "/apps", 200) // nothing sent, within a day of pairing
		d.clk.advance(25 * time.Hour)
		status("et_lea2", "GET", "/apps", 403)
		status("et_lea2", "DELETE", "/account/devices/current", 204) // signing out is never held
	})
}

// L-5.10-77, L-5.10-82, L-5.10-83
func TestAsksWhoIsNeverHeld(t *testing.T) {
	ctx := context.Background()
	names := func(d *household) (out []string) {
		t.Helper()
		devices, err := d.s.HeldDevices(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, device := range devices {
			out = append(out, device.Name)
		}
		slices.Sort(out)
		return out
	}
	apps := func(d *household, token string, want int) {
		t.Helper()
		if r := d.as(token, "GET", "/apps", nil); r.StatusCode != want {
			t.Errorf("%s: %d, not %d: %s", token, r.StatusCode, want, r.body)
		}
	}
	d := newHousehold(t, server.NewMemoryTelemetry(), requiring(nil))
	d.clk.advance(400 * 24 * time.Hour) // long after every pairing, with no entry
	apps(d, "et_lea2", 403)
	apps(d, "et_deck", 200) // a token without the scope `account` can send no entry
	apps(d, "et_ada", 200)
	d.equal("held", names(d), "lea's console", "lea2's console", "noa's console")

	later := newHousehold(t, server.NewMemoryTelemetry(), requiring(func(s *server.TelemetrySettings) {
		s.HeldFrom = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC) // paired before, and that time has not come
	}))
	later.clk.advance(400 * 24 * time.Hour)
	apps(later, "et_lea2", 200)
	later.pair("et_new", "lea", everyday, server.IssueOptions{}) // paired since: held as any other, once its day is over
	later.clk.advance(25 * time.Hour)
	apps(later, "et_new", 200) // by then or since, before that time (L-5.10-82)
	later.clk.advance(time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC).Sub(later.clk.now()))
	apps(later, "et_lea2", 403)

	proposing := newHousehold(t, server.NewMemoryTelemetry(), requiring(func(s *server.TelemetrySettings) { s.Required = nil }))
	proposing.clk.advance(400 * 24 * time.Hour) // what is only proposed holds no one
	apps(proposing, "et_lea2", 200)
	if got := names(proposing); len(got) != 0 {
		t.Errorf("held %v", got)
	}
}

// L-5.2-19: `waiting`, then `seen` once someone gave the code, and the seconds left; nothing of who.
func TestAsksAPollSaysWhereThePairingStands(t *testing.T) {
	ctx := context.Background()
	d := newHousehold(t, server.NewMemoryTelemetry(), allUses)
	var code lantern.PairingCode
	d.ask(nil).json(t, &code)
	poll := func(want int) response {
		t.Helper()
		r := d.do("GET", code.Poll, nil)
		if r.StatusCode != want {
			t.Fatalf("poll: %d, not %d: %s", r.StatusCode, want, r.body)
		}
		return r
	}
	r := poll(202)
	r.valid(t, "pairing-state")
	if string(r.body) != `{"schema":1,"state":"waiting","expires":600}` || r.Header.Get("Cache-Control") != "no-store" ||
		r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("%s %v", r.body, r.Header)
	}
	d.clk.advance(30*time.Second + 500*time.Millisecond)
	waiting := d.s.Pairing().ByCode(code.Code)
	if waiting == nil || waiting.Left(d.clk.now()) != 570 || waiting.Seen {
		t.Fatalf("%+v", waiting)
	}
	if err := d.s.Pairing().Saw(strings.ToLower(code.Code)); err != nil {
		t.Fatal(err)
	}
	if err := d.s.Pairing().SawID("pr_unknown"); !errors.Is(err, server.ErrNoPairing) {
		t.Errorf("%v", err)
	}
	if got := d.s.Pairing().Waiting(); len(got) != 1 || !got[0].Seen {
		t.Errorf("%+v", got)
	}
	if r := poll(202); string(r.body) != `{"schema":1,"state":"seen","expires":570}` {
		t.Errorf("%s", r.body)
	}
	d.clk.advance(5 * time.Second)
	if _, err := d.s.Pairing().Approve(ctx, code.Code, "lea", server.ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	var token lantern.PairingToken
	poll(200).json(t, &token)
	if token.Token == "" {
		t.Error("no token")
	}
	d.clk.advance(5 * time.Second)
	gone := poll(410)
	gone.problem(t, 410, "gone")
	if member(t, gone, "pairing") != nil { // collected: the server says nothing
		t.Errorf("%s", gone.body)
	}
}

// L-5.2-20: `refused` or `expired` for as long as the server remembers, then nothing.
func TestAsksA410SaysHowThePairingEnded(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), allUses)
	var refused, expired, unpolled lantern.PairingCode
	for _, code := range []*lantern.PairingCode{&refused, &expired, &unpolled} {
		d.ask(nil).json(t, code)
	}
	for _, code := range []string{refused.Code, unpolled.Code} {
		if err := d.s.Pairing().Refuse(code); err != nil {
			t.Fatal(err)
		}
	}
	ended := func(path string) any {
		t.Helper()
		r := d.do("GET", path, nil)
		r.problem(t, 410, "gone")
		return member(t, r, "pairing")
	}
	for range 2 { // the poll that learns it, and those after
		if got := ended(refused.Poll); got != "refused" {
			t.Errorf("%v", got)
		}
		d.clk.advance(5 * time.Second)
	}
	d.clk.advance(600 * time.Second)
	if got := ended(expired.Poll); got != "expired" {
		t.Errorf("%v", got)
	}
	if got := ended(unpolled.Poll); got != "refused" { // refused, though no poll came before the end
		t.Errorf("%v", got)
	}
	if got := ended("/api/lantern/v1/pairing/p_unknown"); got != nil {
		t.Errorf("%v", got)
	}
	d.clk.advance(601 * time.Second)
	for _, code := range []lantern.PairingCode{refused, expired, unpolled} {
		if got := ended(code.Poll); got != nil {
			t.Errorf("remembered beyond a code's life: %v", got)
		}
	}
}

// Both, over HTTP: a client asks before the code, says what was agreed to, and shows where the pairing stands.
// L-5.10-69, L-5.10-70, L-5.10-72, L-5.2-21
func TestAsksAClientPairsWithAServerThatRequires(t *testing.T) {
	ctx := context.Background()
	d := newHousehold(t, server.NewMemoryTelemetry(), requiring(nil))
	c, err := client.New(d.ts.URL+"/", client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	hello, err := c.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reads := []string{"system", "play"}
	plan := lantern.PlanPairingOf(hello, reads)
	if plan.Screen == nil || plan.Pair || plan.Screen.HistoryDays != 365 {
		t.Fatalf("%+v", plan)
	}
	d.equal("required", plan.Screen.Required, "system", "view")
	d.equal("proposed", plan.Screen.Proposed, "play", "statistics")
	d.equal("optional", plan.Screen.Optional, "history")
	var not *lantern.NotAgreedError
	if _, err := c.Pair(ctx, "Lea's Switch", []string{"library", "account"}, client.PairOptions{Bearer: true}); !errors.As(err, &not) || not.Why != "refused" {
		t.Fatalf("%v", err)
	}
	if waiting := d.s.Pairing().Waiting(); len(waiting) != 0 {
		t.Fatalf("a code was asked for: %+v", waiting)
	}
	plan = plan.Answered([]string{"system", "view"})
	pairing, err := c.Pair(ctx, "Lea's Switch", []string{"library", "account"}, client.PairOptions{Agreed: plan.Agreed, Bearer: true})
	if err != nil {
		t.Fatal(err)
	}
	var shown []string
	poll := func() *lantern.PairingToken {
		t.Helper()
		token, err := c.PollPairing(ctx, pairing)
		if err != nil {
			t.Fatal(err)
		}
		progress := pairing.Progress()
		if shown = append(shown, progress.State); !progress.Over() && (progress.Left < 590 || progress.Left > 600) {
			t.Errorf("%d seconds left", progress.Left)
		}
		d.clk.advance(10 * time.Second) // the next poll is not too soon
		return token
	}
	if poll() != nil {
		t.Fatal("a token before anyone approved")
	}
	waiting := d.s.Pairing().ByCode(pairing.Code())
	if waiting == nil {
		t.Fatal("no pairing waits")
	}
	d.equal("agreed", waiting.Agreed, "system", "view")
	if err := d.s.Pairing().Saw(pairing.Code()); err != nil {
		t.Fatal(err)
	}
	if poll() != nil {
		t.Fatal("a token before anyone approved")
	}
	if _, err := d.s.Pairing().Approve(ctx, pairing.Code(), "lea", server.ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	if poll() == nil {
		t.Fatal("no token")
	}
	d.equal("shown", shown, "waiting", "seen", "paired")
	if got := pairing.Progress(); got.State != "paired" || !got.Over() || got.Left != 0 {
		t.Errorf("%+v", got)
	}
	// Paired a moment ago, it is given a day; held since, the client says what the server asks.
	if _, err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	d.clk.advance(25 * time.Hour)
	var perr *lantern.ProblemError
	for _, err := range c.Apps(ctx, client.ListOptions{}) {
		if !errors.As(err, &perr) {
			t.Fatalf("apps of a held device: %v", err)
		}
		break
	}
	if perr == nil || !errors.Is(perr, lantern.ErrAgreementRequired) || !slices.Equal(lantern.ReadAsks(perr.Asks).Required, []string{"system", "view"}) {
		t.Errorf("%+v", perr)
	}
	if _, err := c.Handshake(ctx); err != nil { // the handshake is never held
		t.Error(err)
	}
}
