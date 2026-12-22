// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// One's own account (SPEC.md § 5.8), the messages with the administrators (§ 5.9) and what a server says of itself
// (§ 4.2).

const (
	lumen   = "0100AB1200010000" // in the demo's library, PEGI 7
	nowhere = "0500ABCDEF120000" // in no library
)

var everyday = []string{"library", "saves", "requests", "account", "messages"}

// desk is a server over the demo's library with two accounts, lea and noa, and an administrator, ada, each with a
// device whose token is et_ and their name.
type desk struct {
	*keep
	ids map[string]string // a device's id, by its token
	n   int
}

func newDesk(t *testing.T, opts server.Options) *desk {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 4, 12, 0, 30, 0, time.UTC)}
	admin := []string{"library", "admin"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: everyday},
		server.User{Name: "noa", Scopes: everyday}, server.User{Name: "ada", Scopes: admin})
	accounts.SetClock(clk.now)
	d := &desk{keep: &keep{accounts: accounts, saves: server.NewMemorySaves(), requests: server.NewMemoryRequests()}, ids: map[string]string{}}
	opts.Accounts, opts.Now, opts.Saves, opts.Requests = accounts, clk.now, d.saves, d.requests
	if opts.Activity == nil {
		opts.Activity = server.NewMemoryActivity()
	}
	if opts.Messages == nil {
		opts.Messages = server.NewMemoryMessages()
	}
	d.fixture = newFixture(t, opts)
	d.clk = clk
	t.Cleanup(d.s.Shutdown)
	d.pair("et_lea", "lea", everyday, server.IssueOptions{})
	d.pair("et_noa", "noa", everyday, server.IssueOptions{})
	d.pair("et_ada", "ada", admin, server.IssueOptions{})
	return d
}

func (d *desk) pair(token, user string, scopes []string, opts server.IssueOptions) {
	d.t.Helper()
	made, err := d.accounts.AddToken(token, user, strings.TrimPrefix(token, "et_")+"'s console", scopes, opts)
	if err != nil {
		d.t.Fatal(err)
	}
	d.ids[token] = made.ID
}

func with(doc map[string]any, more map[string]any) map[string]any {
	out := maps.Clone(doc)
	maps.Copy(out, more)
	return out
}

func (d *desk) draft(text string, more map[string]any) map[string]any {
	d.n++
	return with(map[string]any{"schema": 1, "client_id": fmt.Sprintf("client-id-%010d", d.n), "body": text}, more)
}

func (d *desk) write(token, text string, more map[string]any) response {
	d.t.Helper()
	return d.json(token, "POST", "/messages", d.draft(text, more))
}

func (d *desk) answer(text string, more map[string]any) response {
	d.t.Helper()
	return d.json("et_ada", "POST", "/admin/messages", d.draft(text, more))
}

// message is the message an answer of status holds, checked against its schema.
func (d *desk) message(r response, status int) lantern.Message {
	d.t.Helper()
	if r.StatusCode != status {
		d.t.Fatalf("status %d, not %d: %s", r.StatusCode, status, r.body)
	}
	r.valid(d.t, "message")
	var m lantern.Message
	r.json(d.t, &m)
	return m
}

func (d *desk) messages(token string) lantern.Messages {
	d.t.Helper()
	r := d.as(token, "GET", "/messages", nil)
	r.valid(d.t, "messages")
	var page lantern.Messages
	r.json(d.t, &page)
	return page
}

func (d *desk) activity(token string) []lantern.ActivityItem {
	d.t.Helper()
	r := d.as(token, "GET", "/account/activity", nil)
	r.valid(d.t, "account-activity")
	var page lantern.AccountActivity
	r.json(d.t, &page)
	return page.Items
}

func ids(messages []lantern.Message) []string {
	out := []string{}
	for _, m := range messages {
		out = append(out, m.ID)
	}
	return out
}

func strict(age int64) *lantern.RatingCap {
	return &lantern.RatingCap{Age: &age, Unrated: ptr("hide")}
}

// L-5.8-1, L-5.8-2
func TestAccountTellsWhatTheTokenMayList(t *testing.T) {
	d := newDesk(t, server.Options{})
	d.pair("et_phone", "lea", []string{"library"}, server.IssueOptions{})
	r := d.as("et_lea", "GET", "/account", nil)
	r.valid(t, "account")
	var whole lantern.AccountDetails
	r.json(t, &whole)
	if whole.Name != "lea" || whole.State != "active" || !slices.Equal(whole.Scopes, everyday) ||
		whole.Device.Current == nil || whole.Device.Device != "lea's console" {
		t.Errorf("the account: %s", r.body)
	}
	if n := whole.Totals; n.Devices == nil || *n.Devices != 2 || n.Saves == nil || n.Requests == nil || n.Messages == nil || n.Unread == nil {
		t.Errorf("the totals: %s", r.body)
	}
	r = d.as("et_phone", "GET", "/account", nil)
	var little struct {
		Scopes any            `json:"scopes"`
		Totals map[string]any `json:"totals"`
	}
	r.json(t, &little)
	if r.StatusCode != 200 || little.Scopes != nil || len(little.Totals) != 0 {
		t.Errorf("a token of library alone: %s", r.body)
	}
	var hello lantern.Handshake
	d.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer et_phone").json(t, &hello)
	if hello.Features["account"] != 1 || hello.Features["messages"] != 0 {
		t.Errorf("its features: %v", hello.Features)
	}
	d.as("et_phone", "GET", "/account/devices", nil).problem(t, 403, "forbidden")
	d.as("et_phone", "GET", "/account/activity", nil).problem(t, 403, "forbidden")
	d.do("GET", "/api/lantern/v1/account", nil).problem(t, 401, "unauthorized")
	hello = lantern.Handshake{}
	d.do("GET", "/.well-known/lantern", nil).json(t, &hello)
	if hello.Features["account"] != 0 {
		t.Error("the family offered without a token")
	}
}

// L-5.8-3, L-5.8-4
func TestAccountDevicesAreTheAccountsOwn(t *testing.T) {
	d := newDesk(t, server.Options{})
	d.clk.advance(time.Hour)
	d.pair("et_phone", "lea", []string{"library", "admin"}, server.IssueOptions{
		App: &lantern.ClientApp{Name: "Paper Shelf", Version: "2.1.0"}, RatingCap: strict(12)})
	r := d.as("et_lea", "GET", "/account/devices", nil)
	r.valid(t, "account-devices")
	var page lantern.AccountDevices
	r.json(t, &page)
	if len(page.Items) != 2 || *page.Total != 2 || page.Items[0].Device != "phone's console" || page.Items[1].Device != "lea's console" {
		t.Fatalf("the devices: %s", r.body)
	}
	phone, mine := page.Items[0], page.Items[1]
	if phone.Current != nil || phone.LastUsed != nil || phone.App == nil || phone.App.Version != "2.1.0" || phone.RatingCap == nil ||
		!slices.Equal(phone.Scopes, []string{"library"}) {
		t.Errorf("the phone: %s", r.body)
	}
	if mine.Current == nil || !*mine.Current || mine.LastUsed == nil || *mine.LastUsed != "2026-12-04T13:00:00Z" {
		t.Errorf("the caller's, last used to the minute: %s", r.body)
	}
	for _, d := range page.Items {
		for _, secret := range []string{"key", "user", "remote", "address", "token"} {
			if _, has := d.Extra[secret]; has {
				t.Errorf("a device gives its %s", secret)
			}
		}
	}
	first := d.as("et_lea", "GET", "/account/devices?page_size=1", nil)
	var one lantern.AccountDevices
	first.json(t, &one)
	if len(one.Items) != 1 || one.Next == nil {
		t.Errorf("a page of one: %s", first.body)
	}
	// the administrators' page says it too
	if r := d.as("et_ada", "GET", "/admin/devices?user=lea", nil); !strings.Contains(string(r.body), `"Paper Shelf"`) || !strings.Contains(string(r.body), `"last_used"`) {
		t.Errorf("the administrators' list: %s", r.body)
	}
}

// L-5.8-5
func TestRenamingADevice(t *testing.T) {
	d := newDesk(t, server.Options{})
	for _, bad := range []map[string]any{{}, {"device": ""}, {"device": "  "}, {"device": "a\nb"}, {"device": strings.Repeat("é", 257)},
		{"device": 3}, {"app": map[string]any{"name": "Paper Shelf"}}, {"app": map[string]any{"name": " ", "version": "1"}}} {
		d.json("et_lea", "PATCH", "/account/devices/current", with(map[string]any{"schema": 1}, bad)).problem(t, 400, "bad_request")
	}
	r := d.json("et_lea", "PATCH", "/account/devices/current", map[string]any{"schema": 1, "device": " Living room ",
		"app": map[string]any{"name": "Paper Shelf", "version": "3"}})
	r.valid(t, "account-device")
	var now lantern.AccountDevice
	r.json(t, &now)
	if r.StatusCode != 200 || now.Device != "Living room" || now.App == nil || now.App.Version != "3" || now.ID != d.ids["et_lea"] || now.Current == nil {
		t.Errorf("renamed: %d %s", r.StatusCode, r.body)
	}
	// the app alone leaves the name, and the token still works
	r = d.json("et_lea", "PATCH", "/account/devices/current", map[string]any{"schema": 1, "app": map[string]any{"name": "Paper Shelf", "version": "4"}})
	r.json(t, &now)
	if now.Device != "Living room" || now.App.Version != "4" || !slices.Equal(now.Scopes, everyday) {
		t.Errorf("a new version: %s", r.body)
	}
}

// L-5.8-6, L-5.8-7
func TestSigningOut(t *testing.T) {
	for _, state := range []string{"active", "frozen"} {
		d := newDesk(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30}})
		d.pair("et_phone", "lea", everyday, server.IssueOptions{})
		if err := d.accounts.SetState("lea", state); err != nil {
			t.Fatal(err)
		}
		if state == "frozen" {
			d.as("et_lea", "GET", "/account", nil).problem(t, 403, "account_frozen")
		}
		if r := d.as("et_lea", "DELETE", "/account/devices/current", nil); r.StatusCode != 204 {
			t.Fatalf("%s: %d %s", state, r.StatusCode, r.body)
		}
		d.as("et_lea", "GET", "/account", nil).problem(t, 401, "unauthorized")
		d.as("et_lea", "DELETE", "/account/devices/current", nil).problem(t, 401, "unauthorized")
		if devices, _ := d.accounts.Devices(context.Background(), "lea"); len(devices) != 1 || devices[0].ID != d.ids["et_phone"] {
			t.Errorf("%s: the other device: %v", state, devices)
		}
	}
	d := newDesk(t, server.Options{})
	d.do("DELETE", "/api/lantern/v1/account/devices/current", nil).problem(t, 401, "unauthorized")
}

// L-5.8-6
func TestSigningOutEndsTheStream(t *testing.T) {
	d := newDesk(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30}})
	w := &watch{keep: d.keep}
	s, _ := w.ready("et_lea", "/events")
	d.as("et_lea", "DELETE", "/account/devices/current", nil)
	if !s.ended(3 * time.Second) {
		t.Error("the stream of a device signed out goes on")
	}
}

// L-5.8-3, L-5.8-11, L-5.8-14
func TestActivity(t *testing.T) {
	d := newDesk(t, server.Options{Public: true})
	d.pair("et_phone", "lea", everyday, server.IssueOptions{})
	file := strings.TrimPrefix(d.fileOf(t, "Lumen Drift", 0), "/api/lantern/v1")
	d.as("et_lea", "HEAD", file, nil)
	d.as("et_lea", "GET", file, nil, "Range", "bytes=900000-")
	if got := d.activity("et_lea"); len(got) != 0 {
		t.Errorf("a HEAD and a range that gives nothing: %v", got)
	}
	for _, part := range []string{"bytes=0-3", "bytes=4-7"} {
		if r := d.as("et_lea", "GET", file, nil, "Range", part); r.StatusCode != 206 {
			t.Fatalf("%s: %d", part, r.StatusCode)
		}
	}
	if r := d.json("et_lea", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": nowhere}); r.StatusCode != 201 {
		t.Fatalf("a request: %s", r.body)
	}
	if ok, err := d.s.RevokeDevice(context.Background(), d.ids["et_phone"]); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := d.s.RevokeDevice(context.Background(), "d_none"); ok || err != nil {
		t.Error("a device that is not there revoked", err)
	}
	got := d.activity("et_lea")
	kinds := []string{}
	for _, i := range got {
		kinds = append(kinds, i.Kind)
	}
	if !slices.Equal(kinds, []string{"signed_out", "request", "download"}) {
		t.Fatalf("the activity: %v", kinds)
	}
	if got[0].Device != "phone's console" || *got[2].TitleID != lumen || *got[2].Name != "Lumen Drift" || got[1].Name != nil {
		t.Errorf("its items: %+v", got)
	}
	if other := d.activity("et_noa"); len(other) != 0 {
		t.Errorf("another account's: %v", other)
	}
	// the same file a day later is another download
	d.clk.advance(25 * time.Hour)
	d.as("et_lea", "GET", file, nil)
	if got := d.activity("et_lea"); len(got) != 4 {
		t.Errorf("%d items after a day", len(got))
	}
	if r := d.as("et_lea", "DELETE", "/account/activity", nil); r.StatusCode != 204 {
		t.Errorf("erasing: %d %s", r.StatusCode, r.body)
	}
	if got := d.activity("et_lea"); len(got) != 0 {
		t.Errorf("after erasing: %v", got)
	}
}

// L-5.8-12, L-5.8-13
func TestActivityGoesInTimeAndWithTheAccount(t *testing.T) {
	store, ctx := server.NewMemoryActivity(), context.Background()
	d := newDesk(t, server.Options{Activity: store, ActivityDays: 2})
	var hello lantern.Handshake
	d.do("GET", "/.well-known/lantern", nil).json(t, &hello)
	if hello.Limits.ActivityDays == nil || *hello.Limits.ActivityDays != 2 {
		t.Errorf("limits: %+v", hello.Limits)
	}
	add := func(id string, days int, item server.StoredActivity) {
		item.ID, item.User, item.Kind, item.Platform = id, "lea", "download", "switch"
		item.Time = d.clk.now().Add(-time.Duration(days) * 24 * time.Hour)
		if _, err := store.Add(ctx, item, item.Time); err != nil {
			t.Fatal(err)
		}
	}
	add("a_3", 3, server.StoredActivity{TitleID: lumen})
	add("a_1", 1, server.StoredActivity{TitleID: nowhere})
	add("a_0", 0, server.StoredActivity{Homebrew: "org.example.starjar"})
	if got := d.activity("et_lea"); len(got) != 2 || got[0].ID != "a_0" || got[1].ID != "a_1" {
		t.Errorf("within two days: %+v", got)
	}
	if left, _ := store.Activity(ctx, "lea", time.Time{}); len(left) != 2 {
		t.Errorf("%d items kept", len(left))
	}
	d.pair("et_child", "lea", everyday, server.IssueOptions{RatingCap: strict(3)})
	if got := d.activity("et_child"); len(got) != 0 {
		t.Errorf("what the cap hides: %+v", got)
	}
	if r := d.as("et_ada", "DELETE", "/admin/users/lea?confirm=lea", nil); r.StatusCode != 204 {
		t.Fatalf("deleting: %d %s", r.StatusCode, r.body)
	}
	if left, _ := store.Activity(ctx, "lea", time.Time{}); len(left) != 0 {
		t.Errorf("a deleted account's: %+v", left)
	}
}

// L-5.8-10: what a pairing says of the client's app, and the activity of a device paired
func TestPairingSaysItsApp(t *testing.T) {
	d := newDesk(t, server.Options{})
	ctx := context.Background()
	c, err := client.New(d.ts.URL+"/", client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Pair(ctx, "Den", everyday, client.PairOptions{Bearer: true, App: &lantern.ClientApp{Name: "a\nb", Version: "1"}}); err == nil {
		t.Error("an app's name on two lines")
	}
	r := d.do("POST", "/api/lantern/v1/pairing", []byte(`{"schema":1,"device":"Den","scopes":["library"],"app":{"name":"a\nb","version":"1"}}`), "Content-Type", "application/json")
	r.problem(t, 400, "bad_request")
	p, err := c.Pair(ctx, "Den", everyday, client.PairOptions{Bearer: true, App: &lantern.ClientApp{Name: "Paper Shelf", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if r := d.as("et_ada", "GET", "/admin/pairings", nil); !strings.Contains(string(r.body), `"Paper Shelf"`) {
		t.Errorf("the pairing that waits: %s", r.body)
	}
	if _, err := d.s.Pairing().Approve(ctx, p.Code(), "lea", server.ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	d.clk.advance(10 * time.Second)
	token, err := c.PollPairing(ctx, p)
	if err != nil || token == nil {
		t.Fatal(token, err)
	}
	c.SetToken(token.Token, nil)
	me, err := c.Account(ctx)
	if err != nil || me.Device.App == nil || me.Device.App.Name != "Paper Shelf" {
		t.Errorf("the account: %+v %v", me, err)
	}
	if got := d.activity("et_lea"); len(got) != 1 || got[0].Kind != "signed_in" || got[0].Device != "Den" {
		t.Errorf("the activity: %+v", got)
	}
}

// L-5.8-12
func TestAccountWithoutStores(t *testing.T) {
	f, accounts, _ := private(t, server.Options{})
	if _, err := accounts.AddToken("et_x", "lea", "Den", []string{"library"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	var hello lantern.Handshake
	f.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer et_x").json(t, &hello)
	if hello.Features["account"] != 1 || hello.Features["messages"] != 0 || *hello.Limits.ActivityDays != 0 || hello.Limits.MessageSize != nil || hello.About != nil {
		t.Errorf("the handshake: %+v %+v", hello.Features, hello.Limits)
	}
	f.do("GET", "/api/lantern/v1/messages", nil, "Authorization", "Bearer et_x").problem(t, 404, "not_found")
	if _, err := f.s.WriteMessage(context.Background(), server.MessageDraft{User: "lea", Body: "Hello"}); err == nil {
		t.Error("a message written without a store")
	}
	if _, err := f.s.EveryMessage(context.Background(), ""); err == nil {
		t.Error("messages read without a store")
	}
}

// onlyAccounts hides what MemoryAccounts implements beyond Accounts.
type onlyAccounts struct{ server.Accounts }

func TestAccountsOfAnEarlierVersion(t *testing.T) {
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: everyday})
	if _, err := accounts.AddToken("et_lea", "lea", "Den", everyday, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, server.Options{Accounts: onlyAccounts{accounts}})
	var hello lantern.Handshake
	f.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer et_lea").json(t, &hello)
	if hello.Features["account"] != 0 || hello.Limits.ActivityDays != nil {
		t.Errorf("a store that keeps no device: %+v", hello)
	}
	f.do("GET", "/api/lantern/v1/account", nil, "Authorization", "Bearer et_lea").problem(t, 404, "not_found")
	// it signs out all the same (L-5.8-8)
	if r := f.do("DELETE", "/api/lantern/v1/account/devices/current", nil, "Authorization", "Bearer et_lea"); r.StatusCode != 204 {
		t.Errorf("signing out: %d %s", r.StatusCode, r.body)
	}
}

func TestOptionsOfTheAccount(t *testing.T) {
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	accounts := server.NewMemoryAccounts()
	for name, opts := range map[string]server.Options{
		"activity without accounts":     {Activity: server.NewMemoryActivity()},
		"activity over a plain store":   {Accounts: onlyAccounts{accounts}, Activity: server.NewMemoryActivity()},
		"days without activity":         {Accounts: accounts, ActivityDays: 3},
		"91 days":                       {Accounts: accounts, Activity: server.NewMemoryActivity(), ActivityDays: 91},
		"messages without accounts":     {Messages: server.NewMemoryMessages()},
		"limits without messages":       {Accounts: accounts, MessageLimits: server.MessageLimits{Size: 1024}},
		"a message of 5000 bytes":       {Accounts: accounts, Messages: server.NewMemoryMessages(), MessageLimits: server.MessageLimits{Size: 5000}},
		"messages kept a negative time": {Accounts: accounts, Messages: server.NewMemoryMessages(), MessageLimits: server.MessageLimits{Days: -1}},
		"a provider on two lines":       {About: &server.ServerAbout{Provider: "a\nb"}},
		"a blank provider":              {About: &server.ServerAbout{Provider: " "}},
		"a text too long":               {About: &server.ServerAbout{Text: strings.Repeat("x", 5000)}},
		"a website over HTTP":           {About: &server.ServerAbout{Website: "http://shelf.example.org/"}},
		"an account page of a script":   {About: &server.ServerAbout{AccountURL: "javascript:alert(1)"}},
		"an icon that is an SVG":        {About: &server.ServerAbout{Icon: []byte("<svg/>")}},
		"an icon too small":             {About: &server.ServerAbout{Icon: demo.Icon(32)}},
		"an empty message of the day":   {MotdIn: map[string]string{"en": ""}},
	} {
		opts.UID, opts.Name = uid, "n"
		if _, err := server.New(lib, opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// L-5.9-1, L-5.9-4, L-5.9-5, L-5.9-7, L-5.9-11, L-5.9-14, L-5.9-15
func TestAConversation(t *testing.T) {
	d := newDesk(t, server.Options{})
	text := "Could you add « Éclat »?\nThanks <b>a lot</b>"
	sent := d.message(d.write("et_lea", text, map[string]any{"language": "fr", "device": "Elsewhere", "level": "important", "author": "Nobody", "announcement": true}), 201)
	if sent.From != "account" || sent.Body != text || *sent.Device != "lea's console" || sent.Level != nil || sent.Author != nil ||
		sent.Announcement != nil || sent.Read != nil || sent.User != nil || *sent.Language != "fr" {
		t.Errorf("sent: %+v", sent)
	}
	unsigned := d.message(d.answer("Done", map[string]any{"user": "lea", "reply_to": sent.ID}), 201)
	if unsigned.Author != nil || *unsigned.User != "lea" || unsigned.Read != nil || *unsigned.Level != "info" || *unsigned.ReplyTo != sent.ID {
		t.Errorf("answered: %+v", unsigned)
	}
	signed := d.message(d.answer("Enjoy", map[string]any{"user": "lea", "author": " Camille ", "level": "important"}), 201)
	page := d.messages("et_lea")
	if !slices.Equal(ids(page.Items), []string{signed.ID, unsigned.ID, sent.ID}) || page.Unread != 2 || *page.Total != 3 {
		t.Fatalf("the conversation: %v, %d unread", ids(page.Items), page.Unread)
	}
	if *page.Items[0].Author != "Camille" || *page.Items[0].Read || page.Items[0].User != nil {
		t.Errorf("a signed answer: %+v", page.Items[0])
	}
	if other := d.messages("et_noa"); len(other.Items) != 0 {
		t.Errorf("another account reads %v", ids(other.Items))
	}
	d.as("et_lea", "GET", "/admin/messages", nil).problem(t, 403, "forbidden")
	d.as("et_ada", "GET", "/messages", nil).problem(t, 403, "forbidden")

	read := func(token, id string) response {
		return d.json(token, "POST", "/messages/read", map[string]any{"schema": 1, "up_to": id})
	}
	if r := read("et_lea", signed.ID); r.StatusCode != 204 {
		t.Fatalf("read: %s", r.body)
	}
	read("et_lea", sent.ID) // an older one takes nothing back
	if page := d.messages("et_lea"); page.Unread != 0 || !*page.Items[0].Read || !*page.Items[1].Read {
		t.Errorf("once read: %+v", page)
	}
	read("et_noa", signed.ID).problem(t, 404, "not_found")
	d.json("et_lea", "POST", "/messages/read", map[string]any{"schema": 1}).problem(t, 400, "bad_request")

	d.as("et_noa", "DELETE", "/messages/"+sent.ID, nil).problem(t, 404, "not_found")
	if r := d.as("et_lea", "DELETE", "/messages/"+sent.ID, nil); r.StatusCode != 204 {
		t.Fatalf("removed: %s", r.body)
	}
	d.as("et_lea", "DELETE", "/messages/"+sent.ID, nil).problem(t, 404, "not_found")
	if page := d.messages("et_lea"); len(page.Items) != 2 {
		t.Errorf("after removing one: %v", ids(page.Items))
	}
	r := d.as("et_ada", "GET", "/admin/messages?user=lea", nil)
	r.valid(t, "admin-messages")
	var all lantern.AdminMessages
	r.json(t, &all)
	if len(all.Items) != 3 {
		t.Errorf("the administrators' side: %s", r.body)
	}
	r = d.as("et_ada", "GET", "/admin/messages?user=nobody", nil)
	r.json(t, &all)
	if r.StatusCode != 200 || len(all.Items) != 0 {
		t.Errorf("an unknown account: %d %s", r.StatusCode, r.body)
	}
}

// L-5.9-6
func TestAMessageRefused(t *testing.T) {
	d := newDesk(t, server.Options{})
	for name, c := range map[string]struct {
		more   map[string]any
		status int
	}{
		"blank":              {map[string]any{"body": " \n "}, 400},
		"empty":              {map[string]any{"body": ""}, 400},
		"no body":            {map[string]any{"body": nil}, 400},
		"a tab":              {map[string]any{"body": "a\tb"}, 400},
		"a C1 control":       {map[string]any{"body": "a\u0085b"}, 400},
		"a number":           {map[string]any{"body": 3}, 400},
		"too large":          {map[string]any{"body": strings.Repeat("é", 1025)}, 413},
		"much too large":     {map[string]any{"body": strings.Repeat("a", 5000)}, 413},
		"no client_id":       {map[string]any{"client_id": nil}, 400},
		"a short client_id":  {map[string]any{"client_id": "short"}, 400},
		"not a language":     {map[string]any{"language": "not a tag"}, 400},
		"an unknown reply":   {map[string]any{"reply_to": "m_none"}, 400},
		"a subject's form":   {map[string]any{"subject": "Lumen Drift"}, 400},
		"a title's form":     {map[string]any{"subject": map[string]any{"kind": "title", "platform": "switch", "title_id": "x"}}, 400},
		"a homebrew's form":  {map[string]any{"subject": map[string]any{"kind": "homebrew", "platform": "switch", "homebrew": "X"}}, 400},
		"a subject's kind":   {map[string]any{"subject": map[string]any{"kind": "Not A Word"}}, 400},
		"a subject with no…": {map[string]any{"subject": map[string]any{"kind": "title"}}, 400},
	} {
		if r := d.write("et_lea", "Hello", c.more); r.StatusCode != c.status {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	d.message(d.write("et_lea", strings.Repeat("é", 1024), nil), 201)
	if page := d.messages("et_lea"); len(page.Items) != 1 {
		t.Errorf("%d kept", len(page.Items))
	}
}

// L-5.9-9, L-5.9-10, L-5.9-13
func TestAMessageSentAgain(t *testing.T) {
	d := newDesk(t, server.Options{MessageLimits: server.MessageLimits{PerMinute: 2, PerDay: 3}})
	d.pair("et_phone", "lea", everyday, server.IssueOptions{})
	draft := d.draft("Hello", nil)
	first := d.message(d.json("et_lea", "POST", "/messages", draft), 201)
	for range 5 { // counts for nothing
		if again := d.message(d.json("et_phone", "POST", "/messages", draft), 200); again.ID != first.ID {
			t.Fatalf("sent again: %s, not %s", again.ID, first.ID)
		}
	}
	d.json("et_lea", "POST", "/messages", with(draft, map[string]any{"body": "Else"})).problem(t, 409, "conflict")
	d.message(d.json("et_noa", "POST", "/messages", with(draft, map[string]any{"body": "Mine"})), 201) // another account's
	d.message(d.write("et_phone", "Two", nil), 201)
	r := d.write("et_lea", "Three", nil) // all its devices together
	r.problem(t, 429, "slow_down")
	if r.Header.Get("Retry-After") != "60" {
		t.Errorf("Retry-After %q", r.Header.Get("Retry-After"))
	}
	d.clk.advance(61 * time.Second)
	d.message(d.write("et_lea", "Three", nil), 201)
	d.clk.advance(61 * time.Second)
	d.write("et_lea", "Four", nil).problem(t, 429, "slow_down") // the day's
	for i := range 5 {                                          // the administrators have no such limit
		d.message(d.answer(fmt.Sprint(i), map[string]any{"user": "lea"}), 201)
	}
}

// L-5.9-15, L-5.9-17
func TestAnAnnouncement(t *testing.T) {
	d := newDesk(t, server.Options{})
	said := d.message(d.answer("Closed on Sunday", map[string]any{"everyone": true, "expires": "2026-12-06T12:00:00+02:00"}), 201)
	if said.User != nil || said.Announcement == nil || *said.Expires != "2026-12-06T10:00:00Z" {
		t.Errorf("announced: %+v", said)
	}
	if err := d.accounts.CreateUser(context.Background(), server.User{Name: "zoe", Scopes: everyday}); err != nil {
		t.Fatal(err)
	}
	d.pair("et_zoe", "zoe", everyday, server.IssueOptions{})
	if page := d.messages("et_zoe"); len(page.Items) != 0 || page.Unread != 0 {
		t.Errorf("an account made later: %+v", page)
	}
	d.as("et_lea", "DELETE", "/messages/"+said.ID, nil)
	if len(d.messages("et_lea").Items) != 0 || d.messages("et_noa").Unread != 1 {
		t.Error("removed from one view alone")
	}
	var all lantern.AdminMessages
	d.as("et_ada", "GET", "/admin/messages", nil).json(t, &all)
	if len(all.Items) != 1 {
		t.Errorf("the administrators' side: %v", ids(all.Items))
	}
	d.as("et_ada", "GET", "/admin/messages?user=noa", nil).json(t, &all)
	if len(all.Items) != 0 {
		t.Error("an announcement in one account's conversation")
	}
	d.clk.advance(48 * time.Hour) // past its expires
	if len(d.messages("et_noa").Items) != 0 {
		t.Error("an announcement shown past its time")
	}
}

// L-5.9-16
func TestAnAdministratorsMessageRefused(t *testing.T) {
	d := newDesk(t, server.Options{})
	noas := d.message(d.write("et_noa", "Mine", nil), 201)
	for name, more := range map[string]map[string]any{
		"to no one":                 {},
		"to both":                   {"user": "lea", "everyone": true},
		"everyone false":            {"everyone": false},
		"user and everyone false":   {"user": "lea", "everyone": false},
		"an unknown account":        {"user": "nobody"},
		"past":                      {"user": "lea", "expires": "2026-12-04T11:00:00Z"},
		"not a time":                {"user": "lea", "expires": "tomorrow"},
		"a reply to everyone":       {"everyone": true, "reply_to": noas.ID},
		"another's conversation":    {"user": "lea", "reply_to": noas.ID},
		"a level":                   {"user": "lea", "level": "urgent"},
		"an author on two lines":    {"user": "lea", "author": "a\nb"},
		"an author that says blank": {"user": "lea", "author": " "},
	} {
		if r := d.answer("Hello", more); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
}

// L-5.9-3, L-5.9-12, L-5.9-20
func TestASubjectAndARatingCap(t *testing.T) {
	d := newDesk(t, server.Options{})
	d.pair("et_child", "lea", everyday, server.IssueOptions{RatingCap: strict(3)})
	d.pair("et_mail", "lea", []string{"messages"}, server.IssueOptions{})
	title := func(id string) map[string]any {
		return map[string]any{"subject": map[string]any{"kind": "title", "platform": "switch", "title_id": id}}
	}
	if named := d.message(d.write("et_lea", "One", title(lumen)), 201); named.Subject == nil || named.Subject.Name == nil || *named.Subject.Name != "Lumen Drift" {
		t.Errorf("a game it has: %+v", named.Subject)
	}
	if missing := d.message(d.write("et_lea", "Two", title(nowhere)), 201); missing.Subject == nil || missing.Subject.Name != nil {
		t.Errorf("a game it has not: %+v", missing.Subject)
	}
	jar := map[string]any{"subject": map[string]any{"kind": "homebrew", "platform": "switch", "homebrew": "org.example.starjar"}}
	if tool := d.message(d.write("et_lea", "Three", jar), 201); tool.Subject == nil || *tool.Subject.Name != "Star Jar" {
		t.Errorf("a homebrew: %+v", tool.Subject)
	}
	if later := d.message(d.write("et_lea", "Four", map[string]any{"subject": map[string]any{"kind": "album", "id": "x"}}), 201); later.Subject != nil {
		t.Errorf("a kind of a later version: %+v", later.Subject)
	}
	for _, m := range d.messages("et_child").Items {
		if m.Subject != nil {
			t.Errorf("under a cap, %q is about %+v", m.Body, m.Subject)
		}
	}
	for _, m := range d.messages("et_mail").Items {
		if m.Subject != nil && m.Subject.Name != nil {
			t.Errorf("without the scope library, %q names %s", m.Body, *m.Subject.Name)
		}
	}
}

// L-5.9-18, L-5.9-19
func TestMessagesAreErasedInTimeAndInNumber(t *testing.T) {
	d := newDesk(t, server.Options{MessageLimits: server.MessageLimits{Kept: 2, Days: 3}})
	var hello lantern.Handshake
	d.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer et_lea").json(t, &hello)
	if l := hello.Limits; hello.Features["messages"] != 1 || *l.MessageSize != 2048 || *l.MessagesPerMinute != 10 || *l.MessagesPerDay != 100 || *l.MessagesKept != 2 || *l.MessageDays != 3 {
		t.Errorf("limits: %+v", hello.Limits)
	}
	hello = lantern.Handshake{}
	d.do("GET", "/.well-known/lantern", nil, "Authorization", "Bearer et_ada").json(t, &hello)
	if hello.Features["messages"] != 0 || hello.Limits.MessageSize == nil {
		t.Error("an administrator is told the size alone")
	}
	hello = lantern.Handshake{}
	d.do("GET", "/.well-known/lantern", nil).json(t, &hello)
	if hello.Limits.MessageSize != nil {
		t.Error("limits of messages without a token")
	}
	for _, text := range []string{"one", "two", "three"} {
		d.write("et_lea", text, nil)
		d.answer(text, map[string]any{"everyone": true})
	}
	page := d.messages("et_lea")
	if len(page.Items) != 4 || page.Items[3].Body != "two" { // two of each
		t.Errorf("%d kept, the oldest %q", len(page.Items), page.Items[len(page.Items)-1].Body)
	}
	d.clk.advance(72 * time.Hour)
	if page := d.messages("et_lea"); len(page.Items) != 0 || page.Unread != 0 {
		t.Errorf("after three days: %v", ids(page.Items))
	}
	left, err := d.s.EveryMessage(context.Background(), "")
	if err != nil || len(left) != 0 {
		t.Errorf("kept: %v %v", left, err)
	}
}

// L-18.2-3
func TestTheEventTellsEachOnlyWhatItMayKnow(t *testing.T) {
	d := newDesk(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30}})
	w := &watch{keep: d.keep}
	streams := map[string]*stream{}
	for _, who := range []string{"et_lea", "et_noa", "et_ada"} {
		streams[who], _ = w.ready(who, "/events")
	}
	next := func(who, want string) {
		t.Helper()
		if got := streams[who].until("message").data; got != want {
			t.Errorf("%s: %s, not %s", who, got, want)
		}
	}
	wrote := d.message(d.write("et_lea", "Hello", nil), 201)
	next("et_lea", fmt.Sprintf(`{"from":"account","id":%q,"schema":1,"unread":0}`, wrote.ID))
	next("et_ada", fmt.Sprintf(`{"from":"account","id":%q,"schema":1,"user":"lea"}`, wrote.ID))
	said := d.message(d.answer("Hello all", map[string]any{"everyone": true}), 201)
	for _, who := range []string{"et_lea", "et_noa"} { // noa's first: the message of lea was not told
		next(who, fmt.Sprintf(`{"from":"server","id":%q,"schema":1,"unread":1}`, said.ID))
	}
	next("et_ada", fmt.Sprintf(`{"from":"server","id":%q,"schema":1}`, said.ID))
	d.json("et_lea", "POST", "/messages/read", map[string]any{"schema": 1, "up_to": said.ID})
	next("et_lea", `{"schema":1,"unread":0}`)
	d.as("et_lea", "DELETE", "/messages/"+said.ID, nil)
	next("et_lea", `{"schema":1,"unread":0}`)
	last := d.message(d.write("et_noa", "Bye", nil), 201) // ada was told of neither
	next("et_ada", fmt.Sprintf(`{"from":"account","id":%q,"schema":1,"user":"noa"}`, last.ID))
}

// L-18.3-1: a long poll waits from the token of a plain read too
func TestALongPollFromTheChangesToken(t *testing.T) {
	d := newDesk(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30}})
	var changes lantern.Changes
	d.as("et_lea", "GET", "/changes", nil).json(t, &changes)
	said := d.message(d.answer("Hello", map[string]any{"user": "lea"}), 201)
	r := d.as("et_lea", "GET", "/changes?wait=5&since="+changes.Since, nil)
	r.json(t, &changes)
	if r.StatusCode != 200 || len(changes.Events) != 1 || !strings.Contains(string(r.body), said.ID) {
		t.Errorf("%d %s", r.StatusCode, r.body)
	}
}

func TestAServersOwnPagesWrite(t *testing.T) {
	d := newDesk(t, server.Options{})
	ctx := context.Background()
	made, err := d.s.WriteMessage(ctx, server.MessageDraft{User: "lea", Body: "Welcome", Author: "Ada", Level: "important", Language: "en",
		Subject: &server.Subject{Kind: "title", Platform: "switch", ID: lumen}, Expires: d.clk.now().Add(time.Hour)})
	if err != nil || made.Seq == 0 || made.Subject == nil {
		t.Fatalf("%+v %v", made, err)
	}
	if _, err := d.s.WriteMessage(ctx, server.MessageDraft{Everyone: true, Body: "Hello all"}); err != nil {
		t.Fatal(err)
	}
	if page := d.messages("et_lea"); len(page.Items) != 2 || page.Items[1].ID != made.ID {
		t.Errorf("%v", ids(page.Items))
	}
	var problem *server.Problem
	if _, err := d.s.WriteMessage(ctx, server.MessageDraft{Body: "To whom?"}); !errors.As(err, &problem) || problem.Status != 400 {
		t.Errorf("to no one: %v", err)
	}
	// deleting the account erases its conversation, and one made again with its name sees nothing
	d.as("et_ada", "DELETE", "/admin/users/lea?confirm=lea", nil)
	if err := d.accounts.CreateUser(ctx, server.User{Name: "lea", Scopes: everyday}); err != nil {
		t.Fatal(err)
	}
	d.pair("et_lea2", "lea", everyday, server.IssueOptions{})
	if page := d.messages("et_lea2"); len(page.Items) != 0 {
		t.Errorf("an account made again reads %v", ids(page.Items))
	}
}

// What an ActivityStore does, whatever keeps it.
func TestActivityStoreContract(t *testing.T) {
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var store server.ActivityStore = server.NewMemoryActivity()
	add := func(item server.StoredActivity, since time.Time) bool {
		t.Helper()
		kept, err := store.Add(ctx, item, since)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	count := func(user string) int {
		items, err := store.Activity(ctx, user, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}
	item := server.StoredActivity{ID: "a_1", User: "lea", Kind: "download", Time: at, DeviceID: "d_1", Platform: "switch", TitleID: lumen}
	if !add(item, at.Add(-time.Hour)) || add(item, at.Add(-time.Hour)) || !add(item, at) {
		t.Error("the same download within since is one")
	}
	other := item
	other.DeviceID = "d_2"
	save := item
	save.Kind = "save"
	if !add(other, time.Time{}) || !add(save, time.Time{}) || !add(save, time.Time{}) {
		t.Error("another device's, and another kind")
	}
	items, _ := store.Activity(ctx, "lea", at.Add(-time.Second))
	if !slices.IsSortedFunc(items, func(a, b server.StoredActivity) int { return int(b.Seq - a.Seq) }) || len(items) != 5 {
		t.Errorf("not the newest first: %+v", items)
	}
	if items, _ = store.Activity(ctx, "lea", at); len(items) != 0 {
		t.Error("items of since itself")
	}
	for i := range server.ActivityLimit + 5 {
		add(server.StoredActivity{ID: fmt.Sprint(i), User: "noa", Kind: "save", Time: at.Add(time.Hour)}, at)
	}
	if n := count("noa"); n != server.ActivityLimit {
		t.Errorf("%d items kept", n)
	}
	if err := store.Purge(ctx, at); err != nil || count("lea") != 0 || count("noa") != server.ActivityLimit {
		t.Error("purged", err)
	}
	if err := store.Forget(ctx, "noa"); err != nil || count("noa") != 0 {
		t.Error("forgotten", err)
	}
}

// What a MessageStore does, whatever keeps it.
func TestMessageStoreContract(t *testing.T) {
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var store server.MessageStore = server.NewMemoryMessages()
	add := func(id, user string, to ...string) server.StoredMessage {
		t.Helper()
		m, err := store.Add(ctx, server.StoredMessage{ID: id, Sender: "server", By: "ada", User: user, ClientID: "c" + id, Created: at, Body: id}, to)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	list := func(messages []server.StoredMessage, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, m := range messages {
			out += m.ID
		}
		return out
	}
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, not %q", what, got, want)
		}
	}
	a := add("a", "lea")
	b := add("b", "", "lea", "noa")
	add("c", "noa")
	add("d", "lea")
	if a.Seq <= 0 || b.Seq <= a.Seq {
		t.Errorf("the order: %d, %d", a.Seq, b.Seq)
	}
	again, err := store.Add(ctx, server.StoredMessage{ID: "z", Sender: "server", By: "ada", ClientID: "ca", User: "lea"}, nil)
	if err != nil || again.ID != "a" {
		t.Errorf("the same client id: %+v %v", again, err)
	}
	if m, err := store.Find(ctx, "server", "ada", "ca"); err != nil || m == nil || m.ID != "a" {
		t.Errorf("found: %+v %v", m, err)
	}
	if m, err := store.Find(ctx, "account", "ada", "ca"); err != nil || m != nil {
		t.Errorf("another sender's: %+v %v", m, err)
	}
	expect("lea's view", list(store.View(ctx, "lea")), "abd")
	expect("noa's view", list(store.View(ctx, "noa")), "bc")
	expect("everything", list(store.Every(ctx, "")), "abcd")
	expect("lea's conversation", list(store.Every(ctx, "lea")), "ad")
	for _, step := range []struct {
		seq  int64
		want bool
	}{{b.Seq, true}, {a.Seq, false}, {b.Seq, false}} {
		if changed, err := store.MarkRead(ctx, "lea", step.seq); err != nil || changed != step.want {
			t.Errorf("read up to %d: %v %v", step.seq, changed, err)
		}
	}
	if seq, _ := store.ReadUpTo(ctx, "lea"); seq != b.Seq {
		t.Errorf("read up to %d", seq)
	}
	for _, id := range []string{"a", "b", "c"} { // c is noa's: nothing of it changes
		if err := store.Hide(ctx, "lea", id); err != nil {
			t.Fatal(err)
		}
	}
	expect("lea's view, some removed", list(store.View(ctx, "lea")), "d")
	expect("noa's view", list(store.View(ctx, "noa")), "bc")
	expect("everything", list(store.Every(ctx, "")), "abcd")
	add("e", "", "lea")
	if err := store.Trim(ctx, "", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.Trim(ctx, "lea", 5); err != nil {
		t.Fatal(err)
	}
	expect("one announcement kept", list(store.Every(ctx, "")), "acde")
	if _, err := store.Add(ctx, server.StoredMessage{ID: "f", ClientID: "cf", User: "noa", Created: at.Add(time.Hour), Expires: at.Add(2 * time.Hour)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	expect("lea forgotten", list(store.Every(ctx, "")), "cef")
	expect("and out of the announcement", list(store.View(ctx, "lea")), "")
	if seq, _ := store.ReadUpTo(ctx, "lea"); seq != 0 {
		t.Errorf("what lea read: %d", seq)
	}
	if err := store.Purge(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	expect("created until then purged", list(store.Every(ctx, "")), "f")
	if err := store.Purge(ctx, at, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect("expired purged", list(store.Every(ctx, "")), "")
}

// L-4.2-11
func TestWhatAServerSaysOfItself(t *testing.T) {
	f, accounts, _ := private(t, server.Options{About: demo.About(), Motd: "unused", MotdIn: map[string]string{"en": "Hello", "fr": "Bonjour"}})
	if _, err := accounts.AddToken("et_x", "lea", "Den", []string{"library"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	about := func(headers ...string) (lantern.Handshake, string) {
		r := f.do("GET", "/.well-known/lantern", nil, headers...)
		r.valid(t, "handshake")
		var hello lantern.Handshake
		r.json(t, &hello)
		raw, _ := json.Marshal(hello.About)
		return hello, string(raw)
	}
	plain, said := about()
	if *plain.About.Provider != "Mira" || !plain.About.Website.External || *plain.Language != "en" || *plain.Motd != "Hello" || !strings.HasPrefix(*plain.About.Text, "A small shelf") {
		t.Errorf("%s", said)
	}
	if _, with := about("Authorization", "Bearer et_x"); with != said {
		t.Errorf("with a token: %s", with)
	}
	for accept, want := range map[string]string{"fr-CA, en;q=0.5": "fr", "de, FR;q=0.2": "fr", "de": "en", "en-GB": "en"} {
		hello, _ := about("Accept-Language", accept)
		if *hello.Language != want || (*hello.Motd == "Bonjour") != (want == "fr") || strings.HasPrefix(*hello.About.Text, "Une") != (want == "fr") {
			t.Errorf("%s: %s %q %q", accept, *hello.Language, *hello.Motd, *hello.About.Text)
		}
	}
	// one text, in the server's language
	f = newFixture(t, server.Options{Language: "nl", About: &server.ServerAbout{Text: "Een plank"}})
	if hello, said := about("Accept-Language", "fr"); *hello.Language != "nl" || *hello.About.Text != "Een plank" || hello.About.Icon != nil {
		t.Errorf("%s", said)
	}
}

// L-4.2-14
func TestTheIconIsServedToWhoeverAsks(t *testing.T) {
	f, _, _ := private(t, server.Options{About: demo.About()})
	var hello lantern.Handshake
	f.do("GET", "/.well-known/lantern", nil).json(t, &hello)
	address := hello.About.Icon.URL
	for _, headers := range [][]string{nil, {"Authorization", "Bearer et_unknown"}} {
		r := f.do("GET", address, nil, headers...)
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != "image/png" || r.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" ||
			strings.Contains(strings.Join(r.Header.Values("Vary"), ","), "Authorization") || lantern.IconProblem(*hello.About.Icon, r.body) != "" {
			t.Errorf("%v: %d %v", headers, r.StatusCode, r.Header)
		}
		again := f.do("GET", address, nil, append([]string{"If-None-Match", r.Header.Get("ETag")}, headers...)...)
		if again.StatusCode != http.StatusNotModified || !strings.HasPrefix(again.Header.Get("Cache-Control"), "public") {
			t.Errorf("again: %d %v", again.StatusCode, again.Header)
		}
	}
	f.do("GET", strings.Replace(address, ".png", ".jpg", 1), nil).problem(t, 404, "not_found")
	f.do("POST", address, nil).problem(t, 405, "bad_request")
}

// L-5.8-8, L-5.9-8: the client against the server, end to end
func TestClientOfTheAccountAndItsMessages(t *testing.T) {
	d := newDesk(t, server.Options{About: demo.About()})
	d.clk.advance(time.Since(d.clk.now())) // the signatures are of now
	ctx := context.Background()
	all := append(slices.Clone(everyday), "admin")
	if err := d.accounts.CreateUser(ctx, server.User{Name: "mira", Scopes: all}); err != nil {
		t.Fatal(err)
	}
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	d.pair("et_mira", "mira", all, server.IssueOptions{Key: key.Public()})
	c, err := client.New(d.ts.URL+"/", client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken("et_mira", key)
	if _, err := c.Handshake(ctx); err != nil { // the server's clock is the test's
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	me, err := c.Account(ctx)
	must(err)
	if me.Name != "mira" || !me.Device.Bound || !*me.Device.Current {
		t.Errorf("the account: %+v", me)
	}
	now, err := c.UpdateCurrentDevice(ctx, "Den", &lantern.ClientApp{Name: "Paper Shelf", Version: "2"})
	must(err)
	if now.Device != "Den" || now.App.Version != "2" {
		t.Errorf("renamed: %+v", now)
	}
	n := 0
	for device, err := range c.AccountDevices(ctx) {
		must(err)
		if device.Device == "Den" && *device.Current {
			n++
		}
	}
	page, err := c.AccountDevicesPage(ctx, 1, "")
	must(err)
	if n != 1 || len(page.Items) != 1 {
		t.Errorf("%d devices of this name, a page of %d", n, len(page.Items))
	}
	_, _, err = c.RequestTitle(ctx, nowhere, "switch")
	must(err)
	kinds := []string{}
	for item, err := range c.AccountActivity(ctx) {
		must(err)
		kinds = append(kinds, item.Kind)
	}
	if !slices.Equal(kinds, []string{"request"}) {
		t.Errorf("the activity: %v", kinds)
	}
	must(c.EraseActivity(ctx))
	activity, err := c.AccountActivityPage(ctx, 0, "")
	must(err)
	if len(activity.Items) != 0 {
		t.Errorf("erased: %+v", activity.Items)
	}

	draft := client.NewClientID()
	about := client.MessageOptions{Language: "en", Subject: &lantern.MessageSubject{Kind: "title", Platform: ptr("switch"), TitleID: ptr(lumen)}}
	sent, err := c.SendMessage(ctx, draft, "Hello", about)
	must(err)
	if again, err := c.SendMessage(ctx, draft, "Hello", about); err != nil || again.ID != sent.ID {
		t.Errorf("sent again: %+v %v", again, err)
	}
	if _, err := c.SendMessage(ctx, draft, "Else", client.MessageOptions{}); !errors.Is(err, lantern.ErrConflict) {
		t.Errorf("another text: %v", err)
	}
	answer, err := c.SendAdminMessage(ctx, client.NewClientID(), "Hi", client.AdminMessageOptions{User: "mira", Author: "Ada", Level: "important",
		Expires: d.clk.now().Add(time.Hour), MessageOptions: client.MessageOptions{ReplyTo: sent.ID}})
	must(err)
	_, err = c.SendAdminMessage(ctx, client.NewClientID(), "Hi all", client.AdminMessageOptions{Everyone: true})
	must(err)
	got := []string{}
	for m, err := range c.Messages(ctx) {
		must(err)
		got = append(got, m.Body)
	}
	if !slices.Equal(got, []string{"Hi all", "Hi", "Hello"}) {
		t.Errorf("the conversation: %v", got)
	}
	must(c.MarkMessagesRead(ctx, answer.ID))
	must(c.RemoveMessage(ctx, sent.ID))
	mine, err := c.MessagesPage(ctx, 1, "")
	must(err)
	if mine.Unread != 1 || len(mine.Items) != 1 || *mine.Total != 2 || mine.Next == nil {
		t.Errorf("a page: %+v", mine)
	}
	n = 0
	for _, err := range c.AdminMessages(ctx, "mira") {
		must(err)
		n++
	}
	every, err := c.AdminMessagesPage(ctx, "", 0, "")
	must(err)
	if n != 2 || len(every.Items) != 3 {
		t.Errorf("the administrators' side: %d, %d", n, len(every.Items))
	}
	icon, err := c.ServerIcon(ctx)
	if err != nil || len(icon) == 0 {
		t.Errorf("the icon: %d bytes, %v", len(icon), err)
	}
	if !c.SignOut(ctx) {
		t.Error("signed out, and still there")
	}
	if _, err := c.Account(ctx); !errors.Is(err, lantern.ErrUnauthorized) {
		t.Errorf("after signing out: %v", err)
	}
}
