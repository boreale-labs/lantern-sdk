// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/schema"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// Why an access is suspended and the messages it keeps (SPEC.md § 5.11).

const (
	past, future = "2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z"
	leaDevice    = "Lea's console"
)

type suspended struct {
	*fixture
	accounts *server.MemoryAccounts
	device   string // lea's
}

func newSuspended(t *testing.T) *suspended {
	t.Helper()
	accounts := server.NewMemoryAccounts(
		server.User{Name: "ada", Scopes: []string{"library", "admin", "messages"}},
		server.User{Name: "lea", Scopes: []string{"library", "account", "messages"}})
	if _, err := accounts.AddToken("et_ada", "ada", "desk", []string{"library", "admin", "messages"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	device, err := accounts.AddToken("et_lea", "lea", leaDevice, []string{"library", "account", "messages"}, server.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, server.Options{Accounts: accounts, Messages: server.NewMemoryMessages(), MessageParts: server.AllMessageParts()})
	t.Cleanup(f.s.Shutdown)
	return &suspended{f, accounts, device.ID}
}

func (s *suspended) as(who, method, path, body string) response {
	s.t.Helper()
	headers := []string{"Authorization", "Bearer et_" + who}
	if body != "" {
		headers = append(headers, "Content-Type", "application/json")
	}
	return s.do(method, "/api/lantern/v1"+path, []byte(body), headers...)
}

func (s *suspended) read(who, path string, status int) map[string]any {
	s.t.Helper()
	r := s.as(who, "GET", path, "")
	if r.StatusCode != status {
		s.t.Fatalf("GET %s: %d, expected %d\n%s", path, r.StatusCode, status, r.body)
	}
	var doc map[string]any
	r.json(s.t, &doc)
	return doc
}

func (s *suspended) freeze(body string) response {
	s.t.Helper()
	return s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"state":"frozen","suspension":`+body+`}`)
}

func (s *suspended) hello(who string) (account, features, limits map[string]any) {
	s.t.Helper()
	r := s.as(who, "GET", "/", "")
	value, err := lantern.LoadJSON(r.body, lantern.LoadOptions{Where: "the handshake"})
	if err != nil {
		s.t.Fatal(err)
	}
	if problems, err := schema.Validate("handshake", value); err != nil || len(problems) != 0 {
		s.t.Fatalf("handshake: %v %v\n%s", problems, err, r.body)
	}
	var doc struct{ Account, Features, Limits map[string]any }
	r.json(s.t, &doc)
	return doc.Account, doc.Features, doc.Limits
}

func open(features map[string]any) (out []string) {
	for name, level := range features {
		if level != 0.0 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (s *suspended) client() *client.Client {
	s.t.Helper()
	c, err := client.New(s.ts.URL+"/", client.Options{Token: "et_lea"})
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (r response) mustSucceed(t *testing.T) {
	t.Helper()
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
}

// L-5.11-1, L-5.11-7, L-5.11-8, L-5.11-9
func TestTheHandshakeSaysWhyAndTheMessagesStayOpen(t *testing.T) {
	s := newSuspended(t)
	r := s.freeze(`{"reason":"Back on Monday.","language":"en","until":"` + future + `"}`)
	r.mustSucceed(t)
	var admin map[string]any
	r.json(t, &admin)
	want := map[string]any{"of": "account", "reason": "Back on Monday.", "language": "en", "until": future, "messages": true}
	if !reflect.DeepEqual(admin["suspension"], want) {
		t.Errorf("the account: %v", admin["suspension"])
	}
	account, features, limits := s.hello("lea")
	delete(want, "messages")
	if account["state"] != "frozen" || !reflect.DeepEqual(account["suspension"], want) {
		t.Errorf("account: %v", account)
	}
	if got := open(features); !slices.Equal(got, []string{"messages", "pairing", "signatures"}) {
		t.Errorf("features: %v", got)
	}
	if limits["message_size"] == nil {
		t.Errorf("limits: %v", limits)
	}
	s.read("lea", "/messages", 200)
	if _, err := s.client().SendMessage(context.Background(), "c_0000000000000001", "Why?", client.MessageOptions{}); err != nil {
		t.Error("writing: ", err)
	}
	refused := s.read("lea", "/apps", 403)
	if refused["code"] != "account_frozen" || refused["detail"] != "Back on Monday." || refused["language"] != "en" {
		t.Errorf("refused: %v", refused)
	}
	s.read("lea", "/account", 403)
}

func TestNoReasonKeepsTheServersOwnWords(t *testing.T) {
	s := newSuspended(t)
	s.freeze(`{}`).mustSucceed(t)
	if account, _, _ := s.hello("lea"); !reflect.DeepEqual(account["suspension"], map[string]any{"of": "account"}) {
		t.Errorf("%v", account)
	}
	refused := s.read("lea", "/apps", 403)
	if refused["detail"] != "This account may do nothing for now." || refused["language"] != server.ProblemLanguage {
		t.Errorf("%v", refused)
	}
}

func TestAReasonOfNoSaidLanguageNamesNone(t *testing.T) {
	s := newSuspended(t)
	s.freeze(`{"reason":"Plus tard.\nMerci."}`).mustSucceed(t)
	r := s.as("lea", "GET", "/apps", "")
	var refused map[string]any
	r.json(t, &refused)
	if _, has := refused["language"]; has || refused["detail"] != "Plus tard.\nMerci." || r.Header.Get("Content-Language") != "" {
		t.Errorf("%v %q", refused, r.Header.Get("Content-Language"))
	}
}

// L-5.11-8
func TestTheOperatorMayCloseTheMessages(t *testing.T) {
	s := newSuspended(t)
	s.freeze(`{"messages":false}`).mustSucceed(t)
	_, features, limits := s.hello("lea")
	if features["messages"] != 0.0 || limits["message_size"] != nil {
		t.Errorf("%v %v", features, limits)
	}
	if got := s.read("lea", "/messages", 403); got["code"] != "account_frozen" {
		t.Errorf("%v", got)
	}
}

// L-5.11-9
func TestAFrozenAdministratorReadsTheirOwnMessagesAlone(t *testing.T) {
	s := newSuspended(t)
	image, err := s.s.KeepMessageImage(context.Background(), pictures(t)["A PNG"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.accounts.UpdateUser(context.Background(), "ada", "frozen", nil); err != nil {
		t.Fatal(err)
	}
	_, features, _ := s.hello("ada")
	if features["admin"] != 0.0 {
		t.Errorf("%v", features)
	}
	s.read("ada", "/admin/messages", 403)
	s.read("ada", "/messages", 200)
	s.read("ada", "/messages/images/"+image, 404) // of no message of theirs
	if r := s.as("ada", "DELETE", "/account/devices/current", ""); r.StatusCode != 204 {
		t.Errorf("signing out: %d %s", r.StatusCode, r.body)
	}
}

// L-5.11-10
func TestTheButtonsLeftToASuspendedAccount(t *testing.T) {
	s := newSuspended(t)
	_, err := s.s.WriteMessage(context.Background(), server.MessageDraft{User: "lea", Body: "Look",
		Subject: &server.Subject{Kind: "title", Platform: "switch", ID: lumen},
		Actions: []lantern.MessageAction{
			lantern.Button{Kind: "answer", Choices: []lantern.Choice{{ID: "yes", Label: "Yes"}, {ID: "no", Label: "No"}}}.MessageAction(),
			lantern.Button{Kind: "get_title", Platform: "switch", TitleID: lumen}.MessageAction(),
			lantern.Button{Kind: "link", URL: "https://example.org/"}.MessageAction(),
		}})
	if err != nil {
		t.Fatal(err)
	}
	first := func() (kinds []string, named bool) {
		var doc struct {
			Items []struct {
				Subject map[string]any
				Actions []struct{ Kind string }
			}
		}
		raw, _ := json.Marshal(s.read("lea", "/messages", 200))
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Items) != 1 {
			t.Fatalf("%s %v", raw, err)
		}
		for _, a := range doc.Items[0].Actions {
			kinds = append(kinds, a.Kind)
		}
		return kinds, doc.Items[0].Subject["name"] != nil
	}
	if kinds, named := first(); !slices.Equal(kinds, []string{"answer", "get_title", "link"}) || !named {
		t.Errorf("before: %v %v", kinds, named)
	}
	s.freeze(`{"reason":"Later."}`).mustSucceed(t)
	if kinds, named := first(); !slices.Equal(kinds, []string{"answer", "link"}) || named {
		t.Errorf("after: %v %v", kinds, named)
	}
}

// L-5.11-13, § 5.7
func TestLiftingErasesTheReason(t *testing.T) {
	s := newSuspended(t)
	ctx := context.Background()
	s.freeze(`{"reason":"Back on Monday."}`).mustSucceed(t)
	// a change without state leaves it
	if r := s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"scopes":["library","account","messages"]}`); r.StatusCode != 200 ||
		!strings.Contains(string(r.body), "Back on Monday.") {
		t.Errorf("scopes: %d %s", r.StatusCode, r.body)
	}
	// frozen again with nothing replaces it
	if r := s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"state":"frozen"}`); strings.Contains(string(r.body), "Monday") {
		t.Errorf("frozen again: %s", r.body)
	}
	s.freeze(`{"reason":"Back on Monday."}`).mustSucceed(t)
	lifted := s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"state":"active"}`)
	account, _, _ := s.hello("lea")
	user, err := s.accounts.User(ctx, "lea")
	if strings.Contains(string(lifted.body), "suspension") || account["suspension"] != nil || err != nil || user.Suspension != nil {
		t.Errorf("%s %v %+v %v", lifted.body, account, user, err)
	}
}

// L-5.11-4
func TestASuspensionEndsAtItsUntil(t *testing.T) {
	s := newSuspended(t)
	ctx := context.Background()
	if _, err := s.accounts.UpdateUser(ctx, "lea", "frozen", nil); err != nil {
		t.Fatal(err)
	}
	until, _ := time.Parse(time.RFC3339, past)
	if done, err := s.accounts.SetSuspension(ctx, "lea", &server.Suspension{Reason: "Done.", Until: until}); !done || err != nil {
		t.Fatal(done, err)
	}
	if account, _, _ := s.hello("lea"); account["state"] != "active" || account["suspension"] != nil {
		t.Errorf("%v", account)
	}
	s.read("lea", "/apps", 200)
	users := s.read("ada", "/admin/users", 200)
	lea := users["items"].([]any)[1].(map[string]any)
	if lea["state"] != "active" || lea["suspension"] != nil {
		t.Errorf("%v", lea)
	}
}

// L-5.11-1, L-5.11-4
func TestASuspendedDeviceSaysItIsTheDevice(t *testing.T) {
	s := newSuspended(t)
	ctx := context.Background()
	if done, err := s.accounts.SuspendDevice(ctx, s.device, &server.Suspension{Reason: "This console only."}); !done || err != nil {
		t.Fatal(done, err)
	}
	account, _, _ := s.hello("lea")
	if !reflect.DeepEqual(account["suspension"], map[string]any{"of": "device", "reason": "This console only."}) {
		t.Errorf("%v", account)
	}
	s.read("lea", "/messages", 200)
	// the account's suspension wins
	s.freeze(`{}`).mustSucceed(t)
	if account, _, _ = s.hello("lea"); !reflect.DeepEqual(account["suspension"], map[string]any{"of": "account"}) {
		t.Errorf("%v", account)
	}
	if _, err := s.accounts.UpdateUser(ctx, "lea", "active", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accounts.SetSuspended(ctx, s.device, false); err != nil {
		t.Fatal(err)
	}
	if account, _, _ = s.hello("lea"); account["suspension"] != nil || account["state"] != "active" {
		t.Errorf("%v", account)
	}
	until, _ := time.Parse(time.RFC3339, past)
	if _, err := s.accounts.SuspendDevice(ctx, s.device, &server.Suspension{Until: until}); err != nil {
		t.Fatal(err)
	}
	if account, _, _ = s.hello("lea"); account["state"] != "active" {
		t.Errorf("%v", account)
	}
}

// L-5.11-11
func TestAHeldKeyIsReleasedAtTheSuspensionsEnd(t *testing.T) {
	ctx := context.Background()
	accounts := server.NewMemoryAccounts(server.User{Name: "noa", Scopes: []string{"library"}})
	for i, c := range []struct {
		when string
		held bool
	}{{future, true}, {past, false}} {
		key := []byte(strings.Repeat(string(rune('a'+i)), 32))
		_, device, err := accounts.Issue(ctx, "noa", "console", []string{"library"}, server.IssueOptions{Key: key})
		if err != nil {
			t.Fatal(err)
		}
		until, _ := time.Parse(time.RFC3339, c.when)
		if _, err := accounts.SuspendDevice(ctx, device.ID, &server.Suspension{Until: until}); err != nil {
			t.Fatal(err)
		}
		if got, err := accounts.KeySuspended(ctx, key); got != c.held || err != nil {
			t.Error("paired", c.when, got, err)
		}
		found, err := accounts.Devices(ctx, "noa")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range found {
			if d.ID == device.ID {
				device = &d
			}
		}
		if err := accounts.Hold(ctx, *device); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.Revoke(ctx, device.ID); err != nil {
			t.Fatal(err)
		}
		if got, err := accounts.KeySuspended(ctx, key); got != c.held || err != nil {
			t.Error("held", c.when, got, err)
		}
	}
}

// L-5.11-3
func TestWhatAnAdministratorMayNotWrite(t *testing.T) {
	s := newSuspended(t)
	for _, body := range []string{
		`null`, `"x"`, `{"reason":"` + strings.Repeat("x", 513) + `"}`, `{"reason":"` + strings.Repeat("é", 257) + `"}`,
		`{"reason":"a\tb"}`, `{"reason":" "}`, `{"reason":1}`, `{"until":"` + past + `"}`, `{"until":"2999-13-01T00:00:00Z"}`,
		`{"until":"2999-01-01T00:00:00+01:00"}`, `{"language":"not a tag!"}`, `{"language":"en-` + strings.Repeat("abcdefgh-", 4) + `x"}`,
		`{"messages":"no"}`,
	} {
		if r := s.freeze(body); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", body, r.StatusCode, r.body)
		}
	}
	s.freeze(`{"reason":"` + strings.Repeat("é", 256) + `","language":"zh-Hant-TW"}`).mustSucceed(t)
	if r := s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"state":"active","suspension":{}}`); r.StatusCode != 400 {
		t.Errorf("with active: %d", r.StatusCode)
	}
	if r := s.as("ada", "PATCH", "/admin/users/lea", `{"schema":1,"scopes":["library"],"suspension":{}}`); r.StatusCode != 400 {
		t.Errorf("without state: %d", r.StatusCode)
	}
}

// A store of accounts written before § 5.11 serves as before, and says what it cannot keep.
func TestAStoreWithoutSuspensionsStillServes(t *testing.T) {
	memory := server.NewMemoryAccounts(server.User{Name: "ada", Scopes: []string{"admin"}}, server.User{Name: "lea", Scopes: []string{"library", "messages"}})
	for who, scopes := range map[string][]string{"ada": {"admin"}, "lea": {"library", "messages"}} {
		if _, err := memory.AddToken("et_"+who, who, "desk", scopes, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	store := struct {
		server.Accounts
		server.AccountAdmin
	}{memory, memory}
	f := newFixture(t, server.Options{Accounts: store, Messages: server.NewMemoryMessages()})
	t.Cleanup(f.s.Shutdown)
	s := &suspended{fixture: f, accounts: memory}
	if r := s.freeze(`{"reason":"Later."}`); r.StatusCode != 400 {
		t.Errorf("a reason it cannot keep: %d %s", r.StatusCode, r.body)
	}
	if account, _, _ := s.hello("lea"); account["state"] != "active" {
		t.Errorf("changed all the same: %v", account)
	}
	s.freeze(`{}`).mustSucceed(t)
	if account, features, _ := s.hello("lea"); account["state"] != "frozen" || features["messages"] == 0.0 {
		t.Errorf("%v %v", account, features)
	}
}
