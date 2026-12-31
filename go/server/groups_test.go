// SPDX-License-Identifier: MIT

package server_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/schema"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// One account's devices together (SPEC.md § 28): the letterbox, and consoles through it.

const frostline = "org.example.frostline"

func TestMemoryGroupsContract(t *testing.T) {
	storetest.Groups(t, func(*testing.T) server.GroupStore { return server.NewMemoryGroups() })
}

// home is `lea` with two consoles bound to their keys, `noa` with one, and a token without a key.
type home struct {
	s        *server.Server
	store    server.GroupStore
	url      string
	ids      map[string]string
	consoles map[string]*client.Client
}

func newHome(t *testing.T, store server.GroupStore, change ...func(*server.Options)) *home {
	t.Helper()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"library", "saves", "groups"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: scopes}, server.User{Name: "noa", Scopes: scopes})
	opts := server.Options{UID: demo.UID, Name: "Test shelf", Accounts: accounts, Saves: server.NewMemorySaves(), EncryptedSaves: true, Groups: store}
	for _, c := range change {
		c(&opts)
	}
	s, err := server.New(lib, opts)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	h := &home{s: s, store: store, url: ts.URL, ids: map[string]string{}, consoles: map[string]*client.Client{}}
	for _, d := range []struct {
		user, name string
		bound      bool
	}{{"lea", "salon", true}, {"lea", "kid", true}, {"noa", "attic", true}, {"lea", "bearer", false}} {
		var issue server.IssueOptions
		var key *lantern.SigningKey
		if d.bound {
			if key, err = lantern.GenerateSigningKey(); err != nil {
				t.Fatal(err)
			}
			issue.Key = key.Public()
		}
		token, made, err := accounts.Issue(t.Context(), d.user, d.name, scopes, issue)
		if err != nil {
			t.Fatal(err)
		}
		c, err := client.New(ts.URL, client.Options{Token: token, Key: key})
		if err != nil {
			t.Fatal(err)
		}
		h.ids[d.name], h.consoles[d.name] = made.ID, c
	}
	return h
}

func (h *home) exchange(t *testing.T, console, homebrew, since string, documents ...lantern.GroupDocument) *lantern.GroupExchange {
	t.Helper()
	answer, err := h.consoles[console].GroupExchange(t.Context(), homebrew, documents, since)
	if err != nil {
		t.Fatal(err)
	}
	if problems, err := schema.Validate("group-exchange", jsonValue(t, answer)); err != nil || len(problems) > 0 {
		t.Fatal(problems, err)
	}
	return answer
}

// post sends body as the exchange of a device whose requests are signed, and gives the status.
func (h *home) post(t *testing.T, token string, key *lantern.SigningKey, body string) int {
	t.Helper()
	address := h.url + "/api/lantern/v1/groups/" + frostline
	header := http.Header{"Authorization": {"Bearer " + token}, "Content-Type": {"application/json"}}
	if err := lantern.SignRequest(key, "POST", address, header, []byte(body), lantern.SignOptions{}); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func groupKey(t *testing.T, homebrew string) *lantern.GroupKey {
	t.Helper()
	save, err := lantern.NewSaveKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := lantern.GroupKeyFromSaveKey(save, homebrew)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sealedFor(t *testing.T, key *lantern.GroupKey, device, name string, seq int64) lantern.GroupDocument {
	t.Helper()
	plain, err := lantern.EncodeGroupPresence("a1", 60)
	if name != "presence" {
		plain, err = lantern.EncodeGroupDocument("a1", []byte(`{"schema":1,"used_min":42}`))
	}
	if err != nil {
		t.Fatal(err)
	}
	doc, err := key.Seal(device, name, seq, plain)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func stores(t *testing.T, run func(t *testing.T, store server.GroupStore)) {
	t.Run("memory", func(t *testing.T) { run(t, server.NewMemoryGroups()) })
	t.Run("sqlite", func(t *testing.T) {
		store, err := sqlitestore.OpenGroups(filepath.Join(t.TempDir(), "groups.sqlite3"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		run(t, store)
	})
}

// L-28-6, L-28-7, L-28-8: each takes what the other left, since what it last read.
func TestGroupsBetweenTwoConsoles(t *testing.T) {
	stores(t, func(t *testing.T, store server.GroupStore) {
		h, key := newHome(t, store), groupKey(t, frostline)
		if open, err := h.consoles["salon"].GroupsOpen(t.Context()); err != nil || !open {
			t.Fatal(open, err)
		}
		first := h.exchange(t, "salon", frostline, "")
		if len(first.Devices) != 1 || !first.Devices[0].Current || len(first.Devices[0].Documents) != 0 {
			t.Fatalf("%+v", first.Devices)
		}
		salon := first.Devices[0].DeviceID
		answer := h.exchange(t, "salon", frostline, first.Since, sealedFor(t, key, salon, "presence", 100), sealedFor(t, key, salon, "day", 101))
		if mine := answer.Devices[0].Documents; len(mine) != 2 || mine[0].Name != "day" || mine[0].Seq != 101 || mine[0].Sealed != nil {
			t.Fatalf("%+v", mine)
		}
		taken := h.exchange(t, "kid", frostline, "")
		other := taken.Devices[1]
		if other.DeviceID != salon || other.Current || other.Seen == nil || len(other.Documents) != 2 {
			t.Fatalf("%+v", other)
		}
		for _, d := range other.Documents {
			plain, err := key.OpenText(salon, d.Name, d.Seq, *d.Sealed)
			if err != nil {
				t.Fatal(err)
			}
			if said, ok := lantern.ReadGroupPlaintext(d.Name, plain); !ok || said.Member != "a1" {
				t.Fatalf("%s: %+v", d.Name, said)
			}
		}
		// Nothing new since: listed, without documents. An older turn is ignored, not refused.
		h.exchange(t, "salon", frostline, "", sealedFor(t, key, salon, "presence", 99))
		if again := h.exchange(t, "kid", frostline, taken.Since); len(again.Devices[1].Documents) != 0 {
			t.Fatalf("%+v", again.Devices[1])
		}
		h.exchange(t, "salon", frostline, "", sealedFor(t, key, salon, "presence", 102))
		if got := h.exchange(t, "kid", frostline, taken.Since).Devices[1].Documents; len(got) != 1 || got[0].Seq != 102 {
			t.Fatalf("%+v", got)
		}
		if got := h.exchange(t, "kid", frostline, "g_999999").Devices[1].Documents; len(got) != 2 {
			t.Fatalf("an unknown since gives everything: %+v", got)
		}
		if got := h.exchange(t, "attic", frostline, ""); len(got.Devices) != 1 { // another account's
			t.Fatalf("%+v", got.Devices)
		}
		if err := h.consoles["salon"].GroupLeave(t.Context(), frostline); err != nil {
			t.Fatal(err)
		}
		if got := h.exchange(t, "kid", frostline, ""); len(got.Devices) != 1 {
			t.Fatalf("%+v", got.Devices)
		}
		h.exchange(t, "salon", frostline, "", sealedFor(t, key, salon, "presence", 103))
		if err := h.consoles["kid"].GroupErase(t.Context(), frostline); err != nil {
			t.Fatal(err)
		}
		if got := h.exchange(t, "salon", frostline, ""); len(got.Devices[0].Documents) != 0 {
			t.Fatalf("%+v", got.Devices[0])
		}
	})
}

// L-28-1, L-28-2: the scope, a token bound to a key, a store, and the save key's family.
func TestGroupsWhoIsOfferedThem(t *testing.T) {
	offered := func(h *home, console string) bool {
		t.Helper()
		yes, err := h.consoles[console].Offers(t.Context(), "groups")
		if err != nil {
			t.Fatal(err)
		}
		return yes
	}
	h := newHome(t, server.NewMemoryGroups())
	if !offered(h, "salon") || offered(h, "bearer") {
		t.Fatal("a bound token alone")
	}
	if _, err := h.consoles["bearer"].GroupExchange(t.Context(), frostline, nil, ""); err == nil {
		t.Fatal("the client asked")
	}
	if offered(newHome(t, nil), "salon") {
		t.Fatal("no store")
	}
	if offered(newHome(t, server.NewMemoryGroups(), func(o *server.Options) { o.EncryptedSaves = false }), "salon") {
		t.Fatal("no encrypted_saves")
	}
	if offered(newHome(t, server.NewMemoryGroups(), func(o *server.Options) { o.GroupsOff = true }), "salon") {
		t.Fatal("turned off")
	}
	lib, _ := demo.Library()
	if _, err := server.New(lib, server.Options{UID: demo.UID, Name: "Test shelf", Groups: server.NewMemoryGroups()}); err == nil {
		t.Fatal("groups without accounts")
	}
}

// L-28-5, L-28-12: closed to new ones, a device signed out or revoked, an account deleted, the family turned off.
func TestGroupsTheOwnerAndTheAccesses(t *testing.T) {
	stores(t, func(t *testing.T, store server.GroupStore) {
		h, key := newHome(t, store), groupKey(t, frostline)
		send := func(console string, seq int64) error {
			_, err := h.consoles[console].GroupExchange(t.Context(), frostline,
				[]lantern.GroupDocument{sealedFor(t, key, h.ids[console], "presence", seq)}, "")
			return err
		}
		kept := func(user string) []string {
			t.Helper()
			documents, err := store.Documents(t.Context(), user)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, d := range documents {
				out = append(out, d.DeviceID)
			}
			slices.Sort(out)
			return out
		}
		if err := errors.Join(send("salon", 1), send("kid", 1)); err != nil {
			t.Fatal(err)
		}
		h.s.SetGroupsNew(false)
		if _, err := h.consoles["attic"].Handshake(t.Context()); err != nil {
			t.Fatal(err)
		}
		if open, err := h.consoles["attic"].GroupsOpen(t.Context()); err != nil || open {
			t.Fatal(open, err)
		}
		h.exchange(t, "attic", frostline, "") // it still reads
		err := send("attic", 1)
		if !errors.Is(err, lantern.ErrForbidden) {
			t.Fatal(err)
		}
		if err := send("salon", 2); err != nil { // one that takes part goes on
			t.Fatal(err)
		}
		if ok, err := h.s.RevokeDevice(t.Context(), h.ids["salon"]); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if got := kept("lea"); !slices.Equal(got, []string{h.ids["kid"]}) {
			t.Fatal(got)
		}
		if err := h.s.SetGroupsOn(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		if users, err := store.Users(t.Context()); err != nil || len(users) != 0 {
			t.Fatal(users, err)
		}
		if err := h.s.SetGroupsOn(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		h.s.SetGroupsNew(true)
		if err := send("kid", 3); err != nil {
			t.Fatal(err)
		}
		if p := h.s.DeleteAccount(httptest.NewRequest("DELETE", "/", nil), "lea"); p != nil {
			t.Fatal(p)
		}
		if users, err := store.Users(t.Context()); err != nil || len(users) != 0 {
			t.Fatal(users, err)
		}
	})
}

// L-28-12: a token revoked without the server is swept at the account's next exchange.
func TestGroupsATokenGoneElsewhere(t *testing.T) {
	var accounts server.Accounts
	store := server.NewMemoryGroups()
	h := newHome(t, store, func(o *server.Options) { accounts = o.Accounts })
	key := groupKey(t, frostline)
	h.exchange(t, "salon", frostline, "", sealedFor(t, key, h.ids["salon"], "presence", 1))
	if ok, err := accounts.Revoke(t.Context(), h.ids["salon"]); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if got := h.exchange(t, "kid", frostline, ""); len(got.Devices) != 1 {
		t.Fatalf("%+v", got.Devices)
	}
	if documents, err := store.Documents(t.Context(), "lea"); err != nil || len(documents) != 0 {
		t.Fatal(len(documents), err)
	}
}

// L-28-9, L-28-10: 16 names, 8 homebrews, 16,384 bytes, and nothing in clear.
func TestGroupLimits(t *testing.T) {
	h, key := newHome(t, server.NewMemoryGroups()), groupKey(t, frostline)
	salon := h.ids["salon"]
	var sixteen []lantern.GroupDocument
	for i := range lantern.GroupNamesLimit {
		sixteen = append(sixteen, sealedFor(t, key, salon, fmt.Sprintf("n%d", i), 1))
	}
	h.exchange(t, "salon", frostline, "", sixteen...)
	tooLarge := func(homebrew string, documents ...lantern.GroupDocument) {
		t.Helper()
		if _, err := h.consoles["salon"].GroupExchange(t.Context(), homebrew, documents, ""); !errors.Is(err, lantern.ErrTooLarge) {
			t.Fatal(err)
		}
	}
	tooLarge(frostline, sealedFor(t, key, salon, "one_more", 1))
	for i := range server.GroupHomebrewsLimit - 1 {
		homebrew := fmt.Sprintf("%s-%d", frostline, i)
		h.exchange(t, "salon", homebrew, "", sealedFor(t, groupKey(t, homebrew), salon, "state", 1))
	}
	tooLarge("org.example.ninth", sealedFor(t, groupKey(t, "org.example.ninth"), salon, "state", 1))
	// The client sends nothing unsealed, nor a name twice.
	for _, documents := range [][]lantern.GroupDocument{
		{{Name: "state", Seq: 1, Sealed: []byte(strings.Repeat("{", 60))}},
		{sixteen[0], sixteen[0]},
	} {
		if _, err := h.consoles["salon"].GroupExchange(t.Context(), frostline, documents, ""); err == nil || errors.Is(err, lantern.ErrBadRequest) {
			t.Fatal(err)
		}
	}
	if _, err := h.consoles["salon"].GroupExchange(t.Context(), "../x", nil, ""); err == nil {
		t.Fatal("not a homebrew")
	}
}

// L-28-9: what the server refuses, of a client that sends it all the same, and keeps nothing of.
func TestGroupsRefusedByTheServer(t *testing.T) {
	store := server.NewMemoryGroups()
	var accounts server.Accounts
	h := newHome(t, store, func(o *server.Options) { accounts = o.Accounts })
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := accounts.(*server.MemoryAccounts).Issue(t.Context(), "lea", "raw", []string{"groups", "saves"}, server.IssueOptions{Key: key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	good := b64(sealedFor(t, groupKey(t, frostline), "d", "state", 1).Sealed)
	doc := func(name, seq, sealed string) string {
		return `{"name":"` + name + `","seq":` + seq + `,"sealed":"` + sealed + `"}`
	}
	for what, c := range map[string]struct {
		body   string
		status int
	}{
		"in clear":         {doc("state", "1", b64([]byte(strings.Repeat("{}", 40)))), 400},
		"too short":        {doc("state", "1", b64([]byte(lantern.GroupMagic))), 400},
		"a name":           {doc("Not/A name", "1", good), 400},
		"seq 0":            {doc("state", "0", good), 400},
		"seq 1.5":          {doc("state", "1.5", good), 400},
		"a name twice":     {doc("state", "1", good) + "," + doc("state", "2", good), 400},
		"after a good one": {doc("state", "1", good) + "," + doc("other", "0", good), 400},
		"too large":        {doc("state", "1", b64(append([]byte(lantern.GroupMagic), make([]byte, lantern.GroupSealedLimit)...))), 413},
		"base64":           {doc("state", "1", "!!!!"), 400},
	} {
		if got := h.post(t, token, key, `{"schema":1,"documents":[`+c.body+`]}`); got != c.status {
			t.Errorf("%s: %d", what, got)
		}
	}
	for _, body := range []string{`{"schema":1}`, `{"schema":1,"documents":{}}`, `{"schema":1,"documents":[],"since":3}`} {
		if got := h.post(t, token, key, body); got != 400 {
			t.Errorf("%s: %d", body, got)
		}
	}
	if documents, err := store.Documents(t.Context(), "lea"); err != nil || len(documents) != 0 {
		t.Fatal(len(documents), err)
	}
}

// L-5.12-1: proposed or left optional, never required.
func TestGroupsAreAServiceNeverRequired(t *testing.T) {
	h := newHome(t, server.NewMemoryGroups())
	if err := h.s.SetServices(map[string]string{"groups": server.ServiceRequired}); err == nil {
		t.Fatal("required")
	}
	if err := h.s.SetServices(map[string]string{"groups": server.ServiceProposed}); err != nil {
		t.Fatal(err)
	}
	proposed := func() []string {
		t.Helper()
		hello, err := h.consoles["salon"].Handshake(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if hello.Asks == nil || hello.Asks.Services == nil {
			return nil
		}
		return hello.Asks.Services.Proposed
	}
	if got := proposed(); !slices.Equal(got, []string{"groups"}) {
		t.Fatal(got)
	}
	h.s.SetGroupsNew(false)
	if got := proposed(); got != nil {
		t.Fatal(got)
	}
	if plan := lantern.PlanServices(&lantern.Asks{Services: &lantern.ServicesAsks{Required: []string{"groups"}}}, []string{"groups"}); plan.Pair || plan.Why != "older" {
		t.Fatalf("%+v", plan)
	}
}

func jsonValue(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Caps: map[string]int{"sealed": 1 << 16}})
	if err != nil {
		t.Fatal(err)
	}
	return value
}
