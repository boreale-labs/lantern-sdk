// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A request under way while its account is deleted leaves nothing to the account made next under its name
// (L-5.7-7): each write is held between the reading of its token and the store, which is when the account goes.

// heldAccounts holds the next reading of an account, once it is read, until let go.
type heldAccounts struct {
	*server.MemoryAccounts
	user           atomic.Value // "" for none
	reached, letGo chan struct{}
}

func (h *heldAccounts) User(ctx context.Context, name string) (*server.User, error) {
	found, err := h.MemoryAccounts.User(ctx, name)
	if h.user.CompareAndSwap(name, "") {
		close(h.reached)
		<-h.letGo
	}
	return found, err
}

type racing struct {
	*keep
	held *heldAccounts
}

var everyScope = []string{"library", "saves", "requests", "account", "messages", "sync.read", "sync.write", "app_backups"}

func newRacing(t *testing.T) *racing {
	t.Helper()
	admin := []string{"library", "admin"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: everyScope},
		server.User{Name: "noa", Scopes: everyScope}, server.User{Name: "ada", Scopes: admin})
	held := &heldAccounts{MemoryAccounts: accounts, reached: make(chan struct{}), letGo: make(chan struct{})}
	held.user.Store("")
	d := &racing{keep: &keep{accounts: accounts}, held: held}
	d.fixture = newFixture(t, server.Options{Accounts: held, Saves: server.NewMemorySaves(), Requests: server.NewMemoryRequests(),
		Activity: server.NewMemoryActivity(), Messages: server.NewMemoryMessages(), Sync: server.NewMemorySync(100),
		AppBackups: server.NewMemoryAppBackups(), AppBackupsMode: server.AppBackupsOpen, Events: &server.EventOptions{}})
	for _, user := range []string{"lea", "noa"} {
		d.pair(user, everyScope)
	}
	d.pair("ada", admin)
	t.Cleanup(d.s.Shutdown)
	return d
}

func (d *racing) pair(user string, scopes []string) {
	d.t.Helper()
	if _, err := d.accounts.AddToken("et_"+user, user, "console", scopes, server.IssueOptions{}); err != nil {
		d.t.Fatal(err)
	}
}

// again makes lea's account anew, with a console of the same token.
func (d *racing) again() {
	d.t.Helper()
	if err := d.accounts.CreateUser(d.t.Context(), server.User{Name: "lea", Scopes: everyScope}); err != nil {
		d.t.Fatal(err)
	}
	d.pair("lea", everyScope)
}

func (d *racing) erase(name string) chan int {
	out := make(chan int, 1)
	go func() { out <- d.as("et_ada", "DELETE", "/admin/users/"+name+"?confirm="+name, nil).StatusCode }()
	return out
}

func within[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not come", what)
		panic("unreachable")
	}
}

// deleteDuring deletes lea while write is held, then makes the account again.
func (d *racing) deleteDuring(write func()) {
	d.t.Helper()
	d.held.user.Store("lea")
	written := make(chan struct{})
	go func() { defer close(written); write() }()
	within(d.t, "the write", d.held.reached)
	erased := d.erase("lea")
	var early int
	select { // it waits for the write; one that does not wait is over by now
	case early = <-erased:
	case <-time.After(200 * time.Millisecond):
	}
	close(d.held.letGo)
	within(d.t, "the end of the write", written)
	if early == 0 {
		early = within(d.t, "the deletion", erased)
	}
	if early != 204 {
		d.t.Fatalf("the deletion answered %d", early)
	}
	d.again()
}

func TestAWriteUnderWayLeavesNothingToTheNextAccount(t *testing.T) { // L-5.7-7
	total := func(d *racing, path, list string) int {
		t.Helper()
		var doc map[string]any
		r := d.as("et_lea", "GET", path, nil)
		r.json(t, &doc)
		items, ok := doc[list].([]any)
		if !ok {
			t.Fatalf("%s: %d %s", path, r.StatusCode, r.body)
		}
		return len(items)
	}
	for _, c := range []struct {
		name, path, list string
		write            func(d *racing) func() response // ready to be sent
	}{
		{"save", "/saves", "saves", func(d *racing) func() response {
			return func() response { return d.post("et_lea", saveTitle, zipOf(d.t, 100)) }
		}},
		{"app backup", "/app-backups", "items", func(d *racing) func() response {
			data := sealed(1, 200)
			return func() response {
				return d.as("et_lea", "POST", "/app-backups/"+aFrostline, data, "Content-Type", "application/octet-stream",
					"Content-Digest", digestOf(d.t, data), "Lantern-Save-Encryption", "lantern-app-e2e-1; key_id="+aKeyID)
			}
		}},
		{"request", "/requests", "requests", func(d *racing) func() response {
			return func() response {
				return d.json("et_lea", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": nowhere})
			}
		}},
		{"message", "/messages", "items", func(d *racing) func() response {
			return func() response {
				return d.json("et_lea", "POST", "/messages", map[string]any{"schema": 1, "client_id": "client-id-0000000001", "body": "Hello"})
			}
		}},
		{"sync", "/sync/wishes", "items", func(d *racing) func() response {
			var over lantern.Sync
			d.as("et_lea", "GET", "/sync", nil).json(d.t, &over)
			value := map[string]any{"platform": "switch", "title_id": lumen}
			return func() response {
				return d.json("et_lea", "PATCH", "/sync/wishes", map[string]any{"schema": 1, "generation": over.Generation,
					"items": []any{map[string]any{"key": "switch/" + lumen, "value": value, "updated": time.Now().UTC().Format(time.RFC3339)}}})
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newRacing(t)
			if r := c.write(d)(); r.StatusCode/100 != 2 {
				t.Fatalf("%d %s", r.StatusCode, r.body)
			}
			if total(d, c.path, c.list) != 1 {
				t.Fatal("the write is not seen where the test looks")
			}
			d = newRacing(t)
			write, status := c.write(d), 0
			d.deleteDuring(func() { status = write().StatusCode })
			if status != 401 { // its body is read after its token, and the account was gone by then
				t.Errorf("the write answered %d", status)
			}
			if n := total(d, c.path, c.list); n != 0 {
				t.Errorf("the next account has %d of them", n)
			}
			if n := total(d, "/account/activity", "items"); n != 0 {
				t.Errorf("the next account has %d items of activity", n)
			}
		})
	}
}

func TestAMessageOfTheServersOwnPagesAsTheAccountGoes(t *testing.T) { // L-5.7-7
	d := newRacing(t)
	d.deleteDuring(func() {
		if _, err := d.s.WriteMessage(t.Context(), server.MessageDraft{User: "lea", Body: "Hello"}); err != nil {
			t.Error(err)
		}
	})
	var page lantern.Messages
	d.as("et_lea", "GET", "/messages", nil).json(t, &page)
	if len(page.Items) != 0 {
		t.Errorf("%+v", page.Items)
	}
}

// A body comes at its client's pace: a deletion does not wait for it, and what comes after is refused, even when an
// account of the same name was made meanwhile.
func TestADeletionDoesNotWaitForABody(t *testing.T) { // L-5.7-7
	d := newRacing(t)
	data := zipOf(t, 100)
	body, feed := io.Pipe()
	req, err := http.NewRequestWithContext(t.Context(), "POST", d.ts.URL+"/api/lantern/v1/saves/"+saveTitle, body)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"Authorization": "Bearer et_lea", "Lantern-Platform": "switch",
		"Content-Type": "application/zip", "Content-Digest": digestOf(t, data)} {
		req.Header.Set(name, value)
	}
	answered := make(chan int, 1)
	d.held.user.Store("lea")
	go func() {
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			answered <- 0
			return
		}
		_ = r.Body.Close()
		answered <- r.StatusCode
	}()
	if _, err := feed.Write(data[:50]); err != nil {
		t.Fatal(err)
	}
	within(t, "the save", d.held.reached)
	close(d.held.letGo) // its token is read: it waits for the rest of its body
	if status := within(t, "the deletion", d.erase("lea")); status != 204 {
		t.Fatalf("the deletion answered %d", status)
	}
	if err := d.accounts.CreateUser(t.Context(), server.User{Name: "lea", Scopes: everyScope}); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Write(data[50:]); err != nil {
		t.Fatal(err)
	}
	_ = feed.Close()
	if status := within(t, "the answer", answered); status != 401 {
		t.Errorf("the save answered %d", status)
	}
	d.pair("lea", everyScope)
	var page lantern.Saves
	d.as("et_lea", "GET", "/saves", nil).json(t, &page)
	if len(page.Saves) != 0 {
		t.Errorf("%+v", page.Saves)
	}
}

func TestTwoAccountsDeletedAtOnce(t *testing.T) {
	d := newRacing(t)
	d.held.user.Store("ada") // the first is held as its administrator is read, so both are under way
	first := d.erase("lea")
	within(t, "the first", d.held.reached)
	second := d.erase("noa")
	close(d.held.letGo)
	if a, b := within(t, "the first deletion", first), within(t, "the second deletion", second); a != 204 || b != 204 {
		t.Errorf("%d, %d", a, b)
	}
}
