// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// An app's own backups (SPEC.md § 9.5): the server, its two stores and the client on it. The vectors are in
// ../e2e_app_test.go, what a client never sends in ../client/appbackups_test.go, the exchanges with Python in
// ../client/appbackups_reference_test.go.

const (
	aFrostline = "org.example.frostline"
	aLamp      = "org.example.lamp"
	aKeyID     = "0a1b2c3d4e5f6071"
)

// sealed is what a server takes for an encrypted backup: it can check no more than its first bytes.
func sealed(mark byte, size int) []byte {
	head := append([]byte("LTNAPP01"), 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71)
	return append(head, bytes.Repeat([]byte{mark}, size-len(head))...)
}

// appShelf is a server that takes the apps' own backups, with two accounts that hold the scope, lea (two consoles) and
// noa, and an administrator, ada, who has the saves but not this scope.
type appShelf struct {
	*keep
	store server.AppBackupStore
	ids   map[string]string
}

func newAppShelf(t *testing.T, opts server.Options) *appShelf {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 22, 19, 30, 0, 0, time.UTC)}
	apps, ada := []string{"library", "account", "app_backups"}, []string{"library", "account", "saves", "admin"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: apps}, server.User{Name: "noa", Scopes: apps},
		server.User{Name: "ada", Scopes: ada})
	accounts.SetClock(clk.now)
	if opts.AppBackups == nil {
		opts.AppBackups = server.NewMemoryAppBackups()
	}
	if opts.AppBackupsMode == "" {
		opts.AppBackupsMode = server.AppBackupsOpen
	}
	opts.Accounts, opts.Now, opts.Saves, opts.Activity = accounts, clk.now, server.NewMemorySaves(), server.NewMemoryActivity()
	a := &appShelf{keep: &keep{fixture: newFixture(t, opts), accounts: accounts}, store: opts.AppBackups, ids: map[string]string{}}
	a.clk = clk
	for token, d := range map[string]struct {
		user   string
		scopes []string
	}{"et_lea": {"lea", apps}, "et_lea2": {"lea", apps}, "et_noa": {"noa", apps}, "et_ada": {"ada", ada}} {
		made, err := accounts.AddToken(token, d.user, strings.TrimPrefix(token, "et_")+"'s console", d.scopes, server.IssueOptions{})
		if err != nil {
			t.Fatal(err)
		}
		a.ids[token] = made.ID
	}
	return a
}

// send sends data for a homebrew; changes are headers, set over the right ones.
func (a *appShelf) send(token, homebrew string, data []byte, changes ...string) response {
	a.t.Helper()
	return a.as(token, "POST", "/app-backups/"+homebrew, data, append([]string{"Content-Type", "application/octet-stream",
		"Content-Digest", digestOf(a.t, data), "Lantern-Save-Encryption", "lantern-app-e2e-1; key_id=" + aKeyID}, changes...)...)
}

// kept is the entry of a backup sent, which must be new.
func (a *appShelf) kept(token, homebrew string, data []byte, changes ...string) lantern.AppBackup {
	a.t.Helper()
	return a.entry(a.send(token, homebrew, data, changes...), 201)
}

func (a *appShelf) entry(r response, status int) lantern.AppBackup {
	a.t.Helper()
	if r.StatusCode != status {
		a.t.Fatalf("status %d, not %d: %s", r.StatusCode, status, r.body)
	}
	r.valid(a.t, "app-backup")
	var b lantern.AppBackup
	r.json(a.t, &b)
	return b
}

// listed are the ids of a listing on every platform, unless query or headers name one.
func (a *appShelf) listed(token, query string, headers ...string) []string {
	a.t.Helper()
	r := a.do("GET", "/api/lantern/v1/app-backups"+query, nil, append([]string{"Authorization", "Bearer " + token}, headers...)...)
	if r.StatusCode != 200 {
		a.t.Fatalf("status %d: %s", r.StatusCode, r.body)
	}
	r.valid(a.t, "app-backups")
	var page lantern.AppBackups
	r.json(a.t, &page)
	ids := []string{}
	for _, b := range page.Items {
		ids = append(ids, b.BackupID)
	}
	return ids
}

func (a *appShelf) lists(token, query string, want ...string) {
	a.t.Helper()
	if got := a.listed(token, query); !slices.Equal(got, want) && len(got)+len(want) > 0 {
		a.t.Errorf("%s%s: listed %v, not %v", token, query, got, want)
	}
}

func (a *appShelf) hello(token string) lantern.Handshake {
	a.t.Helper()
	var headers []string
	if token != "" {
		headers = []string{"Authorization", "Bearer " + token}
	}
	r := a.do("GET", "/.well-known/lantern", nil, headers...)
	r.valid(a.t, "handshake")
	var hello lantern.Handshake
	r.json(a.t, &hello)
	return hello
}

func (a *appShelf) mode(mode string) {
	a.t.Helper()
	if err := a.s.SetAppBackupsMode(mode); err != nil {
		a.t.Fatal(err)
	}
}

func (r response) status(t *testing.T, status int) {
	t.Helper()
	if r.StatusCode != status {
		t.Errorf("%s %s: status %d, not %d: %s", r.Request.Method, r.Request.URL.Path, r.StatusCode, status, r.body)
	}
}

// L-9.5-1
func TestAppBackupsAreOffUntilTheirOwnerTurnsThemOn(t *testing.T) {
	a := newAppShelf(t, server.Options{AppBackupsMode: server.AppBackupsOff})
	if hello := a.hello("et_lea"); hello.Features["app_backups"] != 0 || hello.Limits.AppBackupSize != nil || hello.Limits.AppBackupsKept != nil {
		t.Errorf("offered while off: %v", hello.Features)
	}
	a.send("et_lea", aFrostline, sealed(0, 200)).problem(t, 404, "not_found")
	a.as("et_lea", "GET", "/app-backups", nil).problem(t, 404, "not_found")

	a.mode(server.AppBackupsOpen)
	if hello := a.hello("et_lea"); hello.Features["app_backups"] != 1 {
		t.Errorf("not offered: %v", hello.Features)
	}
	kept := a.kept("et_lea", aFrostline, sealed(0, 200)).BackupID

	a.mode(server.AppBackupsOff) // what was kept is no longer given, and is not erased
	for _, path := range []string{"/app-backups", "/app-backups/" + aFrostline + "/" + kept} {
		a.as("et_lea", "GET", path, nil).problem(t, 404, "not_found")
	}
	a.mode(server.AppBackupsOpen)
	a.lists("et_lea", "", kept)
}

// L-9.5-1, L-9.5-4: the scope saves does not give it, nor admin.
func TestAppBackupsNeedTheirOwnScope(t *testing.T) {
	a := newAppShelf(t, server.Options{Public: true})
	for _, token := range []string{"et_ada", ""} {
		if hello := a.hello(token); hello.Features["app_backups"] != 0 || hello.Limits.AppBackupSize != nil || hello.Limits.AppBackupsNew != nil {
			t.Errorf("offered to %q", token)
		}
	}
	a.as("et_ada", "GET", "/app-backups", nil).problem(t, 403, "forbidden")
	a.get("/app-backups").problem(t, 401, "unauthorized")
}

// L-9.5-7
func TestAppBackupLimits(t *testing.T) {
	a := newAppShelf(t, server.Options{AppBackupLimits: server.AppBackupLimits{Size: 2 << 20, Kept: 3}})
	limits := a.hello("et_lea").Limits
	if *limits.AppBackupSize != 2<<20 || *limits.AppBackupsKept != 3 || limits.AppBackupsNew != nil {
		t.Errorf("the limits: %+v", limits)
	}
	a.kept("et_lea", aFrostline, sealed(0, 2<<20))
	a.send("et_lea", aFrostline, sealed(0, 2<<20+1)).problem(t, 413, "too_large")
	plain := newAppShelf(t, server.Options{}).hello("et_lea").Limits
	if *plain.AppBackupSize != 8<<20 || *plain.AppBackupsKept != 10 {
		t.Errorf("the limits by default: %+v", plain)
	}
}

// A signature covers the whole of a body larger than a document's.
func TestAppBackupLargerThanADocumentIsSigned(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	a.clk.t = time.Now() // the client signs by its own clock
	signing, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.accounts.AddToken("et_bound", "lea", "Bound console", []string{"library", "app_backups"}, server.IssueOptions{Key: signing.Public()}); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(a.ts.URL, client.Options{Token: "et_bound", Key: signing, Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	key, content := saveKey(t), bytes.Repeat([]byte("lists"), 1<<20)
	data, err := lantern.EncryptAppBytes(key, aFrostline, content)
	if err != nil {
		t.Fatal(err)
	}
	made, err := c.SendAppBackup(t.Context(), aFrostline, "", data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.OpenAppBackup(t.Context(), key, aFrostline, made); err != nil || !bytes.Equal(got, content) {
		t.Errorf("read back: %d bytes, %v", len(got), err)
	}
}

func saveKey(t *testing.T) *lantern.SaveKey {
	t.Helper()
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// L-9.5-3, L-9.5-8
func TestAppBackupIsKeptAsSent(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	data := sealed(1, 200)
	r := a.send("et_lea", aFrostline, data)
	b := a.entry(r, 201)
	if !regexp.MustCompile(`^b_[A-Za-z0-9_-]{12}$`).MatchString(b.BackupID) {
		t.Errorf("its id: %q", b.BackupID)
	}
	want := fmt.Sprintf(`{"schema":1,"platform":"switch","homebrew":%q,"backup_id":%q,"created":"2026-12-22T19:30:00Z","size":200,"sha256":%q,`+
		`"device":"lea's console","device_id":%q,"encryption":{"scheme":"lantern-app-e2e-1","key_id":%q}}`,
		aFrostline, b.BackupID, lantern.SHA256Hex(data), a.ids["et_lea"], aKeyID)
	if strings.TrimSpace(string(r.body)) != want {
		t.Errorf("the entry\n%s\nnot\n%s", r.body, want)
	}
	path := "/app-backups/" + aFrostline + "/" + b.BackupID
	got := a.as("et_lea", "GET", path, nil)
	if got.StatusCode != 200 || !bytes.Equal(got.body, data) || got.Header.Get("Content-Type") != "application/octet-stream" ||
		got.Header.Get("Repr-Digest") != digestOf(t, data) {
		t.Errorf("read back: %d, %d bytes, %v", got.StatusCode, len(got.body), got.Header)
	}
	if head := a.as("et_lea", "HEAD", path, nil); head.StatusCode != 200 || head.Header.Get("Content-Length") != "200" {
		t.Errorf("HEAD: %d %v", head.StatusCode, head.Header)
	}
	if part := a.as("et_lea", "GET", path, nil, "Range", "bytes=100-"); part.StatusCode != 206 || !bytes.Equal(part.body, data[100:]) {
		t.Errorf("a range: %d, %d bytes", part.StatusCode, len(part.body))
	}
	var account lantern.AccountDetails
	a.as("et_lea", "GET", "/account", nil).json(t, &account)
	if account.Totals.AppBackups == nil || *account.Totals.AppBackups != 1 {
		t.Errorf("the account's totals: %+v", account.Totals)
	}
	var other lantern.AccountDetails
	a.as("et_ada", "GET", "/account", nil).json(t, &other)
	if other.Totals.AppBackups != nil {
		t.Error("a total for a token without the scope")
	}
}

// L-9.5-5, L-9.5-6: and the answer does not say back what was sent.
func TestAppBackupNotEncryptedIsRefusedAndNotKept(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	good := sealed(0, 200)
	clear := bytes.Repeat([]byte(`{"history": "Mira played Frostline for nine hours"}`), 4)
	encryption := func(value string) []string { return []string{"Lantern-Save-Encryption", value} }
	for what, c := range map[string]struct {
		homebrew string
		data     []byte
		changes  []string
	}{
		"in clear":                {aFrostline, clear, nil},
		"no encryption":           {aFrostline, good, encryption("")},
		"a save's scheme":         {aFrostline, good, encryption("lantern-save-e2e-1; key_id=" + aKeyID)},
		"no key id":               {aFrostline, good, encryption("lantern-app-e2e-1")},
		"a key id that is none":   {aFrostline, good, encryption("lantern-app-e2e-1; key_id=nine hours")},
		"another key id":          {aFrostline, good, encryption("lantern-app-e2e-1; key_id=ffffffffffffffff")},
		"a save's bytes":          {aFrostline, append([]byte("LTNE2E01"), good[8:]...), nil},
		"shorter than 104 bytes":  {aFrostline, good[:103], nil},
		"nothing":                 {aFrostline, nil, nil},
		"no digest":               {aFrostline, good, []string{"Content-Digest", ""}},
		"a digest of another sum": {aFrostline, good, []string{"Content-Digest", "md5=:AAAA:"}},
		"no homebrew's id":        {"frostline", good, nil},
		"no platform":             {aFrostline, good, []string{"Lantern-Platform", ""}},
		"a bad platform":          {aFrostline, good, []string{"Lantern-Platform", "nine hours"}},
	} {
		r := a.send("et_lea", c.homebrew, c.data, c.changes...)
		if r.StatusCode != 400 || strings.Contains(string(r.body), "nine hours") {
			t.Errorf("%s: %d %s", what, r.StatusCode, r.body)
		}
	}
	a.send("et_lea", aFrostline, good, "Content-Digest", digestOf(t, clear)).problem(t, 422, "digest_mismatch")
	a.lists("et_lea", "")
	a.kept("et_lea", aFrostline, good[:104])
}

// L-9.5-9: for that homebrew, by that device, while they are kept.
func TestTheSameAppBackupAgain(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	data := sealed(0, 200)
	first := a.kept("et_lea", aFrostline, data)
	a.clk.t = a.clk.t.Add(time.Hour)
	if again := a.entry(a.send("et_lea", aFrostline, data), 200); again.BackupID != first.BackupID || again.Created != first.Created {
		t.Errorf("another entry: %+v", again)
	}
	a.kept("et_lea", aLamp, data)
	a.kept("et_lea2", aFrostline, data)
	a.kept("et_lea", aFrostline, data, "Lantern-Platform", "android")
	a.kept("et_noa", aFrostline, data)
	if n := len(a.listed("et_lea", "")); n != 4 {
		t.Errorf("%d kept, not 4", n)
	}
	a.as("et_lea", "DELETE", "/app-backups/"+aFrostline+"/"+first.BackupID, nil).status(t, 204)
	a.kept("et_lea", aFrostline, data)
}

// L-9.5-10
func TestTheOldestAppBackupGoes(t *testing.T) {
	a := newAppShelf(t, server.Options{AppBackupLimits: server.AppBackupLimits{Kept: 2}})
	others := []string{
		a.kept("et_lea", aLamp, sealed(9, 200)).BackupID,
		a.kept("et_lea2", aFrostline, sealed(9, 200)).BackupID,
		a.kept("et_lea", aFrostline, sealed(9, 200), "Lantern-Platform", "android").BackupID,
	}
	var mine []string
	for n := range byte(4) {
		mine = append(mine, a.kept("et_lea", aFrostline, sealed(n, 200)).BackupID)
	}
	a.lists("et_lea", "", mine[3], mine[2], others[2], others[1], others[0])
	a.as("et_lea", "GET", "/app-backups/"+aFrostline+"/"+mine[0], nil).problem(t, 404, "not_found")
}

// L-9.5-10: an account that is full loses nothing.
func TestAFullAccountLosesNoAppBackup(t *testing.T) {
	a := newAppShelf(t, server.Options{AppBackupLimits: server.AppBackupLimits{Size: 1 << 20, Kept: 2, Total: 1<<20 + 500}})
	small := a.kept("et_lea", aLamp, sealed(1, 200)).BackupID
	big := a.kept("et_lea", aFrostline, sealed(2, 1<<20)).BackupID
	a.send("et_lea", aFrostline, sealed(3, 1000)).problem(t, 413, "too_large")
	a.lists("et_lea", "", big, small)
	a.kept("et_noa", aFrostline, sealed(3, 1000)) // another account's room is its own
	a.kept("et_lea", aFrostline, sealed(4, 200))
	// the oldest that goes makes its own room
	a.kept("et_lea", aFrostline, sealed(5, 1000))
}

// L-9.5-22: what is there is still listed, given and erased.
func TestAppBackupsClosedToNewOnes(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	one, two := a.kept("et_lea", aFrostline, sealed(0, 200)).BackupID, a.kept("et_lea", aFrostline, sealed(1, 200)).BackupID
	a.mode(server.AppBackupsClosed)
	if hello := a.hello("et_lea"); hello.Features["app_backups"] != 1 || hello.Limits.AppBackupsNew == nil || *hello.Limits.AppBackupsNew {
		t.Errorf("the handshake: %v %+v", hello.Features, hello.Limits)
	}
	for _, data := range [][]byte{sealed(7, 200), sealed(0, 200), []byte("clear")} {
		a.send("et_lea", aFrostline, data).problem(t, 403, "forbidden")
	}
	a.lists("et_lea", "", two, one)
	path := "/app-backups/" + aFrostline
	a.as("et_lea", "GET", path+"/"+one, nil).status(t, 200)
	a.as("et_lea", "DELETE", path+"/"+one, nil).status(t, 204)
	a.as("et_lea", "DELETE", path, nil).status(t, 204)
	a.lists("et_lea", "")
}

// L-9.5-4, L-9.5-11: an administrator's neither.
func TestNobodyElsesAppBackups(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	mine := a.kept("et_lea", aFrostline, sealed(0, 200)).BackupID
	path := "/app-backups/" + aFrostline + "/" + mine
	a.lists("et_noa", "")
	a.as("et_noa", "GET", path, nil).problem(t, 404, "not_found")
	a.as("et_noa", "DELETE", path, nil).problem(t, 404, "not_found")
	a.as("et_noa", "DELETE", "/app-backups/"+aFrostline, nil).status(t, 204)
	a.as("et_ada", "GET", path, nil).problem(t, 403, "forbidden")
	a.lists("et_lea2", "", mine) // the account's own other console sees it
	a.as("et_lea", "GET", "/app-backups/"+aLamp+"/"+mine, nil).problem(t, 404, "not_found")
	a.as("et_lea", "GET", path, nil, "Lantern-Platform", "android").problem(t, 404, "not_found")
	a.as("et_lea2", "DELETE", path, nil).status(t, 204)
	a.as("et_lea", "GET", path, nil).problem(t, 404, "not_found")
	a.as("et_lea", "DELETE", path, nil).problem(t, 404, "not_found")
}

// L-9.5-4, L-9.5-11
func TestAppBackupsListedAndErased(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	var ids []string
	for n := range byte(5) {
		ids = append(ids, a.kept("et_lea", []string{aFrostline, aLamp}[n%2], sealed(n, 200)).BackupID)
	}
	android := a.kept("et_lea", aFrostline, sealed(9, 200), "Lantern-Platform", "android").BackupID
	a.lists("et_lea", "", android, ids[4], ids[3], ids[2], ids[1], ids[0])
	a.lists("et_lea", "?homebrew="+aLamp, ids[3], ids[1])
	a.lists("et_lea", "?platform=android", android)
	a.as("et_lea", "GET", "/app-backups?homebrew=lamp", nil).problem(t, 400, "bad_request")
	auth := []string{"Authorization", "Bearer et_lea"}
	var page lantern.AppBackups
	a.get("/app-backups?page_size=4", auth...).json(t, &page)
	if *page.Total != 6 || len(page.Items) != 4 || page.Next == nil {
		t.Fatalf("a page: %+v", page)
	}
	a.lists("et_lea", "?page_size=4&cursor="+*page.Next, ids[1], ids[0])
	a.get("/app-backups?homebrew="+aLamp+"&cursor="+*page.Next, auth...).problem(t, 400, "bad_request")
	erase := func(headers ...string) {
		t.Helper()
		a.do("DELETE", "/api/lantern/v1/app-backups/"+aFrostline, nil, append(headers, auth...)...).status(t, 204)
	}
	erase("Lantern-Platform", "switch")
	a.lists("et_lea", "", android, ids[3], ids[1])
	erase()
	erase() // none left: no error
	a.lists("et_lea", "", ids[3], ids[1])
}

// L-5.7-6, L-5.7-7: also while the family is closed or off; and nothing comes back.
func TestAccountDeletedTakesItsAppBackups(t *testing.T) {
	for _, mode := range []string{server.AppBackupsOpen, server.AppBackupsClosed, server.AppBackupsOff} {
		a := newAppShelf(t, server.Options{})
		a.kept("et_lea", aFrostline, sealed(0, 200))
		a.kept("et_noa", aFrostline, sealed(0, 200))
		a.mode(mode)
		a.as("et_ada", "DELETE", "/admin/users/lea?confirm=lea", nil).status(t, 204)
		lea, err := a.store.Backups(t.Context(), "lea")
		noa, err2 := a.store.Backups(t.Context(), "noa")
		if len(lea) != 0 || len(noa) != 1 || errors.Join(err, err2) != nil {
			t.Errorf("%s: %d of lea's left, %d of noa's: %v %v", mode, len(lea), len(noa), err, err2)
		}
	}
}

// goneAccounts are accounts that go once a request's token was checked, as during a body that comes slowly.
type goneAccounts struct {
	*server.MemoryAccounts
	asked int
}

func (g *goneAccounts) User(ctx context.Context, name string) (*server.User, error) {
	if g.asked++; g.asked > 1 { // the token's check, then the one under the lock
		return nil, nil
	}
	return g.MemoryAccounts.User(ctx, name)
}

// L-5.7-7: a backup whose account is deleted while its bytes come is not kept.
func TestAppBackupOfAnAccountGoneMeanwhile(t *testing.T) {
	scopes := []string{"library", "app_backups"}
	accounts := &goneAccounts{MemoryAccounts: server.NewMemoryAccounts(server.User{Name: "lea", Scopes: scopes})}
	if _, err := accounts.AddToken("et_lea", "lea", "lea's console", scopes, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	store := server.NewMemoryAppBackups()
	a := &appShelf{keep: &keep{fixture: newFixture(t, server.Options{Accounts: accounts, AppBackups: store, AppBackupsMode: server.AppBackupsOpen})}}
	accounts.asked = 0
	a.send("et_lea", aFrostline, sealed(0, 200)).problem(t, 401, "unauthorized")
	if kept, _ := store.Backups(t.Context(), "lea"); accounts.asked < 2 || len(kept) != 0 {
		t.Errorf("asked %d times, %d kept", accounts.asked, len(kept))
	}
}

func TestAppBackupOptions(t *testing.T) {
	accounts, store := server.NewMemoryAccounts(), server.NewMemoryAppBackups()
	lib := server.NewMemoryLibrary("/api/lantern")
	for what, opts := range map[string]server.Options{
		"Options.Accounts":        {AppBackups: store},
		"need Options.AppBackups": {Accounts: accounts, AppBackupsMode: server.AppBackupsOpen},
		"needs Options.AppBackup": {Accounts: accounts, AppBackupLimits: server.AppBackupLimits{Kept: 2}},
		"off, open or closed":     {Accounts: accounts, AppBackups: store, AppBackupsMode: "on"},
		"AppBackupLimits: Size":   {Accounts: accounts, AppBackups: store, AppBackupLimits: server.AppBackupLimits{Size: 1000}},
		"Size 1 to 64 MiB":        {Accounts: accounts, AppBackups: store, AppBackupLimits: server.AppBackupLimits{Size: 65 << 20}},
		"Kept 1 or more":          {Accounts: accounts, AppBackups: store, AppBackupLimits: server.AppBackupLimits{Kept: -1}},
		"Total Size or more":      {Accounts: accounts, AppBackups: store, AppBackupLimits: server.AppBackupLimits{Total: 1 << 20}},
	} {
		opts.UID, opts.Name = uid, "Test shelf"
		if _, err := server.New(lib, opts); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
	s, err := server.New(lib, server.Options{UID: uid, Name: "Test shelf", Accounts: accounts, AppBackups: store})
	if err != nil || s.AppBackupsMode() != server.AppBackupsOff {
		t.Fatalf("its mode by default: %v", err)
	}
	if s.SetAppBackupsMode("on") == nil || s.AppBackupsMode() != server.AppBackupsOff {
		t.Error("a mode that is none")
	}
}

// The stores.

func TestAppBackupStores(t *testing.T) {
	t.Run("memory", func(t *testing.T) { storetest.AppBackups(t, server.NewMemoryAppBackups()) })
	t.Run("folder", func(t *testing.T) { storetest.AppBackups(t, openFolder(t, t.TempDir())) })
}

func openFolder(t *testing.T, folder string) *server.FileAppBackups {
	t.Helper()
	store, err := server.OpenFileAppBackups(folder)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func readIndex(t *testing.T, folder string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(folder, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func writeIndex(t *testing.T, folder, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(folder, "index.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAppBackupsFolderKeepsWhatItDoesNotKnow(t *testing.T) {
	ctx, folder := t.Context(), filepath.Join(t.TempDir(), "apps")
	a := newAppShelf(t, server.Options{AppBackups: openFolder(t, folder)})
	first := a.kept("et_lea", aFrostline, sealed(1, 200))
	if raw, err := os.ReadFile(filepath.Join(folder, "data", first.BackupID)); err != nil || !bytes.Equal(raw, sealed(1, 200)) {
		t.Errorf("the bytes in the folder: %v", err)
	}
	doc := readIndex(t, folder)
	if doc["schema"] != 1.0 {
		t.Errorf("the index: %v", doc)
	}
	entries := doc["backups"].([]any)
	entries[0].(map[string]any)["colour"] = "amber"
	doc["later"], doc["backups"] = map[string]any{"a": 1}, append(entries, "not an entry")
	raw, _ := json.Marshal(doc)
	writeIndex(t, folder, string(raw))

	store := openFolder(t, folder)
	kept, err := store.Backups(ctx, "lea")
	if err != nil || len(kept) != 1 || kept[0].Backup.BackupID != first.BackupID || kept[0].Backup.Extra != nil {
		t.Fatalf("after a restart: %+v %v", kept, err)
	}
	second := kept[0].Backup
	second.BackupID = "b_second"
	if err := store.Keep(ctx, "lea", second, sealed(2, 200)); err != nil {
		t.Fatal(err)
	}
	doc = readIndex(t, folder)
	entries = doc["backups"].([]any)
	if doc["later"] == nil || entries[0].(map[string]any)["colour"] != "amber" || entries[1] != "not an entry" || len(entries) != 3 {
		t.Errorf("not kept: %v", doc)
	}
	if err := store.Drop(ctx, "lea", []string{first.BackupID}); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(filepath.Join(folder, "data")); err != nil || len(left) != 1 || left[0].Name() != "b_second" {
		t.Errorf("the bytes left: %v %v", left, err)
	}
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	if err := openFolder(t, folder).Keep(ctx, "lea", second, sealed(2, 200)); err != nil {
		t.Fatal(err)
	}
	if kept, _ := openFolder(t, folder).Backups(ctx, "lea"); len(kept) != 1 || kept[0].Seq != 3 { // an order is never given again
		t.Errorf("after all went: %+v", kept)
	}
	for _, id := range []string{"../index.json", "b_", "", "b_a/b"} {
		second.BackupID = id
		if store.Keep(ctx, "lea", second, sealed(2, 200)) == nil {
			t.Errorf("kept as %q", id)
		}
	}
}

func TestAppBackupsIndexOfANewerSchema(t *testing.T) {
	const newer = `{"schema": 2, "backups": {"in": "another form"}}`
	folder := t.TempDir()
	writeIndex(t, folder, newer)
	store := openFolder(t, folder)
	a := newAppShelf(t, server.Options{AppBackups: store})
	a.lists("et_lea", "")
	r := a.send("et_lea", aFrostline, sealed(0, 200))
	r.problem(t, 503, "unavailable")
	if r.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if store.Forget(t.Context(), "lea") == nil {
		t.Error("an account's are said erased")
	}
	raw, _ := os.ReadFile(filepath.Join(folder, "index.json"))
	if _, err := os.Stat(filepath.Join(folder, "data")); string(raw) != newer || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("written over: %s", raw)
	}
}

func TestAppBackupsIndexThatIsNone(t *testing.T) {
	for _, text := range []string{"{", "[]", "null", "{}", `{"schema": "1"}`, `{"schema": true}`, `{"schema": null}`} {
		folder := t.TempDir()
		writeIndex(t, folder, text)
		if _, err := server.OpenFileAppBackups(folder); err == nil || !strings.Contains(err.Error(), "index.json") {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestAppBackupWhoseBytesAreGone(t *testing.T) {
	folder := t.TempDir()
	a := newAppShelf(t, server.Options{AppBackups: openFolder(t, folder)})
	kept := a.kept("et_lea", aFrostline, sealed(0, 200)).BackupID
	if err := os.Remove(filepath.Join(folder, "data", kept)); err != nil {
		t.Fatal(err)
	}
	a.as("et_lea", "GET", "/app-backups/"+aFrostline+"/"+kept, nil).problem(t, 404, "not_found")
	a.as("et_lea", "DELETE", "/app-backups/"+aFrostline+"/"+kept, nil).status(t, 204)
}

// The client.

// L-9.5-9, L-9.5-15
func TestTheClientOnAppBackups(t *testing.T) {
	ctx := t.Context()
	a := newAppShelf(t, server.Options{})
	c, err := client.New(a.ts.URL, client.Options{Token: "et_lea", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	key, content := saveKey(t), bytes.Repeat([]byte("lists and settings"), 5000)
	seal := func(homebrew string, content []byte) []byte {
		t.Helper()
		data, err := lantern.EncryptAppBytes(key, homebrew, content)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	send := func(homebrew, platform string, data []byte) *lantern.AppBackup {
		t.Helper()
		b, err := c.SendAppBackup(ctx, homebrew, platform, data)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	data := seal(aFrostline, content)
	mine := send(aFrostline, "", data)
	if again := send(aFrostline, "", data); again.BackupID != mine.BackupID {
		t.Errorf("the same bytes: another entry %s", again.BackupID)
	}
	var lamp *lantern.AppBackup
	for n := range byte(3) {
		lamp = send(aLamp, "", seal(aLamp, []byte{n}))
	}
	// one of another platform than the client's opens too, and goes
	android := send(aFrostline, "android", seal(aFrostline, []byte("a phone's")))
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, android); err != nil || string(got) != "a phone's" {
		t.Errorf("another platform's: %q %v", got, err)
	}
	if err := c.DeleteAppBackup(ctx, android); err != nil {
		t.Error(err)
	}
	var homebrews []string
	for b, err := range c.AppBackups(ctx, "", "") {
		if err != nil {
			t.Fatal(err)
		}
		homebrews = append(homebrews, b.Homebrew)
	}
	if !slices.Equal(homebrews, []string{aLamp, aLamp, aLamp, aFrostline}) {
		t.Errorf("listed %v", homebrews)
	}
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, mine); err != nil || !bytes.Equal(got, content) {
		t.Errorf("read back: %d bytes, %v", len(got), err)
	}
	wrong := *mine
	wrong.SHA256 = lamp.SHA256
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, &wrong); got != nil || !errors.Is(err, lantern.ErrIntegrity) {
		t.Errorf("other bytes than the entry's: %v", err)
	}
	// A server that lies in its entry as well: the bytes open for the homebrew they were made for alone.
	file, _, err := a.store.Archive(ctx, "lea", lamp.BackupID)
	if err != nil {
		t.Fatal(err)
	}
	r, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	bytesOfLamp, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	lie := *lamp
	lie.Homebrew, lie.BackupID = aFrostline, "b_lie"
	if err := a.store.Keep(ctx, "lea", lie, bytesOfLamp); err != nil {
		t.Fatal(err)
	}
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, &lie); got != nil || !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("another homebrew's in its place: %v", err)
	}
	a.mode(server.AppBackupsClosed)
	if _, err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	if open, err := c.AppBackupsOpen(ctx); err != nil || open {
		t.Errorf("closed: open %v, %v", open, err)
	}
	if err := errors.Join(c.DeleteAppBackup(ctx, mine), c.DeleteAppBackups(ctx, aFrostline, ""), c.DeleteAppBackups(ctx, aLamp, ""), c.DeleteAppBackups(ctx, aLamp, "")); err != nil {
		t.Error(err)
	}
	a.lists("et_lea", "")
}

// What a backup holds, when its user says.

var told = []string{"Lantern-App-Backup-Parts", "activity, settings", "Lantern-App-Version", "1.5.0"}

// L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37
func TestWhatAnAppBackupHoldsIsKeptWhenAsked(t *testing.T) {
	ids := make([]string, 33)
	for n := range ids {
		ids[n] = fmt.Sprintf("p%d", n)
	}
	for _, asked := range []string{"", server.AppBackupPartsOptional, server.AppBackupPartsProposed, server.AppBackupPartsRequired} {
		t.Run("asked "+asked, func(t *testing.T) {
			a := newAppShelf(t, server.Options{AppBackupParts: asked})
			if got := a.hello("et_lea").Limits.AppBackupParts; (asked == "") != (got == nil) || (got != nil && *got != asked) {
				t.Errorf("announced %v", got)
			}
			if r := a.send("et_lea", aFrostline, sealed(1, 200)); asked == server.AppBackupPartsRequired {
				r.problem(t, 403, "forbidden")
				a.lists("et_lea", "")
			} else {
				r.status(t, 201)
			}
			entry := a.kept("et_lea", aFrostline, sealed(2, 200), told...)
			var parts []string
			version := ""
			if asked != "" {
				parts, version = []string{"activity", "settings"}, "1.5.0"
			}
			if got := deref(entry.AppVersion); !slices.Equal(entry.Parts, parts) || got != version {
				t.Errorf("kept %v %q", entry.Parts, got)
			}
			// the same bytes again give the entry there is, unchanged
			again := a.entry(a.send("et_lea", aFrostline, sealed(2, 200), "Lantern-App-Backup-Parts", "profiles", "Lantern-App-Version", "2"), 200)
			if !slices.Equal(again.Parts, parts) || deref(again.AppVersion) != version {
				t.Errorf("changed: %v %v", again.Parts, again.AppVersion)
			}
			for n, bad := range [][]string{
				{"Lantern-App-Version", "1.5.0"},
				{"Lantern-App-Backup-Parts", "activity"},
				{"Lantern-App-Backup-Parts", "Activity", "Lantern-App-Version", "1.5.0"},
				{"Lantern-App-Backup-Parts", "activity, activity", "Lantern-App-Version", "1.5.0"},
				{"Lantern-App-Backup-Parts", strings.Join(ids, ","), "Lantern-App-Version", "1.5.0"},
				{"Lantern-App-Backup-Parts", "activity", "Lantern-App-Version", strings.Repeat("a", 65)},
			} {
				r := a.send("et_lea2", aFrostline, sealed(byte(n+3), 200), bad...)
				if asked == "" {
					r.status(t, 201)
				} else {
					r.problem(t, 400, "bad_request")
				}
			}
		})
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// L-9.5-36: set so while the server runs, or started so.
func TestAServerThatAsksNoMoreErasesWhatItWasTold(t *testing.T) {
	for name, open := range map[string]func(t *testing.T) server.AppBackupStore{
		"memory": func(*testing.T) server.AppBackupStore { return server.NewMemoryAppBackups() },
		"folder": func(t *testing.T) server.AppBackupStore { return openFolder(t, t.TempDir()) },
	} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restart %v", name, restart), func(t *testing.T) {
				store := open(t)
				a := newAppShelf(t, server.Options{AppBackups: store, AppBackupParts: server.AppBackupPartsOptional})
				first := a.kept("et_lea", aFrostline, sealed(1, 200), told...)
				if restart {
					newAppShelf(t, server.Options{AppBackups: store})
				} else if err := a.s.SetAppBackupParts(server.AppBackupPartsNone); err != nil {
					t.Fatal(err)
				}
				kept, err := store.Backups(t.Context(), "lea")
				if err != nil || len(kept) != 1 || kept[0].Backup.BackupID != first.BackupID || kept[0].Backup.Parts != nil || kept[0].Backup.AppVersion != nil {
					t.Errorf("kept %+v %v", kept, err)
				}
			})
		}
	}
}

// L-9.5-36: the keys it does not know are kept, and a newer index is never written over.
func TestAppBackupsFolderForgetsPartsAlone(t *testing.T) {
	folder := t.TempDir()
	writeIndex(t, folder, `{"schema": 1, "count": 1, "later": true, "backups": ["not an entry", {"user": "lea", "seq": 1, "backup_id": "b_1", "colour": "amber", "parts": ["activity"], "app_version": "1.5.0"}]}`)
	if err := openFolder(t, folder).ForgetParts(t.Context()); err != nil {
		t.Fatal(err)
	}
	doc := readIndex(t, folder)
	entries := doc["backups"].([]any)
	entry := entries[1].(map[string]any)
	if doc["later"] != true || entries[0] != "not an entry" || entry["colour"] != "amber" || entry["parts"] != nil || entry["app_version"] != nil {
		t.Errorf("the index: %v", doc)
	}

	const newer = `{"schema": 2, "backups": [{"parts": ["activity"]}]}`
	writeIndex(t, folder, newer)
	newAppShelf(t, server.Options{AppBackups: openFolder(t, folder)})
	if raw, err := os.ReadFile(filepath.Join(folder, "index.json")); err != nil || string(raw) != newer {
		t.Errorf("written over: %s %v", raw, err)
	}
}

func TestAppBackupPartsOptions(t *testing.T) {
	a := newAppShelf(t, server.Options{})
	if err := a.s.SetAppBackupParts("always"); err == nil || a.s.AppBackupParts() != server.AppBackupPartsNone {
		t.Errorf("a value that is none: %v", err)
	}
	if _, err := server.New(server.NewMemoryLibrary("/lantern"), server.Options{AppBackupParts: server.AppBackupPartsOptional}); err == nil {
		t.Error("asked without a store")
	}
}

// L-9.5-24: one part read by ranges from this server, what a backup holds being said at "required".
func TestTheClientReadsPartOfAnAppBackup(t *testing.T) {
	ctx := t.Context()
	a := newAppShelf(t, server.Options{AppBackupParts: server.AppBackupPartsRequired})
	c, err := client.New(a.ts.URL, client.Options{Token: "et_lea", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	key, content := saveKey(t), bytes.Repeat([]byte("lists and settings"), 12000)
	data, err := lantern.EncryptAppBytes(key, aFrostline, content)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := c.SendAppBackup(ctx, aFrostline, "", data, client.AppBackupTold{Parts: []string{"activity"}, Version: "1.5.0"})
	if err != nil || !slices.Equal(kept.Parts, []string{"activity"}) {
		t.Fatalf("%+v %v", kept, err)
	}
	reader, err := c.AppBackupReader(ctx, key, aFrostline, kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range [][2]int64{{lantern.SaveChunk - 5, 10}, {0, reader.Size()}} {
		if got, err := reader.ReadRange(ctx, at[0], at[1]); err != nil || !bytes.Equal(got, content[at[0]:at[0]+at[1]]) {
			t.Errorf("%v: %d bytes, %v", at, len(got), err)
		}
	}
}
