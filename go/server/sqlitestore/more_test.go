// SPDX-License-Identifier: MIT

package sqlitestore_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// The accounts, the requests and the sync data, and the save backups of server.FileSaves, whose folder is Python's too.

func TestTheOtherContracts(t *testing.T) {
	storetest.Accounts(t, openAccounts(t, filepath.Join(t.TempDir(), "accounts")))
	storetest.Requests(t, openRequests(t, filepath.Join(t.TempDir(), "requests")))
	storetest.Sync(t, openSync(t, filepath.Join(t.TempDir(), "sync"), 3))
}

// opened is a store, closed with the test.
func opened[S io.Closer](t *testing.T, store S, err error) S {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func openAccounts(t *testing.T, path string) *sqlitestore.Accounts {
	t.Helper()
	store, err := sqlitestore.OpenAccounts(path)
	return opened(t, store, err)
}

func openRequests(t *testing.T, path string) *sqlitestore.Requests {
	t.Helper()
	store, err := sqlitestore.OpenRequests(path)
	return opened(t, store, err)
}

func openSync(t *testing.T, path string, limit int) *sqlitestore.Sync {
	t.Helper()
	store, err := sqlitestore.OpenSync(path, limit)
	return opened(t, store, err)
}

func ptr[T any](v T) *T { return &v }

func upTo(age int64) *lantern.RatingCap { return &lantern.RatingCap{Age: &age} }

// What write_accounts, write_requests and write_sync of typescript/test/fixtures/sqlite_cross.py keep.
var (
	end    = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	lea    = server.User{Name: "lea", Scopes: []string{"library", "saves"}, State: "active", RatingCap: &lantern.RatingCap{Age: ptr(int64(7)), Unrated: ptr("hide")}}
	ada    = server.User{Name: "ada", Scopes: []string{"library"}, State: "frozen"}
	salonD = server.Device{User: "lea", Name: "console", Scopes: []string{"library", "saves"}, Key: []byte(strings.Repeat("k", 32)),
		RatingCap: upTo(12), App: &lantern.ClientApp{Name: "Paper Shelf", Version: "2.1.0"}}
	tabletD = server.Device{User: "ada", Name: "tablet 2", Scopes: []string{"library"}, Suspended: true, LastUsed: at.Add(59 * time.Minute)}
	toNoor  = server.Invitation{User: "lea", Scopes: []string{"library"}, Expires: end, Devices: 2, RatingCap: upTo(10), Note: "for Noor"}
	asked   = []server.StoredRequest{
		{ID: "r1", User: "lea", Platform: "switch", TitleID: "0100000000000001", Status: "open", Created: at, Name: "Frostline"},
		{ID: "r2", User: "ada", Platform: "ps5", TitleID: "CUSA00001", Status: "declined", Created: at.Add(30 * time.Minute),
			Updated: at.Add(45 * time.Minute), Reason: "not this year"},
	}
)

func fillAccounts(t *testing.T, path string) {
	t.Helper()
	store := openAccounts(t, path)
	plain := lea
	plain.RatingCap = nil
	errs := []error{store.CreateUser(ctx, plain), store.CreateUser(ctx, ada)}
	capped, err := store.SetRatingCap(ctx, "lea", lea.RatingCap)
	errs = append(errs, err)
	_, _, err = store.Issue(ctx, "lea", "console", salonD.Scopes, server.IssueOptions{Key: salonD.Key, RatingCap: salonD.RatingCap, App: salonD.App})
	errs = append(errs, err)
	_, other, err := store.Issue(ctx, "ada", "tablet", tabletD.Scopes, server.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	held, err := store.SetSuspended(ctx, other.ID, true)
	errs = append(errs, err)
	_, err = store.UpdateDevice(ctx, other.ID, "tablet 2", nil)
	errs = append(errs, err, store.Used(ctx, other.ID, tabletD.LastUsed))
	_, err = store.CreateInvitation(ctx, toNoor)
	if err := errors.Join(append(errs, err, store.Close())...); err != nil || !capped || !held {
		t.Fatal(err, capped, held)
	}
}

func checkAccounts(t *testing.T, path string) {
	t.Helper()
	store := openAccounts(t, path)
	users, err1 := store.Users(ctx)
	devices, err2 := store.Devices(ctx, "")
	invitations, err3 := store.Invitations(ctx)
	if err := errors.Join(err1, err2, err3); err != nil || len(users) != 2 || len(devices) != 2 || len(invitations) != 1 {
		t.Fatalf("%+v %+v %+v %v", users, devices, invitations, err)
	}
	// what each run makes anew
	code := invitations[0].Code
	for i := range users {
		if users[i].Created.IsZero() {
			t.Error("no time")
		}
		users[i].Created = time.Time{}
	}
	for i := range devices {
		if d := &devices[i]; d.Created.IsZero() || len(d.ID) != 18 || len(d.TokenHash) != 64 {
			t.Errorf("%+v", d)
		} else {
			d.Created, d.ID, d.TokenHash = time.Time{}, "", ""
		}
	}
	invitations[0].ID, invitations[0].Code, invitations[0].Created = "", "", time.Time{}
	for what, pair := range map[string][2]any{
		"accounts": {users, []server.User{ada, lea}}, "devices": {devices, []server.Device{tabletD, salonD}},
		"invitations": {invitations, []server.Invitation{toNoor}},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s: %+v, not %+v", what, pair[0], pair[1])
		}
	}
	if got, err := store.Redeem(ctx, code); err != nil || got == nil || got.Used != 1 {
		t.Errorf("its code: %+v %v", got, err)
	}
}

func fillRequests(t *testing.T, path string) {
	t.Helper()
	store := openRequests(t, path)
	open := asked[1]
	open.Status, open.Reason, open.Updated = "open", "", time.Time{}
	errs := []error{store.Add(ctx, asked[0]), store.Add(ctx, open)}
	_, err := store.SetStatus(ctx, "r2", "declined", asked[1].Reason, asked[1].Updated)
	if err := errors.Join(append(errs, err, store.Close())...); err != nil {
		t.Fatal(err)
	}
}

func checkRequests(t *testing.T, path string) {
	t.Helper()
	if got, err := openRequests(t, path).Requests(ctx, ""); err != nil || !reflect.DeepEqual(got, asked) {
		t.Errorf("%+v, not %+v (%v)", got, asked, err)
	}
}

func fillSync(t *testing.T, path string) {
	t.Helper()
	store := openSync(t, path, 0)
	generation, _, err := store.Overview(ctx, "mira")
	if err != nil {
		t.Fatal(err)
	}
	items := []lantern.SyncItem{lantern.SyncValue("a", map[string]any{"x": []any{1, 2}}, at.UnixMilli()), lantern.SyncValue("b", 1, at.UnixMilli())}
	_, _, _, err = store.Merge(ctx, "mira", "wishes", generation, items, server.SyncMergeOptions{Now: at.Add(time.Hour), Skew: 300})
	if err := errors.Join(err, store.Close()); err != nil {
		t.Fatal(err)
	}
}

func checkSync(t *testing.T, path string) {
	t.Helper()
	store := openSync(t, path, 0)
	generation, rev, items, err := store.Read(ctx, "mira", "wishes", nil)
	raw, _ := json.Marshal(items)
	if err != nil || !strings.HasPrefix(generation, "g_") || rev != 2 || !sameJSON(t, string(raw),
		`[{"key":"a","value":{"x":[1,2]},"updated":"2026-11-07T11:00:00.000Z","rev":1},{"key":"b","value":1,"updated":"2026-11-07T11:00:00.000Z","rev":2}]`) {
		t.Errorf("%s %d %s %v", generation, rev, raw, err)
	}
	// the same items again change nothing, whoever wrote them
	if _, again, _, err := store.Merge(ctx, "mira", "wishes", generation, items, server.SyncMergeOptions{Now: at.Add(time.Hour), Skew: 300}); err != nil || again != 2 {
		t.Errorf("the same again: %d %v", again, err)
	}
}

func aBackup(id, data string) lantern.Save {
	return lantern.Save{Platform: "switch", TitleID: "0100000000000001", SaveID: id, Created: "2026-11-07T11:00:00Z", Size: int64(len(data)),
		SHA256: lantern.SHA256Hex([]byte(data))}
}

// What testdata/saves.py keeps.
func theBackups() (hers lantern.Save, upload server.UploadSession) {
	hers = aBackup("s_1", "one")
	hers.Kind, hers.Device, hers.Note = ptr("account"), ptr("Console du salon d'été"), ptr("Été")
	upload = server.UploadSession{ID: "u_1", User: "lea", Save: aBackup("s_u", "in two parts"), Expires: end, Offset: 6}
	upload.Save.Encryption = &lantern.Encryption{Scheme: lantern.SaveScheme, KeyID: "0a1b2c3d4e5f6071"}
	return hers, upload
}

func fillSaves(t *testing.T, folder string) {
	t.Helper()
	store, err := server.OpenFileSaves(folder)
	if err != nil {
		t.Fatal(err)
	}
	hers, upload := theBackups()
	errs := []error{store.Keep(ctx, "lea", hers, []byte("one")), store.Keep(ctx, "ada", aBackup("s_2", "two"), []byte("two")), store.OpenUpload(ctx, upload)}
	_, err = store.Append(ctx, "u_1", []byte("in two"))
	if err := errors.Join(append(errs, err)...); err != nil {
		t.Fatal(err)
	}
}

func checkSaves(t *testing.T, folder string) {
	t.Helper()
	store, err := server.OpenFileSaves(folder)
	if err != nil {
		t.Fatal(err)
	}
	hers, upload := theBackups()
	if got, err := store.Saves(ctx, "lea"); err != nil || !reflect.DeepEqual(got, []lantern.Save{hers}) {
		t.Errorf("%+v %v", got, err)
	}
	if got, err := store.Uploads(ctx); err != nil || !reflect.DeepEqual(got, []server.UploadSession{upload}) {
		t.Errorf("%+v %v", got, err)
	}
	// an upload that one library began ends with the other
	if _, err := store.Append(ctx, "u_1", []byte(" parts")); err != nil {
		t.Fatal(err)
	}
	if err := store.KeepUpload(ctx, "u_1", upload.Save); err != nil {
		t.Fatal(err)
	}
	file, there, err := store.Archive(ctx, "lea", "s_u")
	if err != nil || !there {
		t.Fatal(there, err)
	}
	r, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if data, err := io.ReadAll(r); err != nil || string(data) != "in two parts" {
		t.Errorf("%q %v", data, err)
	}
}

// drawn are the fields that each run draws at random.
var drawn = []string{"id", "token_hash", "generation", "account"}

// withoutDrawn is a JSON document without the fields drawn at random; the requests' ids, r1 and r2, are not.
func withoutDrawn(t *testing.T, text string) string {
	t.Helper()
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	var strip func(any)
	strip = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, key := range drawn {
				if s, ok := v[key].(string); ok && s != "" && !strings.HasPrefix(s, "r") {
					delete(v, key)
				}
			}
			for _, one := range v {
				strip(one)
			}
		case []any:
			for _, one := range v {
				strip(one)
			}
		}
	}
	strip(doc)
	out, _ := json.Marshal(doc)
	return string(out)
}

func TestTheOtherStoresSurviveARestart(t *testing.T) {
	folder := t.TempDir()
	for what, store := range map[string]struct{ fill, check func(*testing.T, string) }{
		"accounts": {fillAccounts, checkAccounts}, "requests": {fillRequests, checkRequests},
		"sync": {fillSync, checkSync}, "saves": {fillSaves, checkSaves},
	} {
		store.fill(t, filepath.Join(folder, what))
		store.check(t, filepath.Join(folder, what))
	}
}

// A file of schema 1 (before an account's rating cap and a device's suspension), or of schema 2 without the devices' app,
// gains what it lacks, once, and keeps the rest.
func TestAnAccountsFileOfBeforeGainsWhatItLacks(t *testing.T) {
	for what, before := range map[string]string{
		"schema 1":         "ALTER TABLE users DROP COLUMN rating_cap; ALTER TABLE devices DROP COLUMN suspended; ALTER TABLE devices DROP COLUMN app; PRAGMA user_version = 1",
		"schema 2, no app": "ALTER TABLE devices DROP COLUMN app",
	} {
		path := filepath.Join(t.TempDir(), "accounts")
		fillAccounts(t, path)
		db := raw(t, path)
		if _, err := db.Exec(before); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			store := openAccounts(t, path)
			devices, err := store.Devices(ctx, "lea")
			if err != nil || len(devices) != 1 || !reflect.DeepEqual(devices[0].RatingCap, salonD.RatingCap) || devices[0].Suspended || devices[0].App != nil {
				t.Errorf("%s: %+v %v", what, devices, err)
			}
			u, err := store.User(ctx, "lea")
			if err != nil || (u.RatingCap == nil) != (what == "schema 1") {
				t.Errorf("%s: %+v %v", what, u, err)
			}
			var schema int
			if err := db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil || schema != 2 {
				t.Errorf("%s: schema %d %v", what, schema, err)
			}
		}
	}
}

// An account's scopes cut back are cut back on its devices, and do not come back with them.
func TestScopesCutBack(t *testing.T) {
	store := openAccounts(t, filepath.Join(t.TempDir(), "accounts"))
	if err := store.CreateUser(ctx, server.User{Name: "lea", Scopes: []string{"library", "saves"}}); err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(ctx, "lea", "console", []string{"library", "saves"}, server.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, scopes := range [][]string{{"library"}, {"library", "saves"}} {
		if _, err := store.UpdateUser(ctx, "lea", "", scopes); err != nil {
			t.Fatal(err)
		}
		if d, err := store.DeviceOf(ctx, token); err != nil || !slices.Equal(d.Scopes, []string{"library"}) {
			t.Errorf("%v: %+v %v", scopes, d, err)
		}
	}
	if u, err := store.UpdateUser(ctx, "lea", "", []string{}); err != nil || u.Scopes == nil || len(u.Scopes) != 0 {
		t.Errorf("none: %+v %v", u, err)
	}
	for what, change := range map[string]func() (bool, error){
		"a cap": func() (bool, error) { return store.SetRatingCap(ctx, "noa", upTo(7)) },
		"held":  func() (bool, error) { return store.SetSuspended(ctx, "d_unknown", true) },
	} {
		if there, err := change(); there || err != nil {
			t.Errorf("%s, of nobody: %v %v", what, there, err)
		}
	}
}

// L-5.1-3: the file holds the hash of a token, never the token.
func TestATokenIsNotInTheFile(t *testing.T) {
	folder := t.TempDir()
	store := openAccounts(t, filepath.Join(folder, "accounts"))
	if err := store.CreateUser(ctx, server.User{Name: "lea"}); err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(ctx, "lea", "console", nil, server.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(folder, "*"))
	if err != nil {
		t.Fatal(err)
	}
	var held []byte // the file, and its log
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, data...)
	}
	if !bytes.Contains(held, []byte(server.TokenHash(token))) || bytes.Contains(held, []byte(token[3:])) {
		t.Error("not its hash alone")
	}
}

// What cannot be read is an error, never a device with more than was approved.
func TestAnAccountsFileThatIsDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts")
	fillAccounts(t, path)
	db := raw(t, path)
	for _, column := range []string{"rating_cap", "scopes", "expires", "app"} {
		var before any
		if err := db.QueryRow("SELECT " + column + " FROM devices WHERE user = 'lea'").Scan(&before); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE devices SET " + column + " = '{' WHERE user = 'lea'"); err != nil {
			t.Fatal(err)
		}
		if found, err := openAccounts(t, path).Devices(ctx, "lea"); err == nil {
			t.Errorf("%s: %+v", column, found)
		}
		if _, err := db.Exec("UPDATE devices SET "+column+" = ? WHERE user = 'lea'", before); err != nil {
			t.Fatal(err)
		}
	}
}

// L-20.5-2, L-20.3-1: a deletion is still given 29 days later; once it is dropped, a read from before it is refused.
func TestADeletionIsKeptThirtyDays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sync")
	store := openSync(t, path, 0)
	generation, _, err := store.Overview(ctx, "lea")
	if err != nil {
		t.Fatal(err)
	}
	read := func(since int64) ([]lantern.SyncItem, error) {
		_, _, items, err := store.Read(ctx, "lea", "wishes", &since)
		return items, err
	}
	for days, kept := range map[int]bool{29: true, 31: false} {
		then := time.Now().AddDate(0, 0, -days)
		key := fmt.Sprint("switch/", days)
		_, rev, _, err := store.Merge(ctx, "lea", "wishes", generation, []lantern.SyncItem{lantern.SyncDeletion(key, then.UnixMilli())},
			server.SyncMergeOptions{Now: then, Skew: 300})
		if err != nil {
			t.Fatal(err)
		}
		items, err := read(rev - 1)
		var p *server.Problem
		if kept && (err != nil || len(items) != 1 || !items[0].IsDeleted()) {
			t.Errorf("%d days: %+v %v", days, items, err)
		} else if !kept && (!errors.As(err, &p) || p.Status != 410) {
			t.Errorf("%d days: %+v %v", days, items, err)
		}
		if _, err := read(rev); err != nil {
			t.Errorf("%d days, from there on: %v", days, err)
		}
		if _, err := store.Erase(ctx, "lea", ""); err != nil {
			t.Fatal(err)
		}
		if generation, _, err = store.Overview(ctx, "lea"); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{-1, 100001} {
		if _, err := sqlitestore.OpenSync(path, limit); err == nil {
			t.Errorf("%d items", limit)
		}
	}
	if store.Limit() != server.DefaultSyncItems {
		t.Error(store.Limit())
	}
}
