// SPDX-License-Identifier: MIT

package storetest

import (
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// AccountStore is all that a server's accounts do for it.
type AccountStore interface {
	server.Accounts
	server.AccountAdmin
	server.DeviceKeeper
	server.HoldKeeper
	SetSuspended(ctx context.Context, deviceID string, suspended bool) (bool, error)
	AddToken(token, user, device string, scopes []string, opts server.IssueOptions) (*server.Device, error)
}

func ptr[T any](v T) *T { return &v }

// must is v, once it is known that there was no error.
func must[T any](t *testing.T) func(v T, err error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// Accounts is what a store of accounts does, whatever keeps it; store is empty. L-5.5-1, L-5.5-2, L-5.5-4, L-5.7-7
func Accounts(t *testing.T, store AccountStore) {
	t.Helper()
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	user, device, done := must[*server.User](t), must[*server.Device](t), must[bool](t)

	// accounts
	lea := server.User{Name: "lea", Scopes: []string{"saves", "library", "none"}, Created: at, RatingCap: &lantern.RatingCap{Age: ptr(int64(12))}}
	for _, u := range []server.User{lea, {Name: "ada", Scopes: []string{"library"}, State: "frozen"}} {
		if err := store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CreateUser(ctx, server.User{Name: "lea"}); !errors.Is(err, server.ErrAccountExists) {
		t.Errorf("a name taken: %v", err)
	}
	for _, u := range []server.User{{Name: ""}, {Name: "a b"}, {Name: "noa", State: "gone"}} {
		if store.CreateUser(ctx, u) == nil {
			t.Errorf("made: %+v", u)
		}
	}
	lea.Scopes, lea.State = []string{"library", "saves"}, "active"
	if got := user(store.User(ctx, "lea")); !reflect.DeepEqual(*got, lea) {
		t.Errorf("%+v, not %+v", got, lea)
	}
	if got := user(store.User(ctx, "noa")); got != nil {
		t.Errorf("an unknown one: %+v", got)
	}
	if all := must[[]server.User](t)(store.Users(ctx)); len(all) != 2 || all[0].Name != "ada" || all[0].State != "frozen" || all[0].Created.IsZero() {
		t.Errorf("by name: %+v", all)
	}
	if got := user(store.UpdateUser(ctx, "ada", "active", nil)); got.State != "active" || !slices.Equal(got.Scopes, []string{"library"}) {
		t.Errorf("thawed: %+v", got)
	}
	if got := user(store.UpdateUser(ctx, "noa", "active", nil)); got != nil {
		t.Errorf("an unknown one changed: %+v", got)
	}
	if _, err := store.UpdateUser(ctx, "ada", "gone", nil); err == nil {
		t.Error("a state that is none")
	}

	// devices
	app := &lantern.ClientApp{Name: "Paper Shelf", Version: "2.1.0"}
	token, issued, err := store.Issue(ctx, "lea", "console", []string{"saves", "library"}, server.IssueOptions{Key: []byte(strings.Repeat("k", 32)),
		RatingCap: &lantern.RatingCap{Age: ptr(int64(7)), Unrated: ptr("hide")}, Lifetime: time.Hour, Invitation: "i_1", App: app})
	if err != nil {
		t.Fatal(err)
	}
	if issued.TokenHash != server.TokenHash(token) || !issued.Bound() || issued.Expires.IsZero() || !slices.Equal(issued.Scopes, lea.Scopes) {
		t.Errorf("issued: %+v", issued)
	}
	if got := device(store.DeviceOf(ctx, token)); !reflect.DeepEqual(got, issued) {
		t.Errorf("%+v, not %+v", got, issued)
	}
	if got := device(store.DeviceOf(ctx, "et_unknown")); got != nil {
		t.Errorf("an unknown token's: %+v", got)
	}
	if _, _, err := store.Issue(ctx, "noa", "console", nil, server.IssueOptions{}); err == nil {
		t.Error("a device of no account")
	}
	device(store.AddToken("et_short", "lea", "old", nil, server.IssueOptions{Lifetime: time.Nanosecond}))
	time.Sleep(time.Millisecond)
	if got := device(store.DeviceOf(ctx, "et_short")); got != nil {
		t.Errorf("an expired one: %+v", got)
	}
	tablet := device(store.AddToken("et_tablet", "ada", "tablet", []string{"library"}, server.IssueOptions{}))
	if tablet.Bound() || !tablet.Expires.IsZero() || tablet.RatingCap != nil {
		t.Errorf("with nothing more: %+v", tablet)
	}
	names := func(user string) (out []string) {
		for _, d := range must[[]server.Device](t)(store.Devices(ctx, user)) {
			out = append(out, d.Name)
		}
		return out
	}
	if all, hers := names(""), names("lea"); !slices.Equal(all, []string{"tablet", "console"}) || !slices.Equal(hers, []string{"console"}) {
		t.Errorf("the live devices: %v, %v", all, hers)
	}
	if err := errors.Join(store.Used(ctx, issued.ID, at), store.Used(ctx, "d_unknown", at)); err != nil {
		t.Fatal(err)
	}
	renamed := *issued
	renamed.Name, renamed.LastUsed = "salon", at
	if got := device(store.UpdateDevice(ctx, issued.ID, "salon", nil)); !reflect.DeepEqual(*got, renamed) {
		t.Errorf("renamed: %+v, not %+v", got, renamed)
	}
	renamed.App = &lantern.ClientApp{Name: "Paper Shelf", Version: "2.2.0"}
	device(store.UpdateDevice(ctx, issued.ID, "", renamed.App))
	if got := device(store.DeviceOf(ctx, token)); !reflect.DeepEqual(*got, renamed) {
		t.Errorf("another version: %+v, not %+v", got, renamed)
	}
	if got := device(store.UpdateDevice(ctx, "d_unknown", "x", nil)); got != nil {
		t.Errorf("an unknown one renamed: %+v", got)
	}
	if !done(store.Revoke(ctx, tablet.ID)) || done(store.Revoke(ctx, tablet.ID)) || device(store.DeviceOf(ctx, "et_tablet")) != nil {
		t.Error("not revoked once")
	}

	// invitations
	invite := func(inv server.Invitation) server.Invitation {
		t.Helper()
		return must[server.Invitation](t)(store.CreateInvitation(ctx, inv))
	}
	later := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	two := invite(server.Invitation{User: "lea", Scopes: []string{"library"}, Expires: later, Devices: 2, Used: 1, RatingCap: &lantern.RatingCap{Age: ptr(int64(10))},
		Note: "for Noor"})
	invite(server.Invitation{User: "lea", Expires: time.Now().Add(-time.Hour), Devices: 1})
	if _, err := store.CreateInvitation(ctx, server.Invitation{User: "noa", Expires: later, Devices: 1}); err == nil {
		t.Error("an invitation to no account")
	}
	if len(two.Code) != 19 || !strings.HasPrefix(two.ID, "i_") || two.Used != 0 || two.Created.IsZero() {
		t.Errorf("made: %+v", two)
	}
	if all := must[[]server.Invitation](t)(store.Invitations(ctx)); len(all) != 1 || !reflect.DeepEqual(all[0], two) {
		t.Errorf("%+v, not %+v", all, two)
	}
	redeem := func(code string) *server.Invitation {
		t.Helper()
		return must[*server.Invitation](t)(store.Redeem(ctx, code))
	}
	if got := redeem(strings.ToLower(strings.ReplaceAll(two.Code, "-", " "))); got == nil || got.ID != two.ID || got.Used != 1 {
		t.Errorf("as typed: %+v", got)
	}
	var won atomic.Int32 // the last place, for several at once
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got, err := store.Redeem(ctx, two.Code); err != nil {
				t.Error(err)
			} else if got != nil {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || redeem("AAAA") != nil || len(must[[]server.Invitation](t)(store.Invitations(ctx))) != 0 {
		t.Errorf("%d devices got the last place", won.Load())
	}
	third := invite(server.Invitation{User: "lea", Expires: later, Devices: 1})
	if !done(store.RevokeInvitation(ctx, third.ID)) || done(store.RevokeInvitation(ctx, third.ID)) || redeem(third.Code) != nil {
		t.Error("not revoked once")
	}

	// the key of a suspended device, held after it signs out until released (L-5.11-11)
	held, other := []byte(strings.Repeat("h", 32)), []byte(strings.Repeat("x", 32))
	suspended := func(key []byte) bool { return done(store.KeySuspended(ctx, key)) }
	_, console, err := store.Issue(ctx, "lea", "console", []string{"library"}, server.IssueOptions{Key: held, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if suspended(held) || !done(store.SetSuspended(ctx, console.ID, true)) || done(store.SetSuspended(ctx, "d_unknown", true)) {
		t.Error("not suspended once")
	}
	if !suspended(held) || suspended(other) {
		t.Error("a suspended device's key")
	}
	holds := func() []server.Hold { return must[[]server.Hold](t)(store.Holds(ctx)) }
	if err := errors.Join(store.Hold(ctx, server.Device{ID: "d_bearer", User: "lea", Name: "no key"}), store.Hold(ctx, *console)); err != nil {
		t.Fatal(err)
	}
	if !done(store.Revoke(ctx, console.ID)) || !suspended(held) {
		t.Error("not held once signed out")
	}
	if got := holds(); len(got) != 1 || got[0].ID != console.ID || got[0].User != "lea" || got[0].Name != "console" ||
		!slices.Equal(got[0].Key, held) || got[0].Created.IsZero() {
		t.Errorf("holds: %+v", got)
	}
	if !done(store.ReleaseHold(ctx, console.ID)) || done(store.ReleaseHold(ctx, console.ID)) || suspended(held) || len(holds()) != 0 {
		t.Error("not released once")
	}
	if err := store.Hold(ctx, *console); err != nil { // its account's deletion takes it
		t.Fatal(err)
	}

	suspensions(t, store)

	// an account deleted takes its devices and invitations with it, and one made again has none of them
	fourth := invite(server.Invitation{User: "lea", Expires: later, Devices: 1})
	if !done(store.DeleteUser(ctx, "lea")) || done(store.DeleteUser(ctx, "lea")) {
		t.Error("not deleted once")
	}
	if err := store.CreateUser(ctx, server.User{Name: "lea"}); err != nil {
		t.Fatal(err)
	}
	if len(names("")) != 0 || device(store.DeviceOf(ctx, token)) != nil || redeem(fourth.Code) != nil {
		t.Error("an account made again finds what was the former's")
	}
	if len(holds()) != 0 || suspended(held) {
		t.Error("a deleted account's holds")
	}
}

// suspensions is for a store that keeps why an access is suspended (SPEC.md § 5.11); one without is left alone.
func suspensions(t *testing.T, store AccountStore) {
	t.Helper()
	keeper, ok := store.(interface {
		server.SuspensionKeeper
		SuspendDevice(ctx context.Context, deviceID string, suspension *server.Suspension) (bool, error)
	})
	if !ok {
		return
	}
	ctx, done := context.Background(), must[bool](t)
	why := &server.Suspension{Reason: "Back soon.", Language: "en", Until: time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC), NoMessages: true}
	if err := store.CreateUser(ctx, server.User{Name: "noa", Scopes: []string{"library"}}); err != nil {
		t.Fatal(err)
	}
	key := []byte(strings.Repeat("s", 32))
	_, console, err := store.Issue(ctx, "noa", "console", []string{"library"}, server.IssueOptions{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	user := func() *server.Suspension {
		t.Helper()
		return must[*server.User](t)(store.User(ctx, "noa")).Suspension
	}
	device := func() server.Device {
		t.Helper()
		return must[[]server.Device](t)(store.Devices(ctx, "noa"))[0]
	}
	change := func(state string, scopes []string) {
		t.Helper()
		must[*server.User](t)(store.UpdateUser(ctx, "noa", state, scopes))
	}
	if !done(keeper.SetSuspension(ctx, "noa", why)) || user() != nil { // an active account keeps none
		t.Error("an active account's", user())
	}
	change("frozen", nil)
	if !done(keeper.SetSuspension(ctx, "noa", why)) || !reflect.DeepEqual(user(), why) || done(keeper.SetSuspension(ctx, "nobody", why)) {
		t.Errorf("kept: %+v", user())
	}
	if change("", []string{"library"}); !reflect.DeepEqual(user(), why) { // not named: left as it is
		t.Errorf("left: %+v", user())
	}
	if change("frozen", nil); user() != nil {
		t.Errorf("replaced: %+v", user())
	}
	done(keeper.SetSuspension(ctx, "noa", why))
	if change("active", nil); user() != nil { // its reason erased (L-5.11-13)
		t.Errorf("lifted: %+v", user())
	}
	if !done(keeper.SuspendDevice(ctx, console.ID, why)) || done(keeper.SuspendDevice(ctx, "d_unknown", why)) {
		t.Error("not suspended once")
	}
	must[*server.Device](t)(store.UpdateDevice(ctx, console.ID, "salon", nil))
	if d := device(); !d.Suspended || !reflect.DeepEqual(d.Suspension, why) {
		t.Errorf("the device's: %+v", d)
	}
	if done(store.SetSuspended(ctx, console.ID, true)); device().Suspension != nil {
		t.Error("suspended again with nothing")
	}
	done(keeper.SuspendDevice(ctx, console.ID, why))
	if done(store.SetSuspended(ctx, console.ID, false)); device().Suspended || device().Suspension != nil {
		t.Errorf("lifted: %+v", device())
	}
	// a key held until its suspension ends (L-5.11-11)
	over := &server.Suspension{Until: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		why  *server.Suspension
		held bool
	}{{why, true}, {over, false}} {
		done(keeper.SuspendDevice(ctx, console.ID, c.why))
		if got := done(store.KeySuspended(ctx, key)); got != c.held {
			t.Errorf("paired until %v: %v", c.why.Until, got)
		}
		if err := store.Hold(ctx, device()); err != nil {
			t.Fatal(err)
		}
		holds := must[[]server.Hold](t)(store.Holds(ctx))
		i := slices.IndexFunc(holds, func(h server.Hold) bool { return h.ID == console.ID })
		if i < 0 || !holds[i].Until.Equal(c.why.Until) {
			t.Errorf("held until: %+v", holds)
		}
		done(store.SetSuspended(ctx, console.ID, false))
		if got := done(store.KeySuspended(ctx, key)); got != c.held {
			t.Errorf("held until %v: %v", c.why.Until, got)
		}
		done(store.ReleaseHold(ctx, console.ID))
	}
	done(store.DeleteUser(ctx, "noa"))
}

// Requests is what a RequestStore does, whatever keeps it; store is empty.
func Requests(t *testing.T, store server.RequestStore) {
	t.Helper()
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	ids := func(user string) string {
		t.Helper()
		out := ""
		for _, r := range must[[]server.StoredRequest](t)(store.Requests(ctx, user)) {
			out += r.ID
		}
		return out
	}
	a := server.StoredRequest{ID: "z", User: "lea", Platform: "switch", TitleID: "0100AB1200010000", Name: "Lumen", Status: "open", Created: at}
	b, c := a, a
	b.ID, b.User, c.ID, c.Name = "y", "noa", "x", ""
	for _, r := range []server.StoredRequest{a, b, c} {
		if err := store.Add(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if ids("") != "zyx" || ids("lea") != "zx" || ids("ada") != "" {
		t.Errorf("the oldest first: %s, %s, %s", ids(""), ids("lea"), ids("ada"))
	}
	one := must[*server.StoredRequest](t)
	a.Status, a.Reason, a.Updated = "declined", "Not this year.", at.Add(time.Hour)
	if got := one(store.SetStatus(ctx, "z", a.Status, a.Reason, a.Updated)); got == nil || !reflect.DeepEqual(*got, a) {
		t.Errorf("%+v, not %+v", got, a)
	}
	if got := must[[]server.StoredRequest](t)(store.Requests(ctx, "lea")); !reflect.DeepEqual(got, []server.StoredRequest{a, c}) {
		t.Errorf("%+v", got)
	}
	a.Status, a.Reason = "done", ""
	if got := one(store.SetStatus(ctx, "z", "done", "", a.Updated)); !reflect.DeepEqual(*got, a) {
		t.Errorf("no reason any more: %+v", got)
	}
	if one(store.SetStatus(ctx, "w", "done", "", at)) != nil || one(store.Remove(ctx, "lea", "y")) != nil {
		t.Error("an unknown one, or another account's")
	}
	if got := one(store.Remove(ctx, "lea", "z")); got == nil || !reflect.DeepEqual(*got, a) || ids("") != "yx" {
		t.Errorf("removed: %+v", got)
	}
	if err := store.Forget(ctx, "lea"); err != nil || ids("") != "y" {
		t.Error("forgotten", err)
	}
}

// Sync is what a SyncStore does, whatever keeps it; store is empty, and holds 3 items a collection. L-20.5-1, L-20.5-3,
// L-20.5-4
func Sync(t *testing.T, store server.SyncStore) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	generation := func(user string) string {
		t.Helper()
		g, _, err := store.Overview(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	gen := generation("lea")
	merge := func(ifMatch string, items ...lantern.SyncItem) (int64, []lantern.SyncItem, error) {
		_, rev, out, err := store.Merge(ctx, "lea", "wishes", gen, items, server.SyncMergeOptions{IfMatch: ifMatch, Now: now, Skew: 300})
		return rev, out, err
	}
	refused := func(what string, err error, status int) {
		t.Helper()
		var p *server.Problem
		if !errors.As(err, &p) || p.Status != status {
			t.Errorf("%s: %v, not a %d", what, err, status)
		}
	}
	read := func(since *int64) string {
		t.Helper()
		_, _, items, err := store.Read(ctx, "lea", "wishes", since)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, i := range items {
			key := i.Key
			if i.IsDeleted() {
				key = "-" + key
			}
			keys = append(keys, key)
		}
		slices.Sort(keys) // in no order (SPEC.md § 20.3)
		return strings.Join(keys, " ")
	}
	ms := now.UnixMilli()
	a := lantern.SyncValue("a", map[string]any{"note": "Été <1>", "many": []any{"x", nil, true}}, ms-1000)
	if rev, out, err := merge("", a, lantern.SyncValue("b", "one", ms-1000)); err != nil || rev != 2 || *out[0].Rev != 1 || *out[1].Rev != 2 ||
		!reflect.DeepEqual(out[0].Value, a.Value) {
		t.Fatalf("%d %+v %v", rev, out, err)
	}
	if rev, out, err := merge("", a, lantern.SyncValue("b", "older", ms-2000)); err != nil || rev != 2 || out[1].Value != "one" || *out[1].Rev != 2 {
		t.Errorf("the same again, and an older one: %d %+v %v", rev, out, err)
	}
	_, _, items, err := store.Read(ctx, "lea", "wishes", ptr(int64(0)))
	if err != nil || len(items) != 2 || read(ptr(int64(1))) != "b" {
		t.Errorf("read: %+v %v", items, err)
	}
	for _, i := range items {
		if i.Key == "a" && (!reflect.DeepEqual(i.Value, a.Value) || i.Updated != a.Updated || i.Deleted != nil) {
			t.Errorf("read again: %+v, not %+v", i, a)
		}
	}
	if rev, _, err := merge(lantern.IfMatch(gen, 2), lantern.SyncDeletion("b", ms)); err != nil || rev != 3 || read(nil) != "a" || read(ptr(int64(2))) != "-b" {
		t.Errorf("deleted: %d %v", rev, err)
	}
	_, _, err = merge(lantern.IfMatch(gen, 2), lantern.SyncDeletion("a", ms))
	refused("an If-Match of before", err, 412)
	_, _, err = merge("", lantern.SyncItem{Key: "a", Updated: "yesterday"})
	refused("a time that is none", err, 400)
	_, _, err = merge("", lantern.SyncValue("c", 1, ms), lantern.SyncValue("d", 1, ms))
	refused("too many", err, 413)
	if read(ptr(int64(0))) != "-b a" {
		t.Errorf("a write refused left something: %s", read(ptr(int64(0))))
	}
	_, _, _, err = store.Read(ctx, "lea", "wishes", ptr(int64(4)))
	refused("a revision never given", err, 400)
	if _, _, items, err := store.Read(ctx, "noa", "installed", nil); err != nil || len(items) != 0 || generation("noa") == gen {
		t.Errorf("another account's: %+v %v", items, err)
	}
	if _, all, err := store.Overview(ctx, "lea"); err != nil || !reflect.DeepEqual(all, map[string]lantern.SyncSummary{"wishes": {Rev: 3, Items: 1}, "installed": {}}) {
		t.Errorf("%+v %v", all, err)
	}

	next, err := store.Erase(ctx, "lea", "installed")
	if err != nil || next == gen || generation("lea") != next || read(nil) != "a" {
		t.Errorf("a collection erased: %s %v", next, err)
	}
	_, _, err = merge("", a)
	refused("the generation of before", err, 409)
	if _, err := store.Erase(ctx, "lea", ""); err != nil || read(ptr(int64(0))) != "" {
		t.Error("every collection erased", err)
	}
	gen = generation("lea")
	if _, err := store.Erase(ctx, "ada", ""); err != nil {
		t.Error("an account with nothing", err)
	}
	if rev, _, err := merge("", a); err != nil || rev != 1 {
		t.Errorf("written again: %d %v", rev, err)
	}
	if err := store.Forget(ctx, "lea"); err != nil || generation("lea") == gen || read(nil) != "" {
		t.Error("forgotten", err)
	}
}

// Saves is what a SaveStore does, whatever keeps it; store is empty.
func Saves(t *testing.T, store server.SaveStore) {
	t.Helper()
	ctx := context.Background()
	saves, upload := must[[]lantern.Save](t), must[*server.UploadSession](t)
	backup := func(id, data string) lantern.Save {
		return lantern.Save{Platform: "switch", TitleID: "0100AB1200010000", SaveID: id, Created: "2026-12-22T19:30:00Z", Size: int64(len(data)),
			SHA256: lantern.SHA256Hex([]byte(data)), Kind: ptr("account"), GameVersionCode: ptr(int64(65536)), Device: ptr("Léa's Switch")}
	}
	archive := func(user, id string) (string, string) {
		t.Helper()
		file, there, err := store.Archive(ctx, user, id)
		if err != nil {
			t.Fatal(err)
		}
		if !there {
			return "", "none"
		}
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		data, err := io.ReadAll(r)
		if err != nil || file.Size != int64(len(data)) || file.SHA256 != lantern.SHA256Hex(data) {
			t.Errorf("%s: %d bytes, %+v, %v", id, len(data), file, err)
		}
		return string(data), file.ContentType
	}
	first, second := backup("s_b", "one"), backup("s_a", "sealed")
	second.Encryption = &lantern.Encryption{Scheme: lantern.SaveScheme, KeyID: "0a1b2c3d4e5f6071"}
	for _, s := range []lantern.Save{first, second} {
		s.Schema = ptr(int64(1))
		if err := store.Keep(ctx, "lea", s, map[string][]byte{"s_b": []byte("one"), "s_a": []byte("sealed")}[s.SaveID]); err != nil {
			t.Fatal(err)
		}
	}
	if got := saves(store.Saves(ctx, "lea")); !reflect.DeepEqual(got, []lantern.Save{first, second}) {
		t.Errorf("the oldest first: %+v", got)
	}
	for id, want := range map[string][2]string{"s_b": {"one", "application/zip"}, "s_a": {"sealed", "application/octet-stream"}, "s_c": {"", "none"}} {
		if data, kind := archive("lea", id); data != want[0] || kind != want[1] {
			t.Errorf("%s: %q, %s", id, data, kind)
		}
	}
	if _, kind := archive("noa", "s_b"); kind != "none" || len(saves(store.Saves(ctx, "noa"))) != 0 {
		t.Error("another account's given")
	}

	lineage(t, store)

	// uploads
	session := server.UploadSession{ID: "u_1", User: "lea", Device: "d_1", Save: backup("s_u", "in two parts"), Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	other := session
	other.ID, other.User = "u_2", "noa"
	for _, s := range []server.UploadSession{session, other} {
		if err := store.OpenUpload(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if got := upload(store.Upload(ctx, "u_1")); got == nil || !reflect.DeepEqual(*got, session) {
		t.Errorf("%+v, not %+v", got, session)
	}
	if upload(store.Upload(ctx, "u_9")) != nil || len(must[[]server.UploadSession](t)(store.Uploads(ctx))) != 2 {
		t.Error("an unknown one, or not both")
	}
	for i, part := range []string{"in two", " parts"} {
		if at := must[int64](t)(store.Append(ctx, "u_1", []byte(part))); at != int64(6*(i+1)) || upload(store.Upload(ctx, "u_1")).Offset != at {
			t.Errorf("after a part: %d", at)
		}
	}
	digest, head, err := store.UploadDigest(ctx, "u_1")
	if err != nil || digest != session.Save.SHA256 || string(head) != "in two parts" {
		t.Errorf("%s %q %v", digest, head, err)
	}
	must[int64](t)(store.Append(ctx, "u_2", []byte("more than 16 bytes of it")))
	if _, head, err := store.UploadDigest(ctx, "u_2"); err != nil || string(head) != "more than 16 byt" {
		t.Errorf("%q %v", head, err)
	}
	third := session.Save
	third.SaveID = "s_c"
	if err := store.KeepUpload(ctx, "u_1", third); err != nil {
		t.Fatal(err)
	}
	if data, _ := archive("lea", "s_c"); data != "in two parts" || upload(store.Upload(ctx, "u_1")) != nil || len(saves(store.Saves(ctx, "lea"))) != 3 {
		t.Errorf("an upload kept: %q", data)
	}
	_, err1 := store.Append(ctx, "u_1", []byte("x"))
	_, _, err2 := store.UploadDigest(ctx, "u_1")
	if err1 == nil || err2 == nil || store.KeepUpload(ctx, "u_1", third) == nil {
		t.Error("an upload that is gone")
	}
	if err := errors.Join(store.Abandon(ctx, "u_2"), store.Abandon(ctx, "u_9")); err != nil || len(must[[]server.UploadSession](t)(store.Uploads(ctx))) != 0 {
		t.Error("abandoned", err)
	}

	done := must[bool](t)
	if done(store.Drop(ctx, "noa", "s_b")) || !done(store.Drop(ctx, "lea", "s_b")) || done(store.Drop(ctx, "lea", "s_b")) {
		t.Error("not dropped once, by its account")
	}
	if _, kind := archive("lea", "s_b"); kind != "none" || len(saves(store.Saves(ctx, "lea"))) != 2 {
		t.Error("the bytes of an erased one")
	}
	if err := errors.Join(store.Keep(ctx, "noa", first, []byte("one")), store.OpenUpload(ctx, session), store.OpenUpload(ctx, other), store.Forget(ctx, "lea")); err != nil {
		t.Fatal(err)
	}
	if left := must[[]server.UploadSession](t)(store.Uploads(ctx)); len(left) != 1 || left[0].ID != "u_2" || len(saves(store.Saves(ctx, "lea"))) != 0 || len(saves(store.Saves(ctx, "noa"))) != 1 {
		t.Errorf("an account forgotten: %+v", left)
	}
}

// lineage is what a LineageSaveStore keeps beside; store has nothing of the account "kim", and keeps nothing of it after.
func lineage(t *testing.T, store server.SaveStore) {
	t.Helper()
	l, ok := store.(server.LineageSaveStore)
	if !ok {
		return
	}
	ctx := context.Background()
	sealed := "c2VhbGVk"
	save := func(id string, parents []string, sealed *string) lantern.Save {
		return lantern.Save{Platform: "switch", TitleID: "0100AB1200010000", SaveID: id, Created: "2026-12-22T19:30:00Z", Size: 1,
			SHA256: lantern.SHA256Hex([]byte("x")), Parents: parents, Sealed: sealed}
	}
	want := []lantern.Save{save("s_p", []string{}, nil), save("s_q", []string{"s_p"}, &sealed), save("s_r", nil, nil)}
	for _, s := range want {
		if err := l.Keep(ctx, "kim", s, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(l.KeepSender(ctx, "kim", "s_p", "d_1"), l.KeepSender(ctx, "kim", "s_q", "d_2")); err != nil {
		t.Fatal(err)
	}
	if got := must[[]lantern.Save](t)(l.Saves(ctx, "kim")); !reflect.DeepEqual(got, want) {
		t.Errorf("parents and sealed, absent and empty apart: %+v", got)
	}
	if got := must[map[string]string](t)(l.Senders(ctx, "kim")); !reflect.DeepEqual(got, map[string]string{"s_p": "d_1", "s_q": "d_2"}) {
		t.Errorf("senders: %v", got)
	}
	if err := l.Forget(ctx, "kim"); err != nil {
		t.Fatal(err)
	}
}
