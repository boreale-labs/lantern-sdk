// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/schema"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// What a server signs for when it is away, and takes back (SPEC.md § 27). Its holders: holder_test.go; its clients: package
// client.

const (
	offlinePath = demo.Base + "/v1/offline"
	aPeer       = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
	aDay        = 86400
)

var (
	aCertificate = strings.Repeat("77ab01c4", 8)
	zero         = strings.Repeat("0", 64)
)

func TestMemoryOfflineStoreContract(t *testing.T) {
	storetest.Offline(t, func(*testing.T) server.OfflineStore { return server.NewMemoryOfflineStore() })
}

// lacking is a library that lost a file.
type lacking struct {
	*server.MemoryLibrary
	lost string
}

func (l *lacking) Apps(ctx context.Context) ([]lantern.App, error) {
	apps, err := l.MemoryLibrary.Apps(ctx)
	return slices.DeleteFunc(slices.Clone(apps), func(a lantern.App) bool { return a.SHA256 == l.lost }), err
}

// pairedAccounts calls during, once, after it read the devices.
type pairedAccounts struct {
	*server.MemoryAccounts
	during func()
	cap    *lantern.RatingCap // of lea's account
}

func (p *pairedAccounts) User(ctx context.Context, name string) (*server.User, error) {
	user, err := p.MemoryAccounts.User(ctx, name)
	if user != nil && name == "lea" {
		user.RatingCap = p.cap
	}
	return user, err
}

func (p *pairedAccounts) Devices(ctx context.Context, user string) ([]server.Device, error) {
	found, err := p.MemoryAccounts.Devices(ctx, user)
	if during := p.during; during != nil {
		p.during = nil
		during()
	}
	return found, err
}

type pairedDevice struct {
	token, id string
	key       *lantern.SigningKey
}

// permitted is a server that signs permits: lea with a console and a child's one, noor with one, all bound to a key.
type permitted struct {
	t        *testing.T
	clock    *movable
	lib      *lacking
	accounts *pairedAccounts
	s        *server.Server
	devices  map[string]pairedDevice
	remote   string
}

func permittedBy(t *testing.T, change func(*server.Options)) *permitted {
	t.Helper()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"library", "cheats"}
	k := &permitted{t: t, clock: newMovable(), lib: &lacking{MemoryLibrary: lib}, devices: map[string]pairedDevice{}, remote: "192.0.2.7",
		accounts: &pairedAccounts{MemoryAccounts: server.NewMemoryAccounts(server.User{Name: "lea", Scopes: scopes}, server.User{Name: "noor", Scopes: scopes})}}
	opts := server.Options{UID: demo.UID, Name: "Test shelf", Base: demo.Base, Accounts: k.accounts, GrantKey: demo.GrantKey(), Now: k.clock.now, Scheme: "https",
		Offline: server.NewMemoryOfflineStore(), OfflineSettings: server.OfflineSettings{Peers: true}}
	if change != nil {
		change(&opts)
	}
	if k.s, err = server.New(k.lib, opts); err != nil {
		t.Fatal(err)
	}
	k.pair("lea", "salon", true)
	k.pair("lea", "kid", true, func(o *server.IssueOptions) { o.RatingCap = &lantern.RatingCap{Age: ptr(int64(3))} })
	k.pair("noor", "attic", true)
	return k
}

func (k *permitted) pair(user, device string, bound bool, more ...func(*server.IssueOptions)) {
	k.t.Helper()
	k.pairWith(user, device, bound, []string{"library"}, more...)
}

func (k *permitted) pairWith(user, device string, bound bool, scopes []string, more ...func(*server.IssueOptions)) {
	k.t.Helper()
	var opts server.IssueOptions
	var key *lantern.SigningKey
	if bound {
		var err error
		if key, err = lantern.GenerateSigningKey(); err != nil {
			k.t.Fatal(err)
		}
		opts.Key = key.Public()
	}
	for _, change := range more {
		change(&opts)
	}
	token, made, err := k.accounts.Issue(k.t.Context(), user, device, scopes, opts)
	if err != nil {
		k.t.Fatal(err)
	}
	k.devices[device] = pairedDevice{token, made.ID, key}
}

type offlineAnswer struct {
	status int
	header http.Header
	raw    []byte
	doc    map[string]any
}

func (k *permitted) call(device, method, path string, body any) offlineAnswer {
	k.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			k.t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Host, r.RemoteAddr = "shelf.example.org", k.remote+":4000"
	if raw != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if who, ok := k.devices[device]; ok {
		r.Header.Set("Authorization", "Bearer "+who.token)
		if who.key != nil {
			if err := lantern.SignRequest(who.key, method, "https://shelf.example.org"+path, r.Header, raw, lantern.SignOptions{Created: k.clock.now().Unix()}); err != nil {
				k.t.Fatal(err)
			}
		}
	}
	w := httptest.NewRecorder()
	k.s.ServeHTTP(w, r)
	out := offlineAnswer{status: w.Code, header: w.Header(), raw: w.Body.Bytes()}
	if len(out.raw) > 0 {
		if err := json.Unmarshal(out.raw, &out.doc); err != nil {
			k.t.Fatalf("%s: %v", out.raw, err)
		}
	}
	return out
}

func (k *permitted) valid(name string, answer offlineAnswer) {
	k.t.Helper()
	doc, err := lantern.LoadJSON(answer.raw, lantern.LoadOptions{Where: name})
	if err != nil {
		k.t.Fatal(err)
	}
	if problems, err := schema.Validate(name, doc); err != nil || len(problems) > 0 {
		k.t.Errorf("%s: %v %v", name, problems, err)
	}
}

func (k *permitted) grantKey() []byte { return demo.GrantKey().Public().(ed25519.PublicKey) }

// permit is what a new permit states, and its list, checked as a client does.
func (k *permitted) permit(device, query string) (*lantern.PermitPayload, []string) {
	k.t.Helper()
	r := k.call(device, "GET", offlinePath+query, nil)
	if r.status != 200 || r.header.Get("Cache-Control") != "no-store" { // L-27.1-6
		k.t.Fatalf("%d %v %s", r.status, r.header, r.raw)
	}
	k.valid("offline", r)
	var permit lantern.Offline
	if err := json.Unmarshal(r.raw, &permit); err != nil {
		k.t.Fatal(err)
	}
	listed := k.call(device, "GET", permit.Files.URL+query, nil)
	if listed.status != 200 || listed.header.Get("Cache-Control") != "private, max-age=31536000, immutable" {
		k.t.Fatalf("%d %v %s", listed.status, listed.header, listed.raw)
	}
	k.valid("offline-files", listed)
	var files lantern.OfflineFiles
	if err := json.Unmarshal(listed.raw, &files); err != nil {
		k.t.Fatal(err)
	}
	if err := lantern.CheckPermit(permit.Permit, files.Files, lantern.PermitTerms{UID: demo.UID, Key: k.grantKey(), DeviceKey: k.devices[device].key.Public(),
		Lifetime: k.s.OfflineSettings().Lifetime, Now: k.clock.now().Unix()}); err != nil {
		k.t.Fatal(err)
	}
	return lantern.ReadPermit(permit.Permit, demo.UID, k.grantKey()), files.Files
}

func (k *permitted) withdrawn() *lantern.Withdrawn {
	k.t.Helper()
	r := k.call("attic", "GET", offlinePath+"/withdrawn", nil)
	k.valid("offline-withdrawn", r)
	found := lantern.ReadWithdrawn(r.raw, demo.UID, k.grantKey())
	if found == nil {
		k.t.Fatalf("not signed: %d %s", r.status, r.raw)
	}
	return found
}

func (k *permitted) is(got, want any) {
	k.t.Helper()
	if !reflect.DeepEqual(got, want) {
		k.t.Errorf("%v, not %v", got, want)
	}
}

func (k *permitted) features(device string) (any, any) {
	doc := k.call(device, "GET", "/.well-known/lantern", nil).doc
	return doc["features"].(map[string]any)["offline"], doc["offline"]
}

// L-27-1, L-27.1-2
func TestOfflineWhoHasAPermit(t *testing.T) {
	k := permittedBy(t, nil)
	k.pair("lea", "phone", false)
	k.pairWith("lea", "codes", true, []string{"cheats"})
	said := k.call("salon", "GET", "/.well-known/lantern", nil)
	k.valid("handshake", said)
	hello := said.doc
	k.is(hello["features"].(map[string]any)["offline"], 1.0)
	k.is(hello["offline"], map[string]any{"lifetime": 7.0 * aDay, "peers": true})
	for _, who := range []string{"phone", "codes"} {
		feature, doc := k.features(who)
		k.is(feature, 0.0)
		k.is(doc, nil)
		for _, path := range []string{offlinePath, offlinePath + "/withdrawn"} {
			k.is(k.call(who, "GET", path, nil).doc["code"], "forbidden")
		}
	}
	k.is(k.call("", "GET", offlinePath, nil).doc["code"], "unauthorized")
	if err := k.s.SetOffline(server.OfflineSettings{Off: true}); err != nil {
		t.Fatal(err)
	}
	feature, _ := k.features("salon")
	k.is(feature, 0.0)
	k.is(k.call("salon", "GET", offlinePath, nil).status, 404)
	if k.s.SetOffline(server.OfflineSettings{Lifetime: 60}) == nil {
		t.Error("a lifetime of a minute")
	}
	accounts := server.NewMemoryAccounts()
	for name, opts := range map[string]server.Options{
		"no accounts":  {GrantKey: demo.GrantKey(), Offline: server.NewMemoryOfflineStore()},
		"no grant key": {Accounts: accounts, Offline: server.NewMemoryOfflineStore()},
		"no store":     {Accounts: accounts, OfflineSettings: server.OfflineSettings{Peers: true}},
		"too long":     {Accounts: accounts, GrantKey: demo.GrantKey(), Offline: server.NewMemoryOfflineStore(), OfflineSettings: server.OfflineSettings{Lifetime: 31 * aDay}},
	} {
		opts.UID, opts.Name = demo.UID, "Test shelf"
		if _, err := server.New(k.lib, opts); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1
func TestOfflineOnlyWhatTheDeviceMayRead(t *testing.T) {
	k := permittedBy(t, nil)
	whole, all := k.permit("salon", "")
	capped, some := k.permit("kid", "")
	if len(some) >= len(all) || slices.ContainsFunc(some, func(f string) bool { return !slices.Contains(all, f) }) {
		t.Errorf("%d of %d", len(some), len(all))
	}
	for _, sha := range all {
		want := 404
		if slices.Contains(some, sha) {
			want = 200
		}
		k.is(k.call("kid", "GET", demo.Base+"/v1/grants/sha256/"+sha, nil).status, want)
	}
	if _, switches := k.permit("salon", "?platform=switch"); len(switches) >= len(all) {
		t.Error("the platform changes nothing")
	}
	k.is(k.call("kid", "GET", offlinePath+"/files/"+whole.Root, nil).status, 404)
	for _, root := range []string{zero, "x"} {
		k.is(k.call("salon", "GET", offlinePath+"/files/"+root, nil).status, 404)
	}
	other, _ := k.permit("attic", "")
	if whole.Account != capped.Account || whole.Account == other.Account || strings.Contains(whole.Account, "lea") {
		t.Errorf("accounts: %s %s %s", whole.Account, capped.Account, other.Account)
	}
	k.is(whole.Exp-whole.Iat, int64(7*aDay))
}

// L-27.3-1, L-27.3-2, L-27.3-4
func TestOfflineADeviceRevoked(t *testing.T) {
	k := permittedBy(t, nil)
	first, _ := k.permit("salon", "")
	kid, _ := k.permit("kid", "")
	before := k.withdrawn()
	k.is(len(before.Keys)+len(before.Files), 0)
	if _, err := k.accounts.Revoke(t.Context(), k.devices["salon"].id); err != nil {
		t.Fatal(err)
	}
	now := k.withdrawn()
	k.is(now.Keys, map[string]int64{k.devices["salon"].key.KeyID(): k.clock.now().Unix()})
	if len(now.Files) != 0 || now.Iat <= before.Iat || !now.Ends(first, zero) || now.Ends(kid, zero) {
		t.Errorf("%+v", now)
	}
	k.is(k.withdrawn(), now)
	k.clock.pass(29 * aDay * time.Second)
	k.is(len(k.withdrawn().Keys), 1)
	k.clock.pass(2 * aDay * time.Second)
	k.is(len(k.withdrawn().Keys), 0)
}

// L-27.3-1, L-27.3-3
func TestOfflineARightTakenFromAnAccount(t *testing.T) {
	for how, take := range map[string]func(k *permitted) error{
		"frozen": func(k *permitted) error {
			_, err := k.accounts.UpdateUser(k.t.Context(), "lea", "frozen", nil)
			return err
		},
		"deleted": func(k *permitted) error {
			if p := k.s.DeleteAccount(httptest.NewRequest("DELETE", "/", nil), "lea"); p != nil {
				return p
			}
			return nil
		},
		"scope": func(k *permitted) error {
			_, err := k.accounts.UpdateUser(k.t.Context(), "lea", "", []string{"cheats"})
			return err
		},
		"cap": func(k *permitted) error {
			k.accounts.cap = &lantern.RatingCap{Age: ptr(int64(3))}
			return nil
		},
	} {
		t.Run(how, func(t *testing.T) {
			k := permittedBy(t, nil)
			first, _ := k.permit("salon", "")
			attic, _ := k.permit("attic", "")
			if err := take(k); err != nil {
				t.Fatal(err)
			}
			found := k.withdrawn()
			if !found.Ends(first, zero) || found.Ends(attic, zero) {
				t.Errorf("%+v", found)
			}
			switch how {
			case "cap":
				if again, _ := k.permit("salon", ""); found.Ends(again, zero) || again.Count >= first.Count {
					t.Errorf("%+v", again)
				}
			case "deleted":
				if err := k.accounts.AddUser(server.User{Name: "lea", Scopes: []string{"library"}}); err != nil {
					t.Fatal(err)
				}
				k.pair("lea", "new", true)
				if again, _ := k.permit("new", ""); again.Account == first.Account {
					t.Error("another account of the same name has the same value")
				}
			}
		})
	}
}

// L-27.3-1, L-27.3-2, L-27.3-3
func TestOfflineAFileThatLeavesAndComesBack(t *testing.T) {
	var away func() ([]string, error)
	k := permittedBy(t, func(o *server.Options) {
		o.OfflineAway = func(context.Context) ([]string, error) { return away() }
	})
	away = func() ([]string, error) { return nil, nil }
	first, files := k.permit("salon", "")
	apps, err := k.lib.Apps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	gone := apps[0].SHA256
	k.lib.lost = gone
	away = func() ([]string, error) { return []string{gone}, nil }
	k.is(len(k.withdrawn().Files), 0) // its disk was unplugged: nothing is withdrawn for that
	away = func() ([]string, error) { return nil, server.Unavailable("The library is being read.", 30) }
	unknown := k.call("salon", "GET", offlinePath, nil)
	k.is([]any{unknown.status, unknown.header.Get("Retry-After")}, []any{503, "30"})
	away = func() ([]string, error) { return nil, nil }
	found := k.withdrawn()
	k.is(found.Files, map[string]int64{gone: k.clock.now().Unix()})
	k.is(len(found.Keys), 0)
	kept := files[slices.IndexFunc(files, func(f string) bool { return f != gone })]
	if !found.Ends(first, gone) || found.Ends(first, kept) {
		t.Errorf("%+v", found)
	}
	k.lib.lost = ""
	later, _ := k.permit("salon", "")
	k.is(later.Root, first.Root)
	if k.withdrawn().Ends(later, gone) {
		t.Error("the new permit is ended too")
	}
}

// L-27.3-2
func TestOfflineWhatWasSignedOutlivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offline.db")
	var store *sqlitestore.Offline
	k := permittedBy(t, func(o *server.Options) {
		var err error
		if store, err = sqlitestore.OpenOffline(path); err != nil {
			t.Fatal(err)
		}
		o.Offline = store
	})
	restart := func() {
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		var err error
		if store, err = sqlitestore.OpenOffline(path); err != nil {
			t.Fatal(err)
		}
		if k.s, err = server.New(k.lib, server.Options{UID: demo.UID, Name: "Test shelf", Base: demo.Base, Accounts: k.accounts, GrantKey: demo.GrantKey(),
			Now: k.clock.now, Scheme: "https", Offline: store}); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := k.permit("salon", "")
	if _, err := k.accounts.Revoke(t.Context(), k.devices["salon"].id); err != nil {
		t.Fatal(err)
	}
	restart()
	found := k.withdrawn()
	k.is(found.Ends(first, zero), true)
	restart()
	k.is(k.withdrawn(), found)
	_ = store.Close()
}

// A shorter lifetime forgets no permit (L-27.3-1), and a device keeps one for each platform.
func TestOfflinePermitsFollowed(t *testing.T) {
	store := server.NewMemoryOfflineStore()
	k := permittedBy(t, func(o *server.Options) { o.Offline, o.OfflineSettings.Lifetime = store, 30*aDay })
	long, _ := k.permit("salon", "")
	if err := k.s.SetOffline(server.OfflineSettings{Lifetime: 3600}); err != nil {
		t.Fatal(err)
	}
	if short, _ := k.permit("salon", ""); short.Exp >= long.Exp {
		t.Error("not shorter")
	}
	var kept []server.StoredPermit
	if err := store.Changing(t.Context(), func(state server.OfflineState) error { kept = state.Permits(); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0].Exp != long.Exp {
		t.Errorf("%+v", kept)
	}
	var roots []string
	for _, platform := range []string{"switch", "3ds"} {
		p, _ := k.permit("salon", "?platform="+platform)
		roots = append(roots, p.Root)
	}
	if roots[0] == roots[1] {
		t.Error("one list for both platforms")
	}
	for _, root := range roots {
		k.is(k.call("salon", "GET", offlinePath+"/files/"+root, nil).status, 200)
	}
}

// A device paired while another asks keeps its permit: the list just read does not have it.
func TestOfflineADevicePairedMeanwhile(t *testing.T) {
	k := permittedBy(t, nil)
	k.permit("salon", "")
	var during *lantern.PermitPayload
	k.accounts.during = func() {
		k.pair("noor", "new", true)
		during, _ = k.permit("new", "")
	}
	for range 2 {
		if found := k.withdrawn(); during == nil || found.Ends(during, zero) {
			t.Errorf("%+v %+v", during, found)
		}
	}
}

// L-27.5-1, L-27.5-2, L-27.5-3, L-27.5-4
func TestOfflineAConsoleAsksForItsCard(t *testing.T) {
	k := permittedBy(t, nil)
	path := offlinePath + "/card"
	body := map[string]any{"schema": 1, "peer": aPeer, "spki": aCertificate}
	for range 2 {
		r := k.call("salon", "PUT", path, body)
		k.valid("offline-card", r)
		k.is(r.header.Get("Cache-Control"), "no-store")
		card, _ := r.doc["card"].(string)
		now := k.clock.now().Unix()
		k.is(lantern.VouchedFor(card, demo.UID, k.grantKey(), aPeer, aCertificate, now), true)
		k.is(lantern.VouchedFor(card, demo.UID, k.grantKey(), aPeer, aCertificate, now+8*aDay), false)
	}
	stolen := k.call("attic", "PUT", path, body)
	if stolen.status != 409 || bytes.Contains(stolen.raw, []byte("lea")) || bytes.Contains(stolen.raw, []byte("salon")) {
		t.Errorf("%d %s", stolen.status, stolen.raw)
	}
	for _, wrong := range []map[string]any{{"peer": "me"}, {"spki": "77AB"}, {"spki": strings.ToUpper(aCertificate)}, {"peer": nil}} {
		sent := map[string]any{"schema": 1, "peer": aPeer, "spki": aCertificate}
		for name, value := range wrong {
			sent[name] = value
		}
		k.is(k.call("salon", "PUT", path, sent).status, 400)
	}
	for _, who := range []string{"attic", "salon", "salon"} { // the first drops nothing of another's
		k.is(k.call(who, "DELETE", path, nil).status, 204)
	}
	k.is(k.call("attic", "PUT", path, body).status, 200)
	if err := k.s.SetOffline(server.OfflineSettings{}); err != nil {
		t.Fatal(err)
	}
	k.is(k.call("attic", "PUT", path, body).status, 403)
}

// L-27.1-5, L-19.7-4
func TestOfflineTheMirrorsNamed(t *testing.T) {
	var asked []server.OfflineQuery
	var fails error
	nope := "nope"
	k := permittedBy(t, func(o *server.Options) {
		o.OfflineMirrors = func(_ context.Context, q server.OfflineQuery) ([]lantern.OfflineMirror, error) {
			asked = append(asked, q)
			return []lantern.OfflineMirror{{URL: "http://192.0.2.4/lantern"}, {URL: "https://north.example.org/lantern", SPKI: &aCertificate},
				{URL: "https://south.example.org/lantern", SPKI: &nope}, {URL: "https://192.168.1.9/lantern"}}, fails
		}
	})
	north := map[string]any{"url": "https://north.example.org/lantern", "spki": aCertificate}
	k.is(k.call("salon", "GET", offlinePath+"?platform=switch", nil).doc["mirrors"], []any{north})
	k.is(asked[0], server.OfflineQuery{Platform: "switch", Address: "192.0.2.7", Account: "lea", DeviceID: k.devices["salon"].id})
	k.remote = "192.168.1.20"
	k.is(k.call("salon", "GET", offlinePath, nil).doc["mirrors"], []any{north, map[string]any{"url": "https://192.168.1.9/lantern"}})
	fails = errors.New("no list today")
	doc := k.call("salon", "GET", offlinePath, nil).doc
	if _, named := doc["mirrors"]; named || doc["permit"] == nil {
		t.Errorf("%v", doc)
	}
}
