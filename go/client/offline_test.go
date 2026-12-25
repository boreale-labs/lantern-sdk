// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A file while its server is away (SPEC.md § 27.4 to § 27.6): the client against peers over TLS that hold permits, and
// against holders that steal, lie, redirect or stop.

const (
	online     = ""
	unplugged  = "unplugged"
	anotherUID = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23"
)

type owner struct {
	token string
	key   *lantern.SigningKey
	id    string
}

// cutShelf is a server whose line a test cuts, and what a client keeps of it.
type cutShelf struct {
	t        *testing.T
	s        *server.Server
	accounts *server.MemoryAccounts
	url      string // over the line that is cut
	straight string // never cut
	owners   map[string]owner
	peer     *demo.Peer // its files
	app      *lantern.App
	plain    *lantern.App // the same, without a chunk index
	kept     *lantern.KeptPermit

	mu    sync.Mutex
	said  string // online, unplugged, or "<status> <code>"
	asked []string
}

func (k *cutShelf) say(said string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.said = said
}

func (k *cutShelf) paths(part string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, p := range k.asked {
		if strings.Contains(p, part) {
			n++
		}
	}
	return n
}

func (k *cutShelf) cut(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	k.asked = append(k.asked, r.URL.Path)
	said := k.said
	k.mu.Unlock()
	switch said {
	case online:
		k.s.ServeHTTP(w, r)
	case unplugged:
		panic(http.ErrAbortHandler)
	default:
		var status int
		var code string
		_, _ = fmt.Sscan(said, &status, &code)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"schema":1,"type":"about:blank","title":"x","status":%d,"code":%q}`, status, code)
	}
}

func newCutShelf(t *testing.T, change ...func(*server.Options)) *cutShelf {
	t.Helper()
	lib, err := demo.LibraryWith("", server.WithChunks(64<<10))
	if err != nil {
		t.Fatal(err)
	}
	large, err := lib.AddAppBytes(lantern.App{ID: "a_offline-large", Platform: "switch", TitleID: "0100BB9900050000", AppID: "0100BB9900050000", Type: "base", Format: "nsp"},
		demo.Blob("offline", 600_000))
	if err != nil {
		t.Fatal(err)
	}
	k := &cutShelf{t: t, owners: map[string]owner{}, accounts: server.NewMemoryAccounts(
		server.User{Name: "lea", Scopes: []string{"library"}}, server.User{Name: "noor", Scopes: []string{"library"}})}
	opts := server.Options{UID: demo.UID, Name: "Test shelf", Base: demo.Base, Accounts: k.accounts, GrantKey: demo.GrantKey(),
		Offline: server.NewMemoryOfflineStore(), OfflineSettings: server.OfflineSettings{Peers: true}}
	for _, c := range change {
		c(&opts)
	}
	if k.s, err = server.New(lib, opts); err != nil {
		t.Fatal(err)
	}
	k.url, k.straight = httptestServer(t, http.HandlerFunc(k.cut)), httptestServer(t, k.s)
	k.pair("lea", "salon")
	k.pair("noor", "attic")
	if k.peer, err = demo.NewPeer(lib); err != nil {
		t.Fatal(err)
	}
	if k.kept, err = k.client("salon").Permit(t.Context(), nil, ""); err != nil || k.kept == nil {
		t.Fatalf("%v, %v", k.kept, err)
	}
	for a, err := range k.client("salon").Apps(t.Context(), client.ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		if a.ID == large.ID {
			k.app = a
		}
	}
	if k.app == nil || k.app.Chunks == nil {
		t.Fatalf("%+v", k.app)
	}
	plain := *k.app
	plain.Chunks, k.plain = nil, &plain
	return k
}

func (k *cutShelf) pair(user, device string) {
	k.t.Helper()
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		k.t.Fatal(err)
	}
	token, made, err := k.accounts.Issue(k.t.Context(), user, device, []string{"library"}, server.IssueOptions{Key: key.Public()})
	if err != nil {
		k.t.Fatal(err)
	}
	k.owners[device] = owner{token, key, made.ID}
}

func (k *cutShelf) clientAt(address, device string, opts client.Options) *client.Client {
	k.t.Helper()
	opts.Token, opts.Key = k.owners[device].token, k.owners[device].key
	c, err := client.New(address, opts)
	if err != nil {
		k.t.Fatal(err)
	}
	return c
}

func (k *cutShelf) client(device string) *client.Client {
	k.t.Helper()
	return k.clientAt(k.url, device, client.Options{})
}

func grantPublic() []byte { return demo.GrantKey().Public().(ed25519.PublicKey) }

// certificate is a new one for 127.0.0.1, and its fingerprint.
func certificate(t *testing.T) (*tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	form := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, form, form, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, lantern.NewSha256(leaf.RawSubjectPublicKeyInfo).Hex()
}

func overTLS(t *testing.T, cert *tls.Certificate, h http.Handler) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv.URL + demo.Base
}

// near is a holder over TLS that has the server's files, and what it was asked.
type near struct {
	peer   *demo.Peer
	cert   *tls.Certificate
	mirror lantern.OfflineMirror
	found  lantern.Peer

	mu    sync.Mutex
	asked []*http.Request
}

func (n *near) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	n.asked = append(n.asked, r)
	n.mu.Unlock()
	n.peer.ServeHTTP(w, r)
}

func (n *near) requests() []*http.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.asked)
}

func (k *cutShelf) holder(change ...func(*server.HolderOptions, *demo.Peer)) *near {
	k.t.Helper()
	cert, spki := certificate(k.t)
	n := &near{cert: cert, peer: &demo.Peer{Files: k.peer.Files, Indexes: k.peer.Indexes, Rate: 10_000}}
	opts := server.HolderOptions{UID: demo.UID, Key: grantPublic(), SPKI: spki, Ask: k.clientAt(k.straight, "attic", client.Options{}).AskWithdrawn}
	for _, c := range change {
		c(&opts, n.peer)
	}
	var err error
	if n.peer.Holder, err = server.NewHolder(opts); err != nil {
		k.t.Fatal(err)
	}
	address := overTLS(k.t, cert, n)
	n.mirror = lantern.OfflineMirror{URL: address, SPKI: &spki}
	n.found = lantern.Peer{Address: "127.0.0.1", Base: demo.Base, TLS: true, UID: anotherUID, Name: "Attic", Slots: 2, Servers: []string{demo.UID}, URL: address}
	return n
}

// keeping is the permit kept, with these mirrors.
func (k *cutShelf) keeping(mirrors ...lantern.OfflineMirror) *lantern.KeptPermit {
	kept := lantern.NewKeptPermit(k.kept.Permit, k.kept.UID, k.kept.Key, k.kept.Files)
	kept.Mirrors, kept.Peers, kept.Asked = mirrors, true, k.kept.Asked
	return kept
}

func (k *cutShelf) get(c *client.Client, app *lantern.App, kept *lantern.KeptPermit, peers ...lantern.Peer) error {
	k.t.Helper()
	path := filepath.Join(k.t.TempDir(), "file")
	if err := c.DownloadWithoutServer(k.t.Context(), app, path, kept, peers, nil); err != nil {
		return err
	}
	if got := fileAt(k.t, path); !bytes.Equal(got, k.peer.Files[app.SHA256]) {
		k.t.Errorf("another file of %d bytes", len(got))
	}
	return nil
}

// right is a file that comes, and away one that nobody gives, its server unplugged.
func (k *cutShelf) right(what string, err error) {
	k.t.Helper()
	if err != nil {
		k.t.Errorf("%s: %v", what, err)
	}
}

func (k *cutShelf) away(what string, err error) {
	k.t.Helper()
	if !errors.Is(err, lantern.ErrTransport) || !strings.Contains(err.Error(), k.url) {
		k.t.Errorf("%s: %v, not the server's own error", what, err)
	}
}

// § 27.6, L-27.2-2, L-27.6-2
func TestPermitIsKeptADay(t *testing.T) {
	k := newCutShelf(t)
	raw, err := json.Marshal(k.kept)
	if err != nil {
		t.Fatal(err)
	}
	back, err := lantern.ReadKeptPermit(raw)
	if err != nil || back.Root != k.kept.Root || !back.Lists(k.app.SHA256) {
		t.Fatalf("%+v, %v", back, err)
	}
	c := k.client("salon")
	before := k.paths("/v1/offline")
	if same, err := c.Permit(t.Context(), k.kept, ""); err != nil || same != k.kept || k.paths("/v1/offline") != before {
		t.Errorf("asked again within a day: %v", err)
	}
	k.kept.Asked -= 86401
	lists := k.paths("/offline/files/")
	again, err := c.Permit(t.Context(), k.kept, "")
	if err != nil || again == k.kept || again.Root != k.kept.Root || k.paths("/offline/files/") != lists {
		t.Errorf("a day later: %v", err)
	}
	for said, gone := range map[string]bool{"401 unauthorized": true, "403 account_frozen": true, "503 maintenance": false, "403 forbidden": false} {
		k.say(said)
		if _, err := k.client("salon").Permit(t.Context(), nil, ""); err == nil || lantern.ErasesPermit(err) != gone {
			t.Errorf("%s: %v", said, err)
		}
	}
	k.say(online)
	if err := k.s.SetOffline(server.OfflineSettings{Off: true}); err != nil {
		t.Fatal(err)
	}
	if none, err := k.client("salon").Permit(t.Context(), k.keeping(), ""); none != nil || err != nil {
		t.Errorf("a server that gives none any more: %v, %v", none, err)
	}
	if none, err := k.client("salon").Permit(t.Context(), nil, ""); none != nil || err != nil {
		t.Errorf("a server that gives none: %v, %v", none, err)
	}
}

// A mirror that this library cannot read is passed by, not its permit.
func TestPermitReadsTheMirrorsOneByOne(t *testing.T) {
	k := newCutShelf(t)
	proxy := httptestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v1/offline") {
			k.s.ServeHTTP(w, r)
			return
		}
		r.Header.Del("Accept-Encoding")
		rec := httptest.NewRecorder()
		k.s.ServeHTTP(rec, r)
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Error(err)
		}
		doc["mirrors"] = []any{map[string]any{"url": "https://a.example.org/lantern", "spki": 5}, "x",
			map[string]any{"url": "http://b.example.org/lantern"}, map[string]any{"url": "https://c.example.org/lantern/"}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	kept, err := k.clientAt(proxy, "salon", client.Options{}).Permit(t.Context(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Mirrors) != 1 || kept.Mirrors[0].URL != "https://c.example.org/lantern" {
		t.Errorf("%+v", kept.Mirrors)
	}
}

// L-27.1-2
func TestPermitNeedsADeviceKey(t *testing.T) {
	k := newCutShelf(t)
	token, _, err := k.accounts.Issue(t.Context(), "lea", "phone", []string{"library"}, server.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(k.url, client.Options{Token: token})
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := c.Permit(t.Context(), nil, ""); kept != nil || err != nil {
		t.Errorf("%v, %v", kept, err)
	}
	if err := k.get(c, k.app, k.kept); err == nil {
		t.Error("a file without a device key")
	}
}

// L-27.6-1, L-27.6-2, L-25.5-1
func TestWithoutServerTheServerIsAskedFirst(t *testing.T) {
	k := newCutShelf(t)
	n := k.holder()
	k.right("the server", k.get(k.client("salon"), k.app, k.keeping(n.mirror)))
	for said, want := range map[string]error{"404 not_found": lantern.ErrNotFound, "401 unauthorized": lantern.ErrUnauthorized,
		"403 account_frozen": lantern.ErrAccountFrozen, "503 queued": lantern.ErrQueued} {
		k.say(said)
		for _, app := range []*lantern.App{k.app, k.plain} {
			if said == "404 not_found" && app == k.app {
				continue // its index alone may be missing
			}
			c := k.clientAt(k.url, "salon", client.Options{LongestWait: time.Nanosecond})
			if err := k.get(c, app, k.keeping(n.mirror)); !errors.Is(err, want) {
				t.Errorf("%s: %v", said, err)
			}
		}
	}
	if len(n.requests()) != 0 {
		t.Error("a holder was asked while the server answers")
	}
}

// L-27.6-1, L-27.6-3, L-27.6-4, L-27.6-8
func TestWithoutServerAMirrorGives(t *testing.T) {
	k := newCutShelf(t)
	n := k.holder()
	for _, said := range []string{unplugged, "500 internal", "503 unavailable", "503 maintenance"} {
		k.say(said)
		k.right(said, k.get(k.client("salon"), k.app, k.keeping(n.mirror)))
		k.right(said+", no index", k.get(k.client("salon"), k.plain, k.keeping(n.mirror)))
	}
	k.say(unplugged)
	c := k.client("salon")
	hash := lantern.NewSha256()
	for chunk, err := range c.ReadWithoutServer(t.Context(), k.app, k.keeping(n.mirror), nil) {
		if err != nil {
			t.Fatal(err)
		}
		_, _ = hash.Write(chunk)
	}
	if hash.Hex() != k.app.SHA256 {
		t.Error("another file, a chunk at a time")
	}
	for chunk, err := range c.ReadWithoutServer(t.Context(), k.plain, k.keeping(n.mirror), nil) {
		if chunk != nil || !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("without an index: %d bytes, %v", len(chunk), err)
		}
	}
	// What a holder is sent names nothing of the user, the device or the server
	allowed := []string{"User-Agent", "Accept-Encoding", "Range", "Signature", "Signature-Input", lantern.PermitHeader, lantern.ProofHeader, lantern.HolderHeader}
	for _, r := range n.requests() {
		for name := range r.Header {
			if !slices.Contains(allowed, name) {
				t.Errorf("a holder was sent %s", name)
			}
		}
	}
}

// L-27.6-1
func TestWithoutServerNorHolderTheErrorIsTheServers(t *testing.T) {
	k := newCutShelf(t)
	empty := k.holder(func(_ *server.HolderOptions, p *demo.Peer) { p.Files, p.Indexes = nil, nil })
	k.say(unplugged)
	k.away("no permit", k.get(k.client("salon"), k.app, nil))
	k.away("no mirror", k.get(k.client("salon"), k.app, k.keeping()))
	k.away("a mirror without the file", k.get(k.client("salon"), k.app, k.keeping(empty.mirror)))
	old := k.keeping(k.holder().mirror)
	old.Exp = time.Now().Unix() - 1
	k.away("a permit that ended", k.get(k.client("salon"), k.app, old))
}

// The server goes on once it is back, a minute later and no sooner (§ 27.6).
func TestWithoutServerItIsTriedAgainEachMinute(t *testing.T) {
	for step, back := range map[time.Duration]bool{61 * time.Second: true, time.Millisecond: false} {
		k := newCutShelf(t)
		n := k.holder()
		now := time.Unix(1_800_000_000, 0)
		memory := &client.MirrorMemory{}
		memory.SetClockForTest(func() time.Time { return now })
		c := k.clientAt(k.url, "salon", client.Options{MirrorMemory: memory})
		c.HurryForTest(16384, 16384, 1<<40, 10*time.Second)
		k.say(unplugged)
		before := k.paths("/files/")
		err := c.DownloadWithoutServer(t.Context(), k.app, filepath.Join(t.TempDir(), "f"), k.keeping(n.mirror), nil, func(int64, int64) {
			now = now.Add(step)
			k.say(online)
		})
		if err != nil || (k.paths("/files/") > before) != back {
			t.Errorf("%s: %v, %d requests to the server", step, err, k.paths("/files/")-before)
		}
	}
}

// L-27.6-5
func TestWithoutServerADriftedClockSignsOnceMore(t *testing.T) {
	k := newCutShelf(t)
	n := k.holder(func(o *server.HolderOptions, _ *demo.Peer) {
		o.Now = func() time.Time { return time.Now().Add(5000 * time.Second) }
	})
	k.say(unplugged)
	k.right("without an index", k.get(k.client("salon"), k.plain, k.keeping(n.mirror)))
	if got := len(n.requests()); got != 2 {
		t.Errorf("%d requests", got)
	}
	k.right("with one", k.get(k.client("salon"), k.app, k.keeping(n.mirror)))
	if got := len(n.requests()); got != 5 { // the index twice, then the file
		t.Errorf("%d requests in all", got)
	}
}

// L-27.4-5, L-27.4-6: a revoked device is refused within a minute, and gets nothing nearby.
func TestWithoutServerARevokedDevice(t *testing.T) {
	k := newCutShelf(t)
	k.pair("lea", "lent")
	lent, err := k.client("lent").Permit(t.Context(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var elapsed time.Duration
	n := k.holder(func(o *server.HolderOptions, _ *demo.Peer) {
		o.Elapsed = func() time.Duration { mu.Lock(); defer mu.Unlock(); return elapsed }
	})
	lent.Mirrors = []lantern.OfflineMirror{n.mirror}
	k.say(unplugged)
	k.right("before", k.get(k.client("lent"), k.app, lent))
	if _, err := k.accounts.Revoke(t.Context(), k.owners["lent"].id); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	elapsed = 61 * time.Second
	mu.Unlock()
	k.away("revoked", k.get(k.client("lent"), k.app, lent))
	k.right("another device", k.get(k.client("salon"), k.app, k.keeping(n.mirror)))
}

// L-27.5-7, L-27.6-8, L-27.5-9
func TestWithoutServerAConsoleItVouchesFor(t *testing.T) {
	k := newCutShelf(t)
	card := ""
	n := k.holder(func(_ *server.HolderOptions, p *demo.Peer) { p.Card = func() string { return card } })
	attic := k.clientAt(k.straight, "attic", client.Options{})
	var err error
	if card, err = attic.ShareCard(t.Context(), anotherUID, *n.mirror.SPKI); err != nil {
		t.Fatal(err)
	}
	k.say(unplugged)
	asks := func() *client.Client {
		return k.clientAt(k.url, "salon", client.Options{PeerDecide: func(context.Context, client.PeerQuestion) lantern.PeerChoice {
			t.Error("the user was asked")
			return lantern.PeerRefuse
		}})
	}
	k.right("a console", k.get(asks(), k.app, k.keeping(), n.found))
	said := n.found
	said.SPKI = strings.Repeat("0", 64) // what discovery announces is not what decides
	k.right("announced otherwise", k.get(asks(), k.app, k.keeping(), said))
	none := k.keeping()
	none.Peers = false
	k.away("consoles that may not give", k.get(k.client("salon"), k.app, none, n.found))
	plain := n.found
	plain.TLS = false
	before := len(n.requests())
	k.away("over plain HTTP", k.get(k.client("salon"), k.app, k.keeping(), plain))
	if len(n.requests()) != before {
		t.Error("asked all the same")
	}
	if _, err := k.clientAt(k.straight, "salon", client.Options{}).ShareCard(t.Context(), anotherUID, *n.mirror.SPKI); !errors.Is(err, lantern.ErrConflict) {
		t.Errorf("another's uid: %v", err)
	}
	if err := attic.DropCard(t.Context()); err != nil {
		t.Error(err)
	}
	for _, bad := range [][2]string{{"x", *n.mirror.SPKI}, {anotherUID, "x"}} {
		if _, err := attic.ShareCard(t.Context(), bad[0], bad[1]); err == nil {
			t.Errorf("a card for %v", bad)
		}
	}
	if err := k.s.SetOffline(server.OfflineSettings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := attic.ShareCard(t.Context(), anotherUID, *n.mirror.SPKI); !errors.Is(err, lantern.ErrForbidden) {
		t.Errorf("consoles that may not give: %v", err)
	}
}

// L-27.5-7, L-27.5-8
func TestWithoutServerAConsoleThatNobodyVouchesFor(t *testing.T) {
	k := newCutShelf(t)
	now := time.Now().Unix()
	for what, change := range map[string]func(*lantern.CardPayload){
		"none": nil, "another peer": func(c *lantern.CardPayload) { c.Peer = demo.UID },
		"another certificate": func(c *lantern.CardPayload) { c.SPKI = strings.Repeat("77", 32) },
		"ended":               func(c *lantern.CardPayload) { c.Exp = now - 1 }, "another server": func(c *lantern.CardPayload) { c.UID = anotherUID },
		"forged": func(*lantern.CardPayload) {},
	} {
		card := ""
		n := k.holder(func(_ *server.HolderOptions, p *demo.Peer) { p.Card = func() string { return card } })
		if change != nil {
			payload := lantern.CardPayload{Exp: now + 86400, Iat: now, Peer: anotherUID, SPKI: *n.mirror.SPKI, UID: demo.UID}
			change(&payload)
			key := demo.GrantKey()
			if what == "forged" {
				key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
			}
			var err error
			if card, err = lantern.SignCard(key, payload); err != nil {
				t.Fatal(err)
			}
		}
		k.say(unplugged)
		k.away(what, k.get(k.client("salon"), k.app, k.keeping(), n.found))
		for _, r := range n.requests() {
			if !strings.Contains(r.URL.Path, "/offline/cards/") || r.Header.Get(lantern.PermitHeader) != "" || r.Header.Get("Signature") != "" {
				t.Errorf("%s: it was sent %s", what, r.URL.Path)
			}
		}
	}
}

// L-19.5-2: two consoles without the file hide none that has it.
func TestWithoutServerConsolesWithoutTheFile(t *testing.T) {
	k := newCutShelf(t)
	var peers []lantern.Peer
	for i := range 3 {
		card := ""
		n := k.holder(func(_ *server.HolderOptions, p *demo.Peer) {
			p.Card = func() string { return card }
			if i < 2 {
				p.Files, p.Indexes = nil, nil
			}
		})
		now := time.Now().Unix()
		var err error
		if card, err = lantern.SignCard(demo.GrantKey(), lantern.CardPayload{Exp: now + 86400, Iat: now, Peer: anotherUID, SPKI: *n.mirror.SPKI, UID: demo.UID}); err != nil {
			t.Fatal(err)
		}
		peers = append(peers, n.found)
	}
	k.say(unplugged)
	k.right("with an index", k.get(k.client("salon"), k.app, k.keeping(), peers...))
	k.right("without one", k.get(k.client("salon"), k.plain, k.keeping(), peers...))
}

// L-27.6-3, L-27.6-8
func TestWithoutServerTheCertificateDecides(t *testing.T) {
	k := newCutShelf(t)
	impostor, north := k.holder(), k.holder()
	zeros := strings.Repeat("0", 64)
	k.say(unplugged)
	k.right("the third", k.get(k.client("salon"), k.app, k.keeping(
		lantern.OfflineMirror{URL: impostor.mirror.URL, SPKI: &zeros}, lantern.OfflineMirror{URL: impostor.mirror.URL + "/x"}, north.mirror)))
	if len(impostor.requests()) != 0 {
		t.Error("a holder whose certificate is another was asked")
	}
	c := k.client("salon")
	roots := x509.NewCertPool()
	roots.AddCert(north.cert.Leaf)
	c.TrustForTest(roots)
	before := len(north.requests())
	k.right("one that a CA vouches for", k.get(c, k.app, k.keeping(lantern.OfflineMirror{URL: north.mirror.URL})))
	for _, r := range north.requests()[before:] {
		if r.Header.Get(lantern.HolderHeader) != *north.mirror.SPKI {
			t.Errorf("%s %s signed for %q", r.Method, r.URL.Path, r.Header.Get(lantern.HolderHeader))
		}
	}
}

// liar gives the file, but as how says.
func (k *cutShelf) liar(how, other string, seen *int, mu *sync.Mutex) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*seen++
		times := *seen
		mu.Unlock()
		sha := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		data := k.peer.Files[sha]
		if strings.Contains(r.URL.Path, "/chunks/") {
			data = k.peer.Indexes[sha]
		}
		switch how {
		case "bytes":
			data = bytes.Clone(data)
			for i := range data {
				data[i] ^= 1
			}
		case "size":
			data = append(bytes.Clone(data), 0)
		case "redirect":
			http.Redirect(w, r, other+"/v1/blobs/sha256/"+sha, http.StatusFound)
			return
		case "unauthorized":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "clock":
			w.Header().Set("Date", time.Now().Add(time.Duration(times)*9999*time.Second).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusForbidden)
			return
		case "stops":
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			if rng := r.Header.Get("Range"); rng != "" {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %s/%d", strings.TrimPrefix(rng, "bytes="), len(data)))
				w.WriteHeader(http.StatusPartialContent)
			}
			_, _ = w.Write(data[:len(data)/2])
			panic(http.ErrAbortHandler)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
	})
}

// L-27.6-3, L-27.6-4, L-27.6-5, L-27.6-7
func TestWithoutServerAHolderThatLiesIsLeft(t *testing.T) {
	k := newCutShelf(t)
	north := k.holder()
	k.say(unplugged)
	for _, how := range []string{"bytes", "size", "redirect", "unauthorized", "stops", "clock"} {
		for name, app := range map[string]*lantern.App{"with an index": k.app, "without one": k.plain} {
			seen := 0
			var mu sync.Mutex
			cert, spki := certificate(t)
			bad := lantern.OfflineMirror{URL: overTLS(t, cert, k.liar(how, north.mirror.URL, &seen, &mu)), SPKI: &spki}
			k.right(how+", "+name, k.get(k.client("salon"), app, k.keeping(bad, north.mirror)))
			if seen == 0 || how == "clock" && seen != 2 { // signed once more, never a third time for one question
				t.Errorf("%s, %s: asked %d times", how, name, seen)
			}
			if how == "redirect" {
				k.away("a redirect followed", k.get(k.client("salon"), app, k.keeping(bad)))
			}
		}
	}
}

// Annex B.2, B.19: a holder that drips, and one that asks to wait for ever.
func TestWithoutServerAHolderThatDrips(t *testing.T) {
	k := newCutShelf(t)
	north := k.holder()
	k.say(unplugged)
	hurried := func() *client.Client {
		c := k.client("salon")
		c.HurryForTest(64<<20, 4<<20, 1<<40, 300*time.Millisecond)
		c.SlowestForTest(1 << 20)
		return c
	}
	drip := func(what string) (lantern.OfflineMirror, lantern.Peer) {
		cert, spki := certificate(t)
		address := overTLS(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data := bytes.Repeat([]byte{' '}, 1000)
			if !strings.Contains(r.URL.Path, "/cards/") {
				sha := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
				if data = k.peer.Files[sha]; strings.Contains(r.URL.Path, "/chunks/") {
					data = k.peer.Indexes[sha]
				}
			}
			if !strings.Contains(r.URL.Path, what) {
				http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			if rng := r.Header.Get("Range"); rng != "" {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %s/%d", strings.TrimPrefix(rng, "bytes="), len(data)))
				w.WriteHeader(http.StatusPartialContent)
			}
			for i := range data {
				if _, err := w.Write(data[i : i+1]); err != nil || r.Context().Err() != nil {
					return
				}
				_ = http.NewResponseController(w).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		}))
		return lantern.OfflineMirror{URL: address, SPKI: &spki}, lantern.Peer{Address: "127.0.0.1", Base: demo.Base, TLS: true, UID: anotherUID, Servers: []string{demo.UID}, URL: address}
	}
	for _, what := range []string{"/chunks/", "/blobs/"} {
		bad, _ := drip(what)
		k.right(what, k.get(hurried(), k.app, k.keeping(bad, north.mirror)))
	}
	alone, _ := drip("/blobs/")
	k.away("the only holder hardly gives anything", k.get(hurried(), k.app, k.keeping(alone)))
	_, console := drip("/cards/")
	k.away("a console drips its card", k.get(hurried(), k.app, k.keeping(), console))

	seen := 0
	cert, spki := certificate(t)
	busy := lantern.OfflineMirror{SPKI: &spki, URL: overTLS(t, cert, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		seen++
		w.Header().Set("Retry-After", "1000000000")
		w.WriteHeader(http.StatusTooManyRequests)
	}))}
	k.away("one that asks to wait for ever", k.get(k.client("salon"), k.plain, k.keeping(busy)))
	if seen != 1 {
		t.Errorf("asked %d times", seen)
	}
	k.right("then the next", k.get(k.client("salon"), k.plain, k.keeping(busy, north.mirror)))
}

// L-27.4-6: what a holder asks never fails.
func TestAskWithdrawnNeverFails(t *testing.T) {
	k := newCutShelf(t)
	c := k.client("attic")
	if a := c.AskWithdrawn(t.Context()); a.Status != 200 || lantern.ReadWithdrawn(a.Document, demo.UID, grantPublic()) == nil || a.Date.IsZero() {
		t.Errorf("%+v", a)
	}
	k.say(unplugged)
	for _, c := range []*client.Client{c, k.client("attic")} {
		if a := c.AskWithdrawn(t.Context()); a.Status != 0 || a.Document != nil {
			t.Errorf("unplugged: %+v", a)
		}
	}
	k.say("403 forbidden")
	if a := c.AskWithdrawn(t.Context()); a.Status != 403 || a.Date.IsZero() || a.Document != nil {
		t.Errorf("refused: %+v", a)
	}
}

func fileAt(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
