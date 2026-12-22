// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
)

func trustOnce(context.Context, client.PeerQuestion) lantern.PeerChoice { return lantern.PeerTrustOnce }

// peerFixture is a granter, a client that decides with decide, and a peer's file server (HTTPS when
// secure) whose certificate has fingerprint spki.
type peerFixture struct {
	src    *source
	peer   lantern.Peer
	spki   string
	client *client.Client
	pins   *lantern.MemoryPeerPinStore
	asked  []client.PeerQuestion
	answer lantern.PeerChoice // "" gives no decider
	app    *lantern.App
	grant  string
}

func newPeerFixture(t *testing.T, secure bool) *peerFixture {
	t.Helper()
	f := &peerFixture{pins: &lantern.MemoryPeerPinStore{}}
	g, c := newGranterWith(t, client.Options{PeerPins: f.pins,
		PeerDecide: func(_ context.Context, q client.PeerQuestion) lantern.PeerChoice {
			f.asked = append(f.asked, q)
			return f.answer
		}})
	c.SetToken("secret-token", nil)
	grant, err := c.Grant(context.Background(), sum(g.file))
	if err != nil {
		t.Fatal(err)
	}
	f.src = &source{file: g.file, grant: grant.Grant}
	f.client, f.grant = c, grant.Grant
	f.app = fileApp(g.file, "/api/lantern/v1/files/f_x")
	g.d.file = g.file
	if secure {
		srv := httptest.NewUnstartedServer(f.src)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		f.spki = hex.EncodeToString(sum[:])
		f.peer = lantern.Peer{URL: srv.URL + "/lantern", Name: "p", UID: "p1", Slots: 1, TLS: true, SPKI: f.spki}
	} else {
		f.peer = lantern.Peer{URL: httptestServer(t, f.src) + "/lantern", Name: "p", UID: "p1", Slots: 1}
	}
	return f
}

func (f *peerFixture) open() error {
	f.src.hits.Store(0)
	file, err := f.client.OpenPeer(context.Background(), &f.peer, f.grant, f.app.Size, f.app.SHA256, 0, nil)
	if err == nil {
		file.Close()
	}
	return err
}

func TestPeerFirstSightPinsAndKnownGoesOn(t *testing.T) {
	f := newPeerFixture(t, true)
	if err := f.open(); err != nil || len(f.asked) != 0 {
		t.Fatalf("first sight: %v, asked %d", err, len(f.asked))
	}
	if pin, _ := f.pins.Pin("p1"); pin == nil || pin.Mode != lantern.PinTLS || pin.SPKI != f.spki {
		t.Fatalf("%+v", pin)
	}
	if err := f.open(); err != nil || len(f.asked) != 0 {
		t.Fatalf("known: %v", err)
	}
	// a peer that gives no fingerprint now, over the same certificate, is not a change
	f.peer.SPKI = ""
	if err := f.open(); err != nil || len(f.asked) != 0 {
		t.Fatalf("known without an announcement: %v", err)
	}
}

// L-19.6-1, L-19.6-3, L-19.6-5
func TestPeerStatesThatAskRefuseByDefaultAndSendNoGrant(t *testing.T) {
	older := newPeerFixture(t, true) // an older peer: HTTPS, no announced fingerprint
	older.peer.SPKI = ""
	plain := newPeerFixture(t, false)
	changed := newPeerFixture(t, true)
	changed.pins.Save("p1", lantern.PeerPin{Mode: lantern.PinTLS, SPKI: strings.Repeat("ab", 32)})
	downgraded := newPeerFixture(t, false)
	downgraded.pins.Save("p1", lantern.PeerPin{Mode: lantern.PinTLS, SPKI: strings.Repeat("ab", 32)})
	for name, c := range map[string]struct {
		f     *peerFixture
		state lantern.PeerState
	}{
		"unpinnable": {older, lantern.PeerUnpinnable}, "unprotected": {plain, lantern.PeerUnprotected},
		"changed": {changed, lantern.PeerChanged}, "downgraded": {downgraded, lantern.PeerDowngraded},
	} {
		// answer "" is not a choice: the client chooses nothing for its user, it refuses
		if err := c.f.open(); !errors.Is(err, lantern.ErrPeerRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if len(c.f.asked) != 1 || c.f.asked[0].State != c.state || c.f.asked[0].Reason == "" {
			t.Errorf("%s: asked %+v", name, c.f.asked)
		}
		if c.f.src.hits.Load() != 0 {
			t.Errorf("%s: the grant went to a peer the user did not trust", name)
		}
		if pin, _ := c.f.pins.Pin("p1"); name != "changed" && name != "downgraded" && pin != nil {
			t.Errorf("%s: pinned on its own", name)
		}
	}
	// no one to ask (no decider): refused as well
	bg, _ := client.New("http://127.0.0.1:1", client.Options{})
	p := plain.peer
	if _, err := bg.OpenPeer(context.Background(), &p, "grant", 1, plain.app.SHA256, 0, nil); !errors.Is(err, lantern.ErrPeerRefused) {
		t.Errorf("background: %v", err)
	}
}

// L-19.6-4, L-19.6-7
func TestPeerChoices(t *testing.T) {
	// trust once: the file comes, nothing is kept, the next transfer asks again
	f := newPeerFixture(t, true)
	f.peer.SPKI = ""
	f.answer = lantern.PeerTrustOnce
	if err := f.open(); err != nil || f.src.hits.Load() == 0 {
		t.Fatalf("%v", err)
	}
	if pin, _ := f.pins.Pin("p1"); pin != nil {
		t.Fatal("trust once kept a pin")
	}
	f.open()
	if len(f.asked) != 2 {
		t.Fatalf("asked %d times", len(f.asked))
	}
	// pin: kept in place of the former, with the fingerprint the connection presents
	f.answer = lantern.PeerPinIt
	if err := f.open(); err != nil {
		t.Fatal(err)
	}
	if pin, _ := f.pins.Pin("p1"); pin == nil || pin.Mode != lantern.PinTLS || pin.SPKI != f.spki {
		t.Fatalf("%+v", pin)
	}
	asked := len(f.asked)
	if err := f.open(); err != nil || len(f.asked) != asked {
		t.Fatalf("known after pin: %v", err)
	}
	// a peer pinned plain, then a plain peer is known
	p := newPeerFixture(t, false)
	p.answer = lantern.PeerPinIt
	if err := p.open(); err != nil {
		t.Fatal(err)
	}
	if pin, _ := p.pins.Pin("p1"); pin == nil || pin.Mode != lantern.PinPlain {
		t.Fatalf("%+v", pin)
	}
	p.asked = nil
	if err := p.open(); err != nil || len(p.asked) != 0 {
		t.Fatalf("a plain pin, plain HTTP: %v", err)
	}
	// forgotten: back in Unprotected
	p.pins.Forget("p1")
	p.answer = lantern.PeerRefuse
	if err := p.open(); !errors.Is(err, lantern.ErrPeerRefused) || len(p.asked) != 1 {
		t.Fatalf("%v", err)
	}
}

// L-19.6-6
func TestPeerPinBelongsToItsUidAndTheServerGetsTheFile(t *testing.T) {
	f := newPeerFixture(t, true)
	if err := f.open(); err != nil { // pinned for p1
		t.Fatal(err)
	}
	// another uid at the same address has no pin: it is a first sight of its own
	f.peer.UID = "p2"
	if err := f.open(); err != nil {
		t.Fatal(err)
	}
	if pin, _ := f.pins.Pin("p2"); pin == nil {
		t.Fatal("a pin for p2")
	}
	// a refused peer is passed by: DownloadVia gives the file from the server
	plain := newPeerFixture(t, false)
	from, err := plain.client.DownloadVia(context.Background(), plain.app, filepath.Join(t.TempDir(), "f.nsp"), client.Sources{Peers: []lantern.Peer{plain.peer}}, nil)
	if err != nil || from != "server" || plain.src.hits.Load() != 0 {
		t.Fatalf("%q %v hits %d", from, err, plain.src.hits.Load())
	}
}

// A peer with no uid (SPEC.md § 19.5, L-19.5-6, L-19.6-10) has no pin to look up or keep, and is
// offered trust once and refuse: an answer "pin" is a refusal.
func TestPeerWithNoUIDHasNoPin(t *testing.T) {
	for _, secure := range []bool{true, false} {
		f := newPeerFixture(t, secure)
		f.peer.UID = ""
		want := lantern.PeerUnprotected
		if secure {
			want = lantern.PeerUnpinnable // its certificate is the announced one, and still nothing to pin
		}
		// a pin kept under the empty uid, or the name, is never read
		f.pins.Save("", lantern.PeerPin{Mode: lantern.PinTLS, SPKI: f.spki})
		f.pins.Save(f.peer.Name, lantern.PeerPin{Mode: lantern.PinTLS, SPKI: f.spki})
		f.answer = lantern.PeerPinIt
		if err := f.open(); !errors.Is(err, lantern.ErrPeerRefused) || f.src.hits.Load() != 0 {
			t.Fatalf("secure %t, pin: %v", secure, err)
		}
		if len(f.asked) != 1 || f.asked[0].State != want || f.asked[0].Pin != nil {
			t.Fatalf("secure %t: asked %+v", secure, f.asked)
		}
		if pins, _ := f.pins.Pins(); len(pins) != 2 {
			t.Fatalf("secure %t: a pin was kept: %v", secure, pins)
		}
		f.answer = lantern.PeerTrustOnce
		if err := f.open(); err != nil || f.src.hits.Load() == 0 {
			t.Fatalf("secure %t, trust once: %v", secure, err)
		}
		f.answer = lantern.PeerRefuse
		if err := f.open(); !errors.Is(err, lantern.ErrPeerRefused) {
			t.Fatalf("secure %t, refuse: %v", secure, err)
		}
		if len(f.asked) != 3 {
			t.Fatalf("secure %t: asked %d times, once a transfer", secure, len(f.asked))
		}
	}
}
