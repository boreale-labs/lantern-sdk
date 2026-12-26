// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// A link between two devices (SPEC.md § 19.8) on the client: closed unless the app says that its
// user opened one, HTTPS alone once it is; as many refusals as acceptances. Nothing here connects:
// an address is refused, or let through, before a byte is sent. The vectors are in ../peerlinks_test.go.

const (
	linkA    = "abababababababababababababababababababababababababababababababab"
	linkAddr = "169.254.12.34"
	homeAddr = "192.168.1.20"
	farAddr  = "192.0.2.10"
)

// linkPeer is a peer found at address, as a datagram or an advertisement would say it: nothing
// here checked it.
func linkPeer(address string, secure bool, uid string) lantern.Peer {
	p := lantern.Peer{Address: address, Port: 47116, Base: "/l", TLS: secure, UID: uid, Name: "Noor's console", Slots: 1,
		Servers: []string{"s1"}, URL: "http://" + address + ":47116/l"}
	if secure {
		p.SPKI, p.URL = linkA, "https://"+address+":47116/l"
	}
	return p
}

func linkClient(t *testing.T, opts Options) *Client {
	t.Helper()
	c, err := New("http://127.0.0.1:1", opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// neverAsked fails the test when a user is asked.
func neverAsked(t *testing.T) PeerDecider {
	return func(_ context.Context, q PeerQuestion) lantern.PeerChoice {
		t.Errorf("nobody is asked about %s", q.Peer.Address)
		return lantern.PeerPinIt
	}
}

// refusing is a user who refuses, and whose questions are kept in asked.
func refusing(asked *[]lantern.PeerState) PeerDecider {
	return func(_ context.Context, q PeerQuestion) lantern.PeerChoice {
		*asked = append(*asked, q.State)
		return lantern.PeerRefuse
	}
}

func linkRoute(c *Client, peers []lantern.Peer) *route {
	r := &route{c: c, app: &lantern.App{Size: 4, SHA256: linkA, File: "/f"}, memory: c.memory, left: map[string]bool{},
		refused: map[string]bool{}, later: map[string]*later{}, grant: &lantern.Grant{Grant: "g"}}
	for i := range peers {
		r.peers = append(r.peers, c.access(&peers[i]))
	}
	return r
}

// asked are the hosts the grant would go to, in order, and whether each is over HTTPS.
func askedOf(t *testing.T, r *route) (hosts []string) {
	t.Helper()
	for _, o := range r.origins() {
		u, err := url.Parse(o.url)
		if err != nil || o.kind != fromPeer || !o.grant {
			t.Fatalf("%+v: %v", o, err)
		}
		hosts = append(hosts, u.Scheme+"://"+u.Hostname())
	}
	return hosts
}

// L-19.8-3: the range is closed by default: an HTTPS peer of a link is not asked, nor connected to.
func TestL19_8_3NoClientAsksALinksPeerByItself(t *testing.T) {
	c := linkClient(t, Options{})
	if c.PeerLinks() {
		t.Fatal("a client asks a link's peers by itself")
	}
	found := []lantern.Peer{linkPeer(linkAddr, true, "p1"), linkPeer(homeAddr, true, "p2")}
	if got := askedOf(t, linkRoute(c, found)); !slices.Equal(got, []string{"https://" + homeAddr}) {
		t.Errorf("closed: %v", got)
	}
	_, err := c.OpenPeer(t.Context(), &found[0], "g", 4, linkA, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "link between two devices") {
		t.Errorf("closed, the link's peer was opened: %v", err)
	}
	c.SetPeerLinks(true)
	if got := askedOf(t, linkRoute(c, found)); !slices.Equal(got, []string{"https://" + linkAddr, "https://" + homeAddr}) {
		t.Errorf("open: %v", got)
	}
	c.SetPeerLinks(false)
	if got := askedOf(t, linkRoute(c, found)); !slices.Equal(got, []string{"https://" + homeAddr}) {
		t.Errorf("closed again: %v", got)
	}
	if opened := linkClient(t, Options{PeerLinks: true}); !opened.PeerLinks() ||
		!slices.Equal(askedOf(t, linkRoute(opened, found)), []string{"https://" + linkAddr, "https://" + homeAddr}) {
		t.Error("Options.PeerLinks does not open the link")
	}
}

// L-19.8-2: open or not, plain HTTP is not spoken there; elsewhere stays out too.
func TestL19_8_2APlainPeerOfALinkIsNeverAskedEvenOnceOpen(t *testing.T) {
	found := []lantern.Peer{linkPeer(linkAddr, false, "p1"), linkPeer(farAddr, true, "p3"), linkPeer("169.255.0.1", true, "p4"),
		linkPeer("169.253.255.255", true, "p5")}
	for _, open := range []bool{false, true} {
		c := linkClient(t, Options{PeerLinks: open, PeerDecide: neverAsked(t)})
		if got := askedOf(t, linkRoute(c, found)); len(got) != 0 {
			t.Errorf("link opened %t: %v", open, got)
		}
		for i := range found {
			if _, err := c.OpenPeer(t.Context(), &found[i], "g", 4, linkA, 0, nil); err == nil {
				t.Errorf("link opened %t: %s was opened", open, found[i].URL)
			}
		}
	}
}

// L-19.8-2: refused whatever its user would answer, and nothing is kept.
func TestL19_8_2PlainHTTPOnALinkIsRefusedWithoutAQuestion(t *testing.T) {
	pins := &lantern.MemoryPeerPinStore{}
	plain := linkPeer(linkAddr, false, "p1")
	for _, opts := range []Options{{PeerPins: pins, PeerDecide: neverAsked(t)}, {PeerPins: pins},
		{PeerPins: pins, PeerDecide: neverAsked(t), PeerLinks: true}} {
		c := linkClient(t, opts)
		if err := c.peerGate(t.Context(), &plain, ""); !errors.Is(err, lantern.ErrPeerRefused) {
			t.Errorf("%+v: %v", opts.PeerLinks, err)
		}
		if _, err := c.access(&plain).client(t.Context()); !errors.Is(err, lantern.ErrPeerRefused) {
			t.Errorf("a way to it: %v", err)
		}
	}
	// by the address its URL names too, when the one it was found at says nothing
	named := plain
	named.Address = ""
	if err := linkClient(t, Options{PeerPins: pins, PeerDecide: neverAsked(t)}).peerGate(t.Context(), &named, ""); !errors.Is(err, lantern.ErrPeerRefused) {
		t.Errorf("by its URL: %v", err)
	}
	if kept, _ := pins.Pins(); len(kept) != 0 {
		t.Errorf("pins kept: %v", kept)
	}
	// the same peer on a home's network still asks, as § 19.6 says
	var asked []lantern.PeerState
	atHome := linkPeer(homeAddr, false, "p1")
	if err := linkClient(t, Options{PeerPins: pins, PeerDecide: refusing(&asked)}).peerGate(t.Context(), &atHome, ""); !errors.Is(err, lantern.ErrPeerRefused) {
		t.Errorf("at home, refused by its user: %v", err)
	}
	if !slices.Equal(asked, []lantern.PeerState{lantern.PeerUnprotected}) {
		t.Errorf("at home: asked %v", asked)
	}
}

// L-19.8-2: a `plain` pin made on a home's network lets nothing through on a link, and stays what it was.
func TestL19_8_2APlainPinIsNotUsedOnALink(t *testing.T) {
	pins := &lantern.MemoryPeerPinStore{}
	if err := pins.Save("p1", lantern.PeerPin{Mode: lantern.PinPlain}); err != nil {
		t.Fatal(err)
	}
	c := linkClient(t, Options{PeerPins: pins, PeerDecide: neverAsked(t), PeerLinks: true})
	atHome, onLink := linkPeer(homeAddr, false, "p1"), linkPeer(linkAddr, false, "p1")
	if err := c.peerGate(t.Context(), &atHome, ""); err != nil { // known, at home
		t.Errorf("at home: %v", err)
	}
	if err := c.peerGate(t.Context(), &onLink, ""); !errors.Is(err, lantern.ErrPeerRefused) {
		t.Errorf("on a link: %v", err)
	}
	if kept, _ := pins.Pins(); !maps.Equal(kept, map[string]lantern.PeerPin{"p1": {Mode: lantern.PinPlain}}) {
		t.Errorf("pins: %v", kept)
	}
}

// L-19.8-2: over HTTPS, first sight pins, a known peer goes on, a changed one asks and is refused by default.
func TestL19_8_2OverHTTPSTheStatesOf19_6ApplyAsTheyAre(t *testing.T) {
	pins := &lantern.MemoryPeerPinStore{}
	c := linkClient(t, Options{PeerPins: pins, PeerDecide: neverAsked(t), PeerLinks: true})
	peer := linkPeer(linkAddr, true, "p1")
	if err := c.peerGate(t.Context(), &peer, linkA); err != nil {
		t.Fatalf("first sight: %v", err)
	}
	want := map[string]lantern.PeerPin{"p1": {Mode: lantern.PinTLS, SPKI: linkA}}
	if kept, _ := pins.Pins(); !maps.Equal(kept, want) {
		t.Fatalf("first sight pins: %v", kept)
	}
	if err := c.peerGate(t.Context(), &peer, linkA); err != nil {
		t.Errorf("known: %v", err)
	}
	other := strings.Repeat("cd", 32)
	changed := peer
	changed.SPKI = other
	var asked []lantern.PeerState
	if err := linkClient(t, Options{PeerPins: pins, PeerDecide: refusing(&asked), PeerLinks: true}).peerGate(t.Context(), &changed, other); !errors.Is(err, lantern.ErrPeerRefused) {
		t.Errorf("changed, refused by its user: %v", err)
	}
	if !slices.Equal(asked, []lantern.PeerState{lantern.PeerChanged}) {
		t.Errorf("asked %v", asked)
	}
	if err := linkClient(t, Options{PeerPins: pins, PeerLinks: true}).peerGate(t.Context(), &changed, other); !errors.Is(err, lantern.ErrPeerRefused) { // nobody to ask
		t.Errorf("changed, nobody to ask: %v", err)
	}
	if kept, _ := pins.Pins(); !maps.Equal(kept, want) {
		t.Errorf("pins: %v", kept)
	}
}

// L-19.8-2: the grant goes to a link's peer over HTTPS, never over plain HTTP, never elsewhere.
func TestL19_8_2NoGrantGoesInTheClearOverALink(t *testing.T) {
	c := linkClient(t, Options{PeerLinks: true})
	chosen := []lantern.Peer{linkPeer(linkAddr, true, "p1"), linkPeer(linkAddr, false, "p2"), linkPeer(farAddr, true, "p3"),
		linkPeer(homeAddr, false, "p4")}
	r := linkRoute(c, chosen)
	if got := askedOf(t, r); !slices.Equal(got, []string{"https://" + linkAddr, "http://" + homeAddr}) {
		t.Errorf("the grant goes to %v", got)
	}
	if blob := r.origins()[0].url; blob != fmt.Sprintf("https://%s:47116/l/v1/blobs/sha256/%s", linkAddr, linkA) {
		t.Errorf("the link's peer is asked at %s", blob)
	}
}

// L-19.8-3, L-27.5-7: without its server too: closed by default, HTTPS alone.
func TestL19_8_3APermitGoesToALinksConsoleOnlyOnceOpen(t *testing.T) {
	kept := &lantern.KeptPermit{UID: "s1", Peers: true}
	found := []lantern.Peer{linkPeer(linkAddr, true, "p1"), linkPeer(linkAddr, false, "p2"), linkPeer(homeAddr, true, "p3")}
	consoles := func(c *Client) (out []string) {
		r := linkRoute(c, nil)
		for _, h := range newNearby(r, kept, nil, found).holders {
			if h.peer != nil {
				out = append(out, h.peer.Address)
			}
		}
		return out
	}
	if got := consoles(linkClient(t, Options{})); !slices.Equal(got, []string{homeAddr}) {
		t.Errorf("closed: %v", got)
	}
	if got := consoles(linkClient(t, Options{PeerLinks: true})); !slices.Equal(got, []string{linkAddr, homeAddr}) {
		t.Errorf("open: %v", got)
	}
}
