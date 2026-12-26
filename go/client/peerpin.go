// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Trusting a peer's connection (SPEC.md § 19.6). A peer's certificate is its own: the client pins
// its fingerprint per peer uid and asks its user when it cannot (Options.PeerDecide). What a peer
// serves stays checked by its hash; this protects the grant and who reads it.

// PeerQuestion is what a user is asked about a peer in a state that asks (L-19.6-3, L-19.6-4): say
// Reason in words, show Presented (see lantern.ShortFingerprint) and offer lantern.PeerChoices,
// whose last, lantern.PeerRefuse, is the default. A peer with no uid (Peer.UID is "") has no pin to
// keep: offer lantern.PeerChoicesFor(false), trust once and refuse (L-19.6-10).
type PeerQuestion struct {
	Peer      lantern.Peer
	State     lantern.PeerState
	Reason    string
	Pin       *lantern.PeerPin // what is pinned for this peer now, or nil
	Presented string           // the fingerprint of the connection's certificate, "" over plain HTTP
}

// PeerDecider asks the user. A client that has no one to ask (a transfer in the background) gives
// none, and the peer is refused (L-19.6-5).
type PeerDecider func(ctx context.Context, q PeerQuestion) lantern.PeerChoice

// PeerLinks is whether the client asks the peers of a link between two devices (SPEC.md § 19.8):
// Options.PeerLinks, or what SetPeerLinks said last.
func (c *Client) PeerLinks() bool { return c.peerLinks.Load() }

// SetPeerLinks says whether this device's user opened or joined a link between two devices
// (SPEC.md § 19.8), for the time of the transfer they chose: on, the link's peers are asked too,
// over HTTPS alone (L-19.8-2); off, as a client is unless the app says so, none of them is, nor
// even connected to (L-19.8-3).
func (c *Client) SetPeerLinks(on bool) { c.peerLinks.Store(on) }

// peerAccess is one transfer's way to a peer: its connections are judged (SPEC.md § 19.6), and the
// user is asked once a transfer, not once a range.
type peerAccess struct {
	c    *Client
	peer lantern.Peer

	mu      sync.Mutex
	judged  bool
	allowed string // the fingerprint that was let through, "" over plain HTTP
	refused error
}

// access is the way to a peer for one transfer, which sends nothing to it yet.
func (c *Client) access(peer *lantern.Peer) *peerAccess { return &peerAccess{c: c, peer: *peer} }

// client is the HTTP client a request with the grant may go over: over plain HTTP the peer is judged
// here, over HTTPS in the handshake of each connection.
func (a *peerAccess) client(ctx context.Context) (*http.Client, error) {
	if a.peer.TLS {
		return a.tlsClient(ctx), nil
	}
	if err := a.gate(ctx, ""); err != nil {
		return nil, err
	}
	return a.c.peer, nil
}

// gate is peerGate with its answer kept for the transfer: a refusal stands, and another fingerprint
// than the one let through is judged again.
func (a *peerAccess) gate(ctx context.Context, presented string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.judged && (a.refused != nil || a.allowed == presented) {
		return a.refused
	}
	a.refused = a.c.peerGate(ctx, &a.peer, presented)
	a.judged, a.allowed = true, presented
	return a.refused
}

// tlsClient is an HTTP client whose every connection is decided on before the TLS handshake
// ends: the grant is not sent in a state that asks until the user chose (L-19.6-1). The certificate's
// dates, names and chain are ignored, as no one vouches for them; TLS 1.2 is the oldest offered
// (L-19.6-2).
func (a *peerAccess) tlsClient(ctx context.Context) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: dialer.DialContext, TLSHandshakeTimeout: 15 * time.Second, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // a peer's certificate is its own: it is pinned below (SPEC.md § 19.6)
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("%w: the peer presented no certificate", lantern.ErrPeerRefused)
				}
				return a.gate(ctx, spki(cs.PeerCertificates[0]))
			},
		},
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirect}
}

// peerGate puts a peer in its state and acts on it (SPEC.md § 19.6): it goes on in Known, pins in
// First sight, and asks in the other four, never choosing for the user (L-19.6-5). presented is the
// fingerprint of the connection's certificate, "" over plain HTTP. It gives ErrPeerRefused when the
// grant must not be sent. A peer that answers plain HTTP on a link between two devices is refused
// before any of this, without a question, and no pin is used or kept for it (SPEC.md § 19.8, L-19.8-2).
func (c *Client) peerGate(ctx context.Context, peer *lantern.Peer, presented string) error {
	if plainOnLink(peer) {
		return fmt.Errorf("%w: %s: a peer speaks HTTPS on a link between two devices (SPEC.md § 19.8)", lantern.ErrPeerRefused, peer.URL)
	}
	var pin *lantern.PeerPin
	if peer.UID != "" { // a peer with no uid has no pin to look up (L-19.5-6)
		var err error
		if pin, err = c.peerPins.Pin(peer.UID); err != nil { // a pin belongs to a uid, not to an address (L-19.6-6)
			return err
		}
	}
	state := lantern.ClassifyPeer(pin, lantern.PeerObservation{TLS: peer.TLS, Announced: peer.SPKI, Presented: presented, NoUID: peer.UID == ""})
	switch {
	case state == lantern.PeerKnown:
		return nil
	case state == lantern.PeerFirstSight:
		return c.keepPeerPin(peer, lantern.PeerPin{Mode: lantern.PinTLS, SPKI: presented})
	}
	choice := lantern.PeerRefuse
	if c.peerDecide != nil {
		choice = c.peerDecide(ctx, PeerQuestion{Peer: *peer, State: state, Reason: state.Reason(), Pin: pin, Presented: presented})
	}
	switch choice {
	case lantern.PeerTrustOnce:
		return nil
	case lantern.PeerPinIt:
		if peer.UID == "" { // it offers no such choice (L-19.6-10): an answer that is not offered is a refusal
			break
		}
		if peer.TLS {
			return c.keepPeerPin(peer, lantern.PeerPin{Mode: lantern.PinTLS, SPKI: presented})
		}
		return c.keepPeerPin(peer, lantern.PeerPin{Mode: lantern.PinPlain})
	}
	return fmt.Errorf("%w: %s (%s)", lantern.ErrPeerRefused, peer.URL, state)
}

// plainOnLink is whether peer answers plain HTTP at an address of a link between two devices
// (SPEC.md § 19.8): by the address it was found at, and by the one its URL names.
func plainOnLink(peer *lantern.Peer) bool {
	if peer.TLS {
		return false
	}
	if lantern.PeerOverLink(peer.Address, false) == lantern.PeerLinkRefuse {
		return true
	}
	u, err := url.Parse(peer.URL)
	return err == nil && lantern.PeerOverLink(u.Hostname(), false) == lantern.PeerLinkRefuse
}

func (c *Client) keepPeerPin(peer *lantern.Peer, pin lantern.PeerPin) error {
	if peer.UID == "" {
		return nil // nothing to pin it to: this transfer only
	}
	return c.peerPins.Save(peer.UID, pin)
}
