// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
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

// peerTLSClient is an HTTP client whose every connection is decided on before the TLS handshake
// ends: the grant is not sent in a state that asks until the user chose (L-19.6-1). The certificate's
// dates, names and chain are ignored, as no one vouches for them; TLS 1.2 is the oldest offered
// (L-19.6-2).
func (c *Client) peerTLSClient(ctx context.Context, peer *lantern.Peer) *http.Client {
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
				return c.peerGate(ctx, peer, spki(cs.PeerCertificates[0]))
			},
		},
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// peerGate puts a peer in its state and acts on it (SPEC.md § 19.6): it goes on in Known, pins in
// First sight, and asks in the other four, never choosing for the user (L-19.6-5). presented is the
// fingerprint of the connection's certificate, "" over plain HTTP. It gives ErrPeerRefused when the
// grant must not be sent.
func (c *Client) peerGate(ctx context.Context, peer *lantern.Peer, presented string) error {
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

func (c *Client) keepPeerPin(peer *lantern.Peer, pin lantern.PeerPin) error {
	if peer.UID == "" {
		return nil // nothing to pin it to: this transfer only
	}
	return c.peerPins.Save(peer.UID, pin)
}
