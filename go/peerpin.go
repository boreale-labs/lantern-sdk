// SPDX-License-Identifier: MIT

package lantern

import "sync"

// Trusting a peer's connection (SPEC.md § 19.6): a peer's certificate is its own, so a client pins
// its fingerprint as it pins its server's (§ 5.3) and asks its user when it cannot. Test vectors:
// vectors/peer-pinning.json.

// PeerPinMode is what a client keeps of a peer: "tls" with a fingerprint, or "plain".
type PeerPinMode string

// The two pins a client keeps per peer uid (SPEC.md § 19.6).
const (
	PinTLS   PeerPinMode = "tls"
	PinPlain PeerPinMode = "plain"
)

// PeerPin is the pin of one peer uid. SPKI is the fingerprint (lower-case hex) of a "tls" pin, ""
// for a "plain" one.
type PeerPin struct {
	Mode PeerPinMode
	SPKI string
}

// PeerState is where a peer stands against its pin (SPEC.md § 19.6).
type PeerState string

// The states of § 19.6.
const (
	PeerKnown       PeerState = "known"
	PeerFirstSight  PeerState = "first sight"
	PeerUnpinnable  PeerState = "unpinnable"
	PeerChanged     PeerState = "changed"
	PeerDowngraded  PeerState = "downgraded"
	PeerUnprotected PeerState = "unprotected"
)

// PeerChoice is what a user decides in a state that asks (L-19.6-4).
type PeerChoice string

// The three choices; PeerRefuse is the default.
const (
	PeerTrustOnce PeerChoice = "trust-once"
	PeerPinIt     PeerChoice = "pin"
	PeerRefuse    PeerChoice = "refuse"
)

// PeerChoices are the choices offered in a state that asks, the default last (L-19.6-4).
var PeerChoices = []PeerChoice{PeerTrustOnce, PeerPinIt, PeerRefuse}

// PeerChoicesWithoutUID are the choices for a peer with no uid, which has no pin to keep
// (L-19.6-10): trust once or refuse, the default last.
var PeerChoicesWithoutUID = []PeerChoice{PeerTrustOnce, PeerRefuse}

// PeerChoicesFor are the choices a state that asks offers: PeerChoices, or PeerChoicesWithoutUID
// for a peer that has no uid.
func PeerChoicesFor(hasUID bool) []PeerChoice {
	if hasUID {
		return PeerChoices
	}
	return PeerChoicesWithoutUID
}

// PeerObservation is what a client saw of a peer before it sent anything but the TLS handshake:
// whether the peer answers HTTPS, the fingerprint its reply or record announces ("" when none),
// and the fingerprint of the certificate of the connection itself ("" over plain HTTP).
type PeerObservation struct {
	TLS       bool
	Announced string
	Presented string
	// NoUID is set for a peer that has no uid (SPEC.md § 19.5): it has no pin, whatever the pin
	// table says, and is in Unpinnable (HTTPS) or Unprotected (plain HTTP) (L-19.6-10).
	NoUID bool
}

// ClassifyPeer puts a peer in its state from the pin held for its uid (nil when none) and what was
// seen (SPEC.md § 19.6). Fingerprints are compared without case.
func ClassifyPeer(pin *PeerPin, seen PeerObservation) PeerState {
	if seen.NoUID { // nothing to pin it to (L-19.5-6, L-19.6-10)
		if seen.TLS {
			return PeerUnpinnable
		}
		return PeerUnprotected
	}
	tlsPin := pin != nil && pin.Mode == PinTLS
	if !seen.TLS {
		switch {
		case tlsPin:
			return PeerDowngraded
		case pin != nil:
			return PeerKnown
		}
		return PeerUnprotected
	}
	if tlsPin {
		if seen.Presented == "" || !CheckPin(seen.Presented, pin.SPKI) ||
			(seen.Announced != "" && !CheckPin(seen.Announced, pin.SPKI)) {
			return PeerChanged
		}
		return PeerKnown
	}
	if seen.Announced != "" && seen.Presented != "" && CheckPin(seen.Announced, seen.Presented) {
		return PeerFirstSight
	}
	return PeerUnpinnable
}

// Asks is whether a client must ask its user in this state (L-19.6-1).
func (s PeerState) Asks() bool {
	return s == PeerUnpinnable || s == PeerChanged || s == PeerDowngraded || s == PeerUnprotected
}

// Reason is what is wrong, in words a user reads (L-19.6-3); "" in the states that do not ask.
func (s PeerState) Reason() string {
	switch s {
	case PeerUnpinnable:
		return "This peer shows no fingerprint for its certificate, or its certificate is not the one it announces."
	case PeerChanged:
		return "This peer's certificate is not the one pinned for it: it was renewed, or something else answers in its place."
	case PeerDowngraded:
		return "This peer used to encrypt its connections and now answers in plain HTTP."
	case PeerUnprotected:
		return "This peer does not encrypt: the file and the grant cross the network in the clear, to anyone who listens."
	}
	return ""
}

// PeerPinStore is where a client keeps its peer pins, per console profile (SPEC.md § 19.6): a pin
// belongs to a peer's uid, never to an address (L-19.6-6). A client lets its user list them and
// forget one (L-19.6-7).
type PeerPinStore interface {
	// Pin is the pin of a uid, or nil.
	Pin(uid string) (*PeerPin, error)
	// Pins lists the pins by uid.
	Pins() (map[string]PeerPin, error)
	// Save keeps a pin in place of any former one.
	Save(uid string, pin PeerPin) error
	// Forget removes a pin: the peer is back in First sight or Unprotected.
	Forget(uid string) error
}

// MemoryPeerPinStore keeps peer pins in memory.
type MemoryPeerPinStore struct {
	mu   sync.Mutex
	pins map[string]PeerPin
}

// Pin implements PeerPinStore.
func (s *MemoryPeerPinStore) Pin(uid string) (*PeerPin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pins[uid]; ok {
		return &p, nil
	}
	return nil, nil
}

// Pins implements PeerPinStore.
func (s *MemoryPeerPinStore) Pins() (map[string]PeerPin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]PeerPin, len(s.pins))
	for k, v := range s.pins {
		out[k] = v
	}
	return out, nil
}

// Save implements PeerPinStore.
func (s *MemoryPeerPinStore) Save(uid string, pin PeerPin) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pins == nil {
		s.pins = map[string]PeerPin{}
	}
	s.pins[uid] = pin
	return nil
}

// Forget implements PeerPinStore.
func (s *MemoryPeerPinStore) Forget(uid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pins, uid)
	return nil
}

// ValidPeerSPKI is whether s is a fingerprint a peer announces: 64 digits of lower-case hex
// (L-19.5-3).
func ValidPeerSPKI(s string) bool {
	return SHA256Pattern.MatchString(s)
}
