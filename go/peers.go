// SPDX-License-Identifier: MIT

package lantern

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Mirrors, grants and peers (SPEC.md § 19): what a client checks of a mirror's address, what a
// grant says and whether it verifies, and the addresses a peer is reached at. A file comes from a
// mirror or a peer only by its hash: whatever they serve is checked by its size and SHA-256 before
// anything is kept (L-19.1-1), and they get no credential of the server (L-19.1-2).

// GrantPurpose is a grant's purpose (SPEC.md § 19.3). GrantLimit is its longest text (§ 13) and
// GrantLifetimeLimit its longest life in seconds (§ 19.3). MirrorsLimit is a file's mirrors at most
// (§ 19.2). GrantHeader is the header a peer reads a grant from (§ 19.4).
const (
	GrantPurpose       = "lantern-grant-1"
	GrantLimit         = 1024
	GrantLifetimeLimit = 900
	MirrorsLimit       = 8
	GrantHeader        = "Lantern-Grant"
)

// GrantPayload is what a grant says (SPEC.md § 19.3).
type GrantPayload struct {
	Exp     int64
	Purpose string
	SHA256  string
	Size    int64
	UID     string
}

// MakeGrantPayload is a grant's payload: the UTF-8 bytes of the object with these keys in this
// order and no space (SPEC.md § 19.3).
func MakeGrantPayload(uid, sha256 string, size, exp int64) ([]byte, error) {
	if !SHA256Pattern.MatchString(sha256) {
		return nil, fmt.Errorf("lantern: sha256 is 64 lower-case hex digits")
	}
	if size < 0 || size > MaxIJSONInteger || exp < 0 || exp > MaxIJSONInteger {
		return nil, fmt.Errorf("lantern: size and exp are integers from 0 to 2^53-1")
	}
	quoted, err := json.Marshal(uid)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf(`{"exp":%d,"purpose":"%s","sha256":"%s","size":%d,"uid":%s}`, exp, GrantPurpose, sha256, size, quoted)), nil
}

// SignGrant is a grant signed by a server's grant key: "<payload>.<signature>", each in base64url
// without padding.
func SignGrant(key ed25519.PrivateKey, uid, sha256 string, size, exp int64) (string, error) {
	payload, err := MakeGrantPayload(uid, sha256, size, exp)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(payload) + "." + enc.EncodeToString(ed25519.Sign(key, payload)), nil
}

// GrantContents is a grant's payload as it reads, unverified; nil when it is not of a grant's
// form. Only the canonical bytes are a grant: another spelling of the same object is not.
func GrantContents(grant string) *GrantPayload {
	if len(grant) > GrantLimit {
		return nil
	}
	body, sig, ok := strings.Cut(grant, ".")
	if !ok || len(sig) != 86 || !base64url(body) || !base64url(sig) {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil
	}
	doc, err := LoadJSON(payload, LoadOptions{Limit: GrantLimit, Where: "grant"})
	if err != nil {
		return nil
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil
	}
	exp, okExp := obj["exp"].(json.Number)
	size, okSize := obj["size"].(json.Number)
	purpose, _ := obj["purpose"].(string)
	sha, okSha := obj["sha256"].(string)
	uid, okUID := obj["uid"].(string)
	if !okExp || !okSize || !okSha || !okUID || purpose != GrantPurpose || !SHA256Pattern.MatchString(sha) {
		return nil
	}
	e, err1 := exp.Int64()
	s, err2 := size.Int64()
	if err1 != nil || err2 != nil {
		return nil
	}
	canonical, err := MakeGrantPayload(uid, sha, s, e)
	if err != nil || string(canonical) != string(payload) {
		return nil
	}
	return &GrantPayload{Exp: e, Purpose: purpose, SHA256: sha, Size: s, UID: uid}
}

func base64url(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return s != ""
}

// VerifyGrant is the payload of a grant that verifies (SPEC.md § 19.4): signed by the grant key of
// the server whose uid it names, among keys (uid → its handshake's peers.key, in base64), and not
// expired at now (Unix seconds); nil otherwise. The signature is checked as L-8.4-4 asks.
func VerifyGrant(grant string, keys map[string]string, now int64) *GrantPayload {
	doc := GrantContents(grant)
	if doc == nil {
		return nil
	}
	given, ok := keys[doc.UID]
	if !ok {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(given)
	if err != nil || len(key) != ed25519.PublicKeySize || doc.Exp < now {
		return nil
	}
	body, sig, _ := strings.Cut(grant, ".")
	payload, err1 := base64.RawURLEncoding.DecodeString(body)
	signature, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil || !VerifyEd25519(key, payload, signature) {
		return nil
	}
	return doc
}

// GrantKey is the 32 bytes of a handshake's peers.key, or nil when it is not one.
func GrantKey(peers *HandshakePeers) []byte {
	if peers == nil {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(peers.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return key
}

// peerAddr is host as an address: IPv6 in brackets or not, without its interface's zone, an IPv4
// one that a socket bound to "::" shows as ::ffff:a.b.c.d as that IPv4 one. False for a name.
func peerAddr(host string) (netip.Addr, bool) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 { // an interface's zone
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// IsPrivateAddress is whether host (an address, IPv6 in brackets or not) is of a private network:
// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 or fe80::/10 (SPEC.md § 19.2). A name is
// not: what it resolves to is not known here. Nor is an address of a link between two devices
// (§ 19.8, IsLinkAddress), where plain HTTP is never spoken.
func IsPrivateAddress(host string) bool {
	addr, ok := peerAddr(host)
	if !ok {
		return false
	}
	if addr.Is4() {
		return addr.IsPrivate()
	}
	b := addr.As16()
	return b[0]&0xfe == 0xfc || b[0] == 0xfe && b[1]&0xc0 == 0x80
}

// PeerAddressKind is where a peer's address stands (SPEC.md § 19.2, § 19.8).
type PeerAddressKind string

// AddressLoopback is loopback, AddressPrivate a private network of § 19.2, AddressLink a link
// between two devices (169.254.0.0/16, § 19.8) and AddressElsewhere any other address. AddressNone
// is for what is no address: a name, which a resolver could point anywhere.
const (
	AddressNone      PeerAddressKind = ""
	AddressLoopback  PeerAddressKind = "loopback"
	AddressPrivate   PeerAddressKind = "private"
	AddressLink      PeerAddressKind = "link"
	AddressElsewhere PeerAddressKind = "elsewhere"
)

// linkNetwork is where the addresses of a link between two devices are (SPEC.md § 19.8, RFC 3927):
// one of a device's networks, where a peer speaks HTTPS alone.
var linkNetwork = netip.MustParsePrefix("169.254.0.0/16")

// PeerAddress is where a peer's address stands (SPEC.md § 19.2, § 19.8); AddressNone for a name.
// Test vectors: vectors/peer-links.json.
func PeerAddress(host string) PeerAddressKind {
	addr, ok := peerAddr(host)
	switch {
	case !ok:
		return AddressNone
	case addr.IsLoopback():
		return AddressLoopback
	case IsPrivateAddress(host):
		return AddressPrivate
	case linkNetwork.Contains(addr):
		return AddressLink
	}
	return AddressElsewhere
}

// IsLinkAddress is whether host is an address of a link between two devices (SPEC.md § 19.8,
// 169.254.0.0/16): HTTPS alone.
func IsLinkAddress(host string) bool { return PeerAddress(host) == AddressLink }

// PeerLinkVerdict is what a client does of a peer before § 19.6's states (SPEC.md § 19.8).
type PeerLinkVerdict string

// PeerLinkRefuse refuses the peer, with no question to its user and no pin used or kept
// (L-19.8-2). PeerLinkStates goes on to § 19.6 and § 27.5 as they are.
const (
	PeerLinkRefuse PeerLinkVerdict = "refuse"
	PeerLinkStates PeerLinkVerdict = "states"
)

// PeerOverLink is what a client does of a peer at address before § 19.6's states (SPEC.md § 19.8):
// PeerLinkRefuse for one that answers plain HTTP on a link between two devices (L-19.8-2),
// PeerLinkStates otherwise.
func PeerOverLink(address string, tls bool) PeerLinkVerdict {
	if IsLinkAddress(address) && !tls {
		return PeerLinkRefuse
	}
	return PeerLinkStates
}

// NearPeer is whether a peer at address is one of this device's networks to a client: a private
// network (or loopback, PlainHTTPToPeer), or, when its user opened or joined a link between two
// devices (link, off unless the app says so: L-19.8-3), an address of that link over HTTPS
// (L-19.8-1, L-19.8-2).
func NearPeer(address string, tls, link bool) bool {
	return PlainHTTPToPeer(address) || link && tls && IsLinkAddress(address)
}

// PlainHTTPToPeer is whether plain HTTP may go to host: a private network's (SPEC.md § 19.2), or
// loopback (§ 2, for testing); never an address of a link between two devices (L-19.8-2).
func PlainHTTPToPeer(host string) bool {
	return IsPrivateAddress(host) || IsLoopback(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
}

// MirrorAllowed is whether a client may read a mirror at address (SPEC.md § 19.2, L-19.2-1):
// absolute, https, or http at an address of a private network (or loopback, as § 2 allows for
// testing); no credentials, no fragment.
func MirrorAllowed(address string) bool {
	if len(address) > 4096 {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Fragment != "" || strings.Contains(address, "#") || u.Hostname() == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return PlainHTTPToPeer(u.Hostname())
	}
	return false
}

// UsableMirrors are the mirrors of a file a client may read, at most 8 (SPEC.md § 19.2); the
// others are passed by.
func UsableMirrors(mirrors []Mirror) []string {
	var out []string
	for i, m := range mirrors {
		if i >= MirrorsLimit {
			break
		}
		if MirrorAllowed(m.URL) {
			out = append(out, m.URL)
		}
	}
	return out
}

// Peer is a peer found on the LAN (SPEC.md § 19.5): where it serves, and whose grants it takes.
type Peer struct {
	Address string
	Port    int
	Base    string
	TLS     bool
	// UID is the peer's own uid (SPEC.md § 19.5, L-19.5-4 to 6): from its reply or the uid= of its
	// DNS-SD record, never from the instance name, Name or the address. "" when the peer cannot be
	// identified (an older peer, a uid that is not a UUID, or two that disagree): it has no pin, and
	// only "trust once" or "refuse" (L-19.6-10).
	UID     string
	Name    string
	Slots   int
	Servers []string
	// SPKI is the fingerprint of the certificate the peer announces (SPEC.md § 19.5, § 19.6): 64
	// digits of lower-case hex, "" when it announces none (plain HTTP, or an older peer).
	SPKI string
	// URL is "<scheme>://<address>:<port><base>": where its route is.
	URL string
}

// PeerURL is a peer's base URL: plain HTTP only at an address of a private network (L-19.4-6).
func PeerURL(address string, port int, base string, tls bool) (string, error) {
	if !tls && !PlainHTTPToPeer(address) {
		return "", fmt.Errorf("lantern: %s: a grant goes over plain HTTP only to a private network (SPEC.md § 19.4)", address)
	}
	scheme := "http"
	if tls {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), strconv.Itoa(port)) + strings.TrimRight(base, "/"), nil
}

// BlobURL is the address of a file on a peer: "<peer base>/v1/blobs/sha256/<hex>".
func BlobURL(peer, sha256 string) (string, error) {
	if !SHA256Pattern.MatchString(sha256) {
		return "", fmt.Errorf("lantern: sha256 is 64 lower-case hex digits")
	}
	return strings.TrimRight(peer, "/") + "/v1/blobs/sha256/" + sha256, nil
}

var peerUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsPeerUID reports whether s is the form of a peer's uid (SPEC.md § 4.2, § 19.5): a UUID in lower case.
func IsPeerUID(s string) bool { return peerUIDPattern.MatchString(s) }

// PeerIdentity is the uid of a peer found by DNS-SD (SPEC.md § 19.5, L-19.5-5, L-19.5-6): the TXT
// key uid (txt, hasTXT when the record has the key), or when the record has none the uid of a reply
// from the peer's address (reply, "" when none was asked or given). "" when the peer cannot be
// identified: a record whose uid is not a UUID, a record and a reply that disagree, or no uid at
// all. The instance name is a label, and is no argument here. Test vectors:
// vectors/peer-pinning.json, "identity".
func PeerIdentity(txt string, hasTXT bool, reply string) string {
	if !hasTXT {
		if IsPeerUID(reply) {
			return reply
		}
		return ""
	}
	if !IsPeerUID(txt) {
		return ""
	}
	if reply == "" || reply == txt {
		return txt
	}
	return ""
}
