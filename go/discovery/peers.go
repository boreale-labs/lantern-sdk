// SPDX-License-Identifier: MIT

package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// PeersRequest is the datagram that also asks the peers of the network (SPEC.md § 19.5). A peer
// answers only such a datagram, unicast. A client looks for peers at most once a minute and reads
// a file from at most 2 peers at once (L-19.5-2).
var PeersRequest = []byte(`{"schema":1,"lantern":"discover","peers":true}`)

// PeerServiceType is the DNS-SD service type of peers (SPEC.md § 19.5).
const PeerServiceType = "_lantern-peer._tcp"

// ReadPeerReply reads a peer's reply (SPEC.md § 19.5), or nil when it is not one this library
// reads: above 1200 bytes, not UTF-8 JSON, of a newer schema, not a peer's, with a field not of
// its form, or plain HTTP from an address outside a private network (a grant never goes there,
// L-19.4-6). A reply whose uid is not a UUID in lower case is a peer the client cannot identify
// (L-19.5-5): it is read, with UID "". A hint, as any reply.
func ReadPeerReply(data []byte, address string) *lantern.Peer {
	if len(data) > lantern.MaxDatagram {
		return nil
	}
	doc, err := lantern.LoadJSON(data, lantern.LoadOptions{Limit: lantern.MaxDatagram, Where: "peer reply"})
	if err != nil {
		return nil
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil
	}
	schema, ok := integer(obj["schema"])
	if !ok || schema < 1 || schema > lantern.Schema {
		return nil
	}
	uid, okUID := obj["uid"].(string)
	if len(uid) > 64 {
		okUID = false
	}
	if !lantern.IsPeerUID(uid) { // a reply whose uid is not a UUID is a peer it cannot identify (L-19.5-5)
		uid = ""
	}
	name, okName := obj["name"].(string)
	base, _ := obj["base"].(string)
	tls, okTLS := obj["tls"].(bool)
	port, okPort := integer(obj["port"])
	slots, okSlots := integer(obj["slots"])
	list, okList := obj["servers"].([]any)
	spki, hasSPKI := obj["spki"]
	if obj["lantern"] != "peer" || !okUID || !okName || !baseOK(base) || !okTLS ||
		!okPort || port < 1 || port > 65535 || !okSlots || slots < 1 || slots > 8 || !okList || len(list) > 16 {
		return nil
	}
	servers := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok || len(s) > 64 {
			return nil
		}
		servers = append(servers, s)
	}
	announced := ""
	if hasSPKI { // only a peer that speaks HTTPS gives one, as 64 digits of lower-case hex (L-19.5-3)
		announced, _ = spki.(string)
		if !tls || !lantern.ValidPeerSPKI(announced) {
			return nil
		}
	}
	p := peer(address, int(port), base, tls, uid, name, int(slots), servers)
	if p != nil {
		p.SPKI = announced
	}
	return p
}

func peer(address string, port int, base string, tls bool, uid, name string, slots int, servers []string) *lantern.Peer {
	url, err := lantern.PeerURL(address, port, base, tls)
	if err != nil {
		return nil
	}
	return &lantern.Peer{
		Address: address, Port: port, Base: base, TLS: tls, UID: uid, Slots: slots, Servers: servers, URL: url,
		Name: strings.ReplaceAll(lantern.Printable(name, lantern.MaxName), "\n", " "),
	}
}

// PeerFromTXT reads a peer's DNS-SD advertisement (SPEC.md § 19.5: `uid=`, `servers=`, `path=`,
// `v=1`, `tls=0|1`), or nil when it is not one this library reads. A peer's slots are not
// advertised: one is assumed. txt maps the record's keys to their values; name is the instance's,
// a label for people and never the peer's uid (L-19.5-4, L-19.5-5). A record with no usable `uid`
// gives a peer with UID "" (see PeerFromTXTWithReply).
func PeerFromTXT(address string, port int, txt map[string]string, name string) *lantern.Peer {
	return PeerFromTXTWithReply(address, port, txt, name, "")
}

// PeerFromTXTWithReply is PeerFromTXT for a client that asked the peer's address with a datagram
// (SPEC.md § 4.1): replyUID is the uid of the reply that came from it, "" when none. The peer's UID is
// the record's, or the reply's when the record has none; "" when it cannot be identified, that is when
// the record's is not a UUID or the record and the reply disagree (L-19.5-5, L-19.5-6).
func PeerFromTXTWithReply(address string, port int, txt map[string]string, name, replyUID string) *lantern.Peer {
	servers, path := txt["servers"], txt["path"]
	if v, err := strconv.Atoi(txt["v"]); err != nil || v < 1 || !baseOK(path) || port < 1 || port > 65535 {
		return nil
	}
	if txt["tls"] != "0" && txt["tls"] != "1" {
		return nil
	}
	var list []string
	for _, s := range strings.Split(servers, ",") {
		if s != "" {
			if len(s) > 64 || len(list) == 16 {
				return nil
			}
			list = append(list, s)
		}
	}
	announced, hasSPKI := txt["spki"]
	if hasSPKI && (txt["tls"] != "1" || !lantern.ValidPeerSPKI(announced)) { // only with tls=1, as L-19.5-3 says
		return nil
	}
	recorded, hasUID := txt["uid"]
	p := peer(address, port, path, txt["tls"] == "1", lantern.PeerIdentity(recorded, hasUID, replyUID), name, 1, list)
	if p != nil {
		p.SPKI = announced
	}
	return p
}

// PeerAnnouncement is what a peer says of itself (SPEC.md § 19.5): its own uid, its name, where it
// serves, whether it speaks HTTPS and, when it does, SPKI, the fingerprint of the certificate it
// serves (SPEC.md § 5.3: 64 digits of lower-case hex, L-19.5-3). Servers are the uids of the servers
// whose grants it takes.
type PeerAnnouncement struct {
	UID     string
	Name    string
	Port    int
	Base    string
	TLS     bool
	SPKI    string
	Slots   int
	Servers []string
}

func (a PeerAnnouncement) check() error {
	switch {
	case !lantern.IsPeerUID(a.UID) || a.Name == "":
		return fmt.Errorf("lantern: a peer has a uid (a UUID in lower case, L-19.5-4) and a name")
	case a.Port < 1 || a.Port > 65535 || !baseOK(a.Base):
		return fmt.Errorf("lantern: a peer's port is 1 to 65535 and its base a path")
	case a.Slots < 1 || a.Slots > 8 || len(a.Servers) > 16:
		return fmt.Errorf("lantern: a peer has 1 to 8 slots and 16 servers at most")
	case a.TLS && !lantern.ValidPeerSPKI(a.SPKI):
		return fmt.Errorf("lantern: a peer that speaks HTTPS gives the fingerprint of its certificate (L-19.5-3)")
	case !a.TLS && a.SPKI != "":
		return fmt.Errorf("lantern: a peer that speaks plain HTTP gives no fingerprint (L-19.5-3)")
	}
	for _, s := range a.Servers {
		if len(s) > 64 {
			return fmt.Errorf("lantern: a server's uid is 64 characters at most")
		}
	}
	return nil
}

// PeerReply is the datagram a peer answers a PeersRequest with, unicast (SPEC.md § 19.5), and only
// when the peer is on (L-19.5-1). `spki` is in it when the peer speaks HTTPS.
func PeerReply(a PeerAnnouncement) ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	servers := a.Servers
	if servers == nil {
		servers = []string{}
	}
	doc := struct {
		Schema  int      `json:"schema"`
		Lantern string   `json:"lantern"`
		UID     string   `json:"uid"`
		Name    string   `json:"name"`
		Port    int      `json:"port"`
		Base    string   `json:"base"`
		TLS     bool     `json:"tls"`
		Slots   int      `json:"slots"`
		Servers []string `json:"servers"`
		SPKI    string   `json:"spki,omitempty"`
	}{lantern.Schema, "peer", a.UID, a.Name, a.Port, a.Base, a.TLS, a.Slots, servers, a.SPKI}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if len(out) > lantern.MaxDatagram {
		return nil, fmt.Errorf("lantern: a peer's reply is %d bytes at most", lantern.MaxDatagram)
	}
	return out, nil
}

// PeerTXT is the TXT record of a peer's DNS-SD advertisement as `_lantern-peer._tcp` (SPEC.md
// § 19.5): `uid=` (L-19.5-4), `servers=`, `path=`, `v=1`, `tls=0|1` and, with tls=1, `spki=`.
func PeerTXT(a PeerAnnouncement) ([]string, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	tls := "0"
	if a.TLS {
		tls = "1"
	}
	txt := []string{"uid=" + a.UID, "servers=" + strings.Join(a.Servers, ","), "path=" + a.Base, "v=1", "tls=" + tls}
	if a.TLS {
		txt = append(txt, "spki="+a.SPKI)
	}
	return txt, nil
}

// DiscoverPeers sends the datagram that asks for peers to each of addresses and gathers their
// replies for Timeout; each peer once, by uid and address. Keep the peers whose Servers hold the
// uid of the server the files come from.
func DiscoverPeers(ctx context.Context, addresses []string, opts Options) ([]lantern.Peer, error) {
	return gather(ctx, addresses, opts, PeersRequest, ReadPeerReply, func(p lantern.Peer) [2]string { return [2]string{p.UID, p.Address} })
}

// PeersOf are the peers that take a server's grants (SPEC.md § 19.5): those whose servers hold uid.
func PeersOf(peers []lantern.Peer, uid string) []lantern.Peer {
	var out []lantern.Peer
	for _, p := range peers {
		for _, s := range p.Servers {
			if s == uid {
				out = append(out, p)
				break
			}
		}
	}
	return out
}
