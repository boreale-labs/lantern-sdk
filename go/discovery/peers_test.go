// SPDX-License-Identifier: MIT

package discovery_test

import (
	"net"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/discovery"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

const peerReply = `{"schema":1,"lantern":"peer","uid":"0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3","name":"Lea's Switch","port":47116,"base":"/lantern","tls":false,"slots":2,"servers":["s1","s2"]}`

func TestReadPeerReply(t *testing.T) {
	p := discovery.ReadPeerReply([]byte(peerReply), "192.168.1.30")
	if p == nil || p.URL != "http://192.168.1.30:47116/lantern" || p.Slots != 2 || len(p.Servers) != 2 || p.Name != "Lea's Switch" {
		t.Fatalf("%+v", p)
	}
	bad := map[string]string{
		"a server's":        strings.Replace(peerReply, `"peer"`, `"server"`, 1),
		"newer schema":      strings.Replace(peerReply, `"schema":1`, `"schema":2`, 1),
		"no slots":          strings.Replace(peerReply, `"slots":2`, `"slots":0`, 1),
		"nine slots":        strings.Replace(peerReply, `"slots":2`, `"slots":9`, 1),
		"port 0":            strings.Replace(peerReply, `47116`, `0`, 1),
		"a base with ?":     strings.Replace(peerReply, `/lantern`, `/l?x`, 1),
		"servers not text":  strings.Replace(peerReply, `["s1","s2"]`, `[1]`, 1),
		"tls not a boolean": strings.Replace(peerReply, `"tls":false`, `"tls":"no"`, 1),
		"not JSON":          "peer",
		"too long":          peerReply[:len(peerReply)-1] + strings.Repeat(" ", 1300) + "}",
	}
	for name, doc := range bad {
		if discovery.ReadPeerReply([]byte(doc), "192.168.1.30") != nil {
			t.Errorf("%s was read", name)
		}
	}
	// plain HTTP from a public address: a grant never goes there (L-19.4-6)
	if discovery.ReadPeerReply([]byte(peerReply), "8.8.8.8") != nil {
		t.Error("a peer at a public address over plain HTTP")
	}
	if discovery.ReadPeerReply([]byte(strings.Replace(peerReply, `"tls":false`, `"tls":true`, 1)), "8.8.8.8") == nil {
		t.Error("a peer over HTTPS")
	}
}

func TestPeerFromTXT(t *testing.T) {
	p := discovery.PeerFromTXT("10.0.0.7", 47116, map[string]string{"servers": "s1,s2", "path": "/lantern", "v": "1", "tls": "0"}, "Console")
	if p == nil || p.URL != "http://10.0.0.7:47116/lantern" || len(p.Servers) != 2 || p.TLS {
		t.Fatalf("%+v", p)
	}
	for _, txt := range []map[string]string{
		{"servers": "s1", "path": "/lantern", "v": "1"},
		{"servers": "s1", "path": "/lantern", "v": "x", "tls": "0"},
		{"servers": "s1", "path": "lantern", "v": "1", "tls": "0"},
	} {
		if discovery.PeerFromTXT("10.0.0.7", 47116, txt, "n") != nil {
			t.Errorf("%v", txt)
		}
	}
}

func TestDiscoverPeersAsksForPeersAndKeepsTheOnesOfAServer(t *testing.T) {
	responder, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP on loopback")
	}
	defer responder.Close()
	port := responder.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		n, from, err := responder.ReadFrom(buf)
		if err != nil || string(buf[:n]) != string(discovery.PeersRequest) {
			return
		}
		other := strings.Replace(strings.Replace(peerReply, `"0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"`, `"5e9a3c70-81d4-4f26-b7a5-3c0e9d12a8f4"`, 1), `["s1","s2"]`, `["s9"]`, 1)
		for _, r := range []string{`{"schema":1,"lantern":"server","uid":"u","name":"n","base":"/api","port":8443,"versions":[1]}`, peerReply, peerReply, other} {
			_, _ = responder.WriteTo([]byte(r), from)
		}
	}()
	peers, err := discovery.DiscoverPeers(t.Context(), []string{"127.0.0.1"}, discovery.Options{Port: port, Timeout: 500 * time.Millisecond})
	if err != nil || len(peers) != 2 {
		t.Fatalf("%+v %v", peers, err)
	}
	if got := discovery.PeersOf(peers, "s1"); len(got) != 1 || got[0].UID != "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3" {
		t.Fatalf("%+v", got)
	}
}

func FuzzReadPeerReply(f *testing.F) {
	f.Add([]byte(peerReply))
	f.Fuzz(func(t *testing.T, data []byte) {
		if p := discovery.ReadPeerReply(data, "10.0.0.1"); p != nil && (p.Port < 1 || p.Port > 65535 || p.Slots < 1 || p.Slots > 8 || !strings.HasPrefix(p.URL, "http")) {
			t.Fatalf("%+v", p)
		}
	})
}

const spkiA = "79315e024cf7f6e0f2553884fd098ac59df2e2a72f139d8e03b6ee62a2d13fd0"

func TestPeerAnnouncesSPKI(t *testing.T) {
	tlsReply := strings.Replace(peerReply, `"tls":false`, `"tls":true,"spki":"`+spkiA+`"`, 1)
	p := discovery.ReadPeerReply([]byte(tlsReply), "192.168.1.30")
	if p == nil || !p.TLS || p.SPKI != spkiA {
		t.Fatalf("%+v", p)
	}
	// an older peer: HTTPS and no fingerprint is read, and announces none
	if p := discovery.ReadPeerReply([]byte(strings.Replace(peerReply, `"tls":false`, `"tls":true`, 1)), "192.168.1.30"); p == nil || p.SPKI != "" {
		t.Fatalf("%+v", p)
	}
	for name, doc := range map[string]string{
		"spki on plain HTTP": strings.Replace(peerReply, `"tls":false`, `"tls":false,"spki":"`+spkiA+`"`, 1),
		"upper case":         strings.Replace(tlsReply, spkiA, strings.ToUpper(spkiA), 1),
		"short":              strings.Replace(tlsReply, spkiA, spkiA[:60], 1),
		"not text":           strings.Replace(tlsReply, `"`+spkiA+`"`, `7`, 1),
	} {
		if discovery.ReadPeerReply([]byte(doc), "192.168.1.30") != nil {
			t.Errorf("%s was read", name)
		}
	}
}

func TestPeerFromTXTSPKI(t *testing.T) {
	txt := map[string]string{"servers": "s1", "path": "/lantern", "v": "1", "tls": "1", "spki": spkiA}
	if p := discovery.PeerFromTXT("10.0.0.7", 47116, txt, "Console"); p == nil || !p.TLS || p.SPKI != spkiA {
		t.Fatalf("%+v", p)
	}
	delete(txt, "spki")
	if p := discovery.PeerFromTXT("10.0.0.7", 47116, txt, "Console"); p == nil || p.SPKI != "" {
		t.Fatalf("%+v", p)
	}
	txt["spki"], txt["tls"] = spkiA, "0"
	if discovery.PeerFromTXT("10.0.0.7", 47116, txt, "Console") != nil {
		t.Error("spki with tls=0")
	}
	txt["tls"], txt["spki"] = "1", "zz"
	if discovery.PeerFromTXT("10.0.0.7", 47116, txt, "Console") != nil {
		t.Error("a fingerprint that is not hex")
	}
}

func TestPeerReplyAndTXTAnnounceSPKI(t *testing.T) {
	a := discovery.PeerAnnouncement{UID: "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3", Name: "Lea's Switch", Port: 47116, Base: "/lantern", TLS: true, SPKI: spkiA, Slots: 2, Servers: []string{"s1"}}
	reply, err := discovery.PeerReply(a)
	if err != nil || !strings.Contains(string(reply), `"spki":"`+spkiA+`"`) {
		t.Fatalf("%s %v", reply, err)
	}
	p := discovery.ReadPeerReply(reply, "192.168.1.30")
	if p == nil || p.SPKI != spkiA || p.UID != "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3" || !p.TLS {
		t.Fatalf("what a peer says is not what a client reads: %+v", p)
	}
	txt, err := discovery.PeerTXT(a)
	if err != nil || strings.Join(txt, " ") != "uid=0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3 servers=s1 path=/lantern v=1 tls=1 spki="+spkiA {
		t.Fatalf("%v %v", txt, err)
	}
	plain := a
	plain.TLS, plain.SPKI = false, ""
	if r, err := discovery.PeerReply(plain); err != nil || strings.Contains(string(r), "spki") {
		t.Fatalf("%s %v", r, err)
	}
	if txt, _ := discovery.PeerTXT(plain); strings.Contains(strings.Join(txt, " "), "spki") {
		t.Fatalf("%v", txt)
	}
	// HTTPS without its fingerprint, and a fingerprint without HTTPS, are not announced (L-19.5-3)
	noKey, withKey := a, plain
	noKey.SPKI, withKey.SPKI = "", spkiA
	for _, bad := range []discovery.PeerAnnouncement{noKey, withKey} {
		if _, err := discovery.PeerReply(bad); err == nil {
			t.Errorf("%+v", bad)
		}
		if _, err := discovery.PeerTXT(bad); err == nil {
			t.Errorf("%+v", bad)
		}
	}
}

// The vectors of SPEC.md § 19.5 (vectors/peer-pinning.json, "identity"): a peer's uid is the record's
// or a reply's, never the instance name (L-19.5-4 to 6).
// L-19.5-5
func TestPeerIdentityVectors(t *testing.T) {
	var v struct {
		Identity []struct {
			Name     string  `json:"name"`
			Instance string  `json:"instance"`
			TXTUID   *string `json:"txt_uid"`
			ReplyUID *string `json:"reply_uid"`
			UID      *string `json:"uid"`
		} `json:"identity"`
	}
	testutil.Vectors(t, "peer-pinning", &v)
	if len(v.Identity) == 0 {
		t.Fatal("no vectors")
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, c := range v.Identity {
		if got := lantern.PeerIdentity(str(c.TXTUID), c.TXTUID != nil, str(c.ReplyUID)); got != str(c.UID) {
			t.Errorf("%s: PeerIdentity = %q, want %q", c.Name, got, str(c.UID))
		}
		txt := map[string]string{"servers": "s1", "path": "/lantern", "v": "1", "tls": "0"}
		if c.TXTUID != nil {
			txt["uid"] = *c.TXTUID
		}
		p := discovery.PeerFromTXTWithReply("10.0.0.7", 47116, txt, c.Instance, str(c.ReplyUID))
		if p == nil || p.UID != str(c.UID) || p.Name != c.Instance {
			t.Errorf("%s: %+v, want uid %q and the instance as its name only", c.Name, p, str(c.UID))
		}
	}
}

func TestReadPeerReplyWithoutAUUIDIsAPeerWithNoUID(t *testing.T) {
	for _, uid := range []string{"p1", "0B6F1D4E-52A7-4C1B-9E30-7D2C8A41F6B3", ""} {
		doc := strings.Replace(peerReply, `"`+"0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3"+`"`, `"`+uid+`"`, 1)
		if p := discovery.ReadPeerReply([]byte(doc), "192.168.1.30"); p == nil || p.UID != "" {
			t.Errorf("uid %q: %+v, want a peer with no uid", uid, p)
		}
	}
}

func TestPeerAnnouncesItsUIDAndOnlyAUUID(t *testing.T) {
	a := discovery.PeerAnnouncement{UID: "0b6f1d4e-52a7-4c1b-9e30-7d2c8a41f6b3", Name: "Lea's Switch", Port: 47116, Base: "/lantern", Slots: 1}
	txt, err := discovery.PeerTXT(a)
	if err != nil || txt[0] != "uid="+a.UID {
		t.Fatalf("%v %v", txt, err)
	}
	if p := discovery.PeerFromTXT("10.0.0.7", 47116, map[string]string{"uid": a.UID, "path": a.Base, "v": "1", "tls": "0"}, "x"); p == nil || p.UID != a.UID {
		t.Fatalf("a client does not read what a peer announces: %+v", p)
	}
	for _, uid := range []string{"p1", "", "Lea's Switch"} {
		a.UID = uid
		if _, err := discovery.PeerTXT(a); err == nil {
			t.Errorf("uid %q announced in a record", uid)
		}
		if _, err := discovery.PeerReply(a); err == nil {
			t.Errorf("uid %q announced in a reply", uid)
		}
	}
}

// L-19.8-2: a reply that says plain HTTP from an address of a link between two devices (SPEC.md
// § 19.8) is not read: plain HTTP is never spoken there. One that says HTTPS is a hint as any other;
// the client asks it only once its user opened the link (client.Options.PeerLinks, L-19.8-3).
func TestL19_8_2APlainReplyFromALinkIsNotRead(t *testing.T) {
	for _, address := range []string{"169.254.12.34", "169.254.0.1", "169.254.255.254"} {
		if discovery.ReadPeerReply([]byte(peerReply), address) != nil {
			t.Errorf("a plain peer at %s was read", address)
		}
		if discovery.PeerFromTXT(address, 47116, map[string]string{"servers": "s1", "path": "/lantern", "v": "1", "tls": "0"}, "Lea's Switch") != nil {
			t.Errorf("a plain advertisement at %s was read", address)
		}
	}
	if discovery.ReadPeerReply([]byte(peerReply), "192.168.1.20") == nil {
		t.Error("a plain peer of a home's network was not read")
	}
	secure := strings.Replace(peerReply, `"tls":false`, `"tls":true,"spki":"`+strings.Repeat("ab", 32)+`"`, 1)
	if p := discovery.ReadPeerReply([]byte(secure), "169.254.12.34"); p == nil || p.URL != "https://169.254.12.34:47116/lantern" || !p.TLS {
		t.Errorf("an HTTPS peer of a link: %+v", p)
	}
}
