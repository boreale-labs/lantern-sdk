// SPDX-License-Identifier: MIT

package lantern

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// offlineVectors is what this package reads of spec/vectors/offline.json; the holders' part is in server's tests.
type offlineVectors struct {
	Time     int64  `json:"time"`
	UID      string `json:"uid"`
	Lifetime int64  `json:"lifetime"`
	Key      struct {
		Seed   string `json:"seed"`
		Public []byte `json:"public_key"`
	} `json:"key"`
	Permit string `json:"permit"`
	Trees  []struct {
		Files  []string `json:"files"`
		Root   string   `json:"root"`
		Proofs []string `json:"proofs"`
	} `json:"trees"`
	Permits []struct {
		Name      string   `json:"name"`
		Permit    string   `json:"permit"`
		Files     []string `json:"files"`
		DeviceKey []byte   `json:"device_key"`
		Problem   *string  `json:"problem"`
	} `json:"permits"`
	Requests []struct {
		Withdrawn json.RawMessage `json:"withdrawn"`
	} `json:"requests"`
	Cards []struct {
		Name      string  `json:"name"`
		Card      string  `json:"card"`
		Peer      *string `json:"peer"`
		Presented *string `json:"presented_spki"`
		Vouched   bool    `json:"vouched_for"`
	} `json:"cards"`
	Server []struct {
		Status int        `json:"status"`
		Code   string     `json:"code"`
		Does   ServerStep `json:"does"`
	} `json:"server"`
	Holders []struct {
		Status   int        `json:"status"`
		SignedAt int64      `json:"signed_at"`
		Date     int64      `json:"date"`
		Again    bool       `json:"again"`
		Does     HolderStep `json:"does"`
	} `json:"holders"`
}

func readOfflineVectors(t *testing.T) *offlineVectors {
	t.Helper()
	v := &offlineVectors{}
	testutil.Vectors(t, "offline", v)
	if len(v.Trees) == 0 || len(v.Permits) == 0 || len(v.Cards) == 0 || len(v.Server) == 0 || len(v.Holders) == 0 {
		t.Fatal("no vector")
	}
	return v
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// A permit's list and its tree (L-27.4-4).
func TestOfflineTrees(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for _, c := range readOfflineVectors(t).Trees {
		if got := FilesRoot(c.Files); got != c.Root {
			t.Errorf("%d files: root %s, want %s", len(c.Files), got, c.Root)
		}
		for i, sha := range c.Files {
			proof, err := FileProof(c.Files, sha)
			if err != nil || proof != c.Proofs[i] {
				t.Errorf("%d files, %d: %q %v, want %q", len(c.Files), i, proof, err, c.Proofs[i])
			}
			place, path, ok := ReadProof(c.Proofs[i])
			count := int64(len(c.Files))
			if !ok || place != int64(i) || !ProofLeads(sha, place, count, path, c.Root) || ProofLeads(zero, place, count, path, c.Root) {
				t.Errorf("%d files, %d: the proof does not lead to its root alone", len(c.Files), i)
			}
		}
		if _, err := FileProof(c.Files, zero); err == nil {
			t.Error("a proof of a file that is not listed")
		}
	}
	for _, wrong := range []string{"", "0", "01;path=::", "0;path=:AA==:", "0;path=:A:", "-1;path=::", strings.Repeat("1", 2000)} {
		if _, _, ok := ReadProof(wrong); ok {
			t.Errorf("%.20q was read as a proof", wrong)
		}
	}
}

// What a client keeps (L-27.2-2), what it sends to a console (L-27.5-7, L-27.5-8), and what it does of an answer
// (L-27.6-1, L-27.6-2, L-27.6-5).
func TestOfflineClientVectors(t *testing.T) {
	v := readOfflineVectors(t)
	for _, c := range v.Permits {
		err := CheckPermit(c.Permit, c.Files, PermitTerms{UID: v.UID, Key: v.Key.Public, DeviceKey: c.DeviceKey, Lifetime: v.Lifetime, Now: v.Time})
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != str(c.Problem) {
			t.Errorf("%s: %q, want %q", c.Name, got, str(c.Problem))
		}
	}
	for _, c := range v.Cards {
		if got := VouchedFor(c.Card, v.UID, v.Key.Public, str(c.Peer), str(c.Presented), v.Time); got != c.Vouched {
			t.Errorf("card, %s: %v", c.Name, got)
		}
	}
	for _, c := range v.Server {
		if got := WithoutServer(c.Status, c.Code); got != c.Does {
			t.Errorf("the server said %d %s: %s, want %s", c.Status, c.Code, got, c.Does)
		}
		if c.Status != 0 && ErasesPermit(&ProblemError{Status: c.Status, Code: c.Code}) != (c.Does == ErasePermit) {
			t.Errorf("the server said %d %s: ErasesPermit is wrong", c.Status, c.Code)
		}
	}
	for _, c := range v.Holders {
		if got := AfterHolder(c.Status, c.SignedAt, c.Date, c.Again); got != c.Does {
			t.Errorf("a holder said %d (signed at %d, date %d, again %v): %s, want %s", c.Status, c.SignedAt, c.Date, c.Again, got, c.Does)
		}
	}
}

// The statements of the vectors are made again, to the byte.
func TestOfflineStatements(t *testing.T) {
	v := readOfflineVectors(t)
	seed, err := hex.DecodeString(v.Key.Seed)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	p := ReadPermit(v.Permit, v.UID, v.Key.Public)
	if p == nil {
		t.Fatal("the permit was not read")
	}
	if again, err := SignPermit(key, *p); err != nil || again != v.Permit {
		t.Errorf("another permit: %s %v", again, err)
	}
	c := ReadCard(v.Cards[0].Card, v.UID, v.Key.Public)
	if c == nil {
		t.Fatal("the card was not read")
	}
	if again, err := SignCard(key, *c); err != nil || again != v.Cards[0].Card {
		t.Errorf("another card: %s %v", again, err)
	}
	raw := v.Requests[0].Withdrawn
	w := ReadWithdrawn(raw, v.UID, v.Key.Public)
	if w == nil {
		t.Fatal("what was withdrawn was not read")
	}
	doc, err := SignWithdrawn(key, v.UID, w)
	if err != nil {
		t.Fatal(err)
	}
	made, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var one, two any
	if json.Unmarshal(raw, &one) != nil || json.Unmarshal(made, &two) != nil || !reflect.DeepEqual(one, two) {
		t.Errorf("another list: %s, want %s", made, raw)
	}
	for _, wrong := range []string{`null`, `[]`, `{}`, strings.Replace(string(raw), `"iat"`, `"iat ":1,"iat"`, 1)} {
		if ReadWithdrawn([]byte(wrong), v.UID, v.Key.Public) != nil {
			t.Errorf("%.40s was read as signed", wrong)
		}
	}
}

// What a client keeps of a server is read again as it was written (L-27.6-8), and never when it is not whole.
func TestKeptPermit(t *testing.T) {
	v := readOfflineVectors(t)
	files := v.Permits[0].Files
	k := NewKeptPermit(v.Permit, v.UID, v.Key.Public, files)
	if k == nil {
		t.Fatal("not kept")
	}
	spki := strings.Repeat("ab", 32)
	k.Mirrors, k.Peers, k.Asked = []OfflineMirror{{URL: "https://north.example.org/lantern"}, {URL: "https://south.example.org", SPKI: &spki}}, true, v.Time
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ReadKeptPermit(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, k) {
		t.Errorf("read %+v, wrote %+v", again, k)
	}
	if !k.Lists(files[0]) || k.Lists(strings.Repeat("0", 64)) || !k.Good(k.Exp-1) || k.Good(k.Exp) {
		t.Error("what it lists, or until when")
	}
	device, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h, err := k.Headers(device, files[0], http.MethodGet, "https://north.example.org/x", "", SignOptions{})
	if err != nil || h.Get(HolderHeader) != NoCertificate || h.Get(PermitHeader) != v.Permit ||
		!strings.Contains(h.Get("Signature-Input"), `("@method" "@target-uri" "lantern-permit" "lantern-proof" "lantern-holder")`) {
		t.Errorf("%v %v", h, err)
	}
	if _, err := k.Headers(device, strings.Repeat("0", 64), http.MethodGet, "https://north.example.org/x", "", SignOptions{}); err == nil {
		t.Error("headers for a file that is not listed")
	}
	text := string(raw)
	for name, wrong := range map[string]string{
		"a newer schema":    strings.Replace(text, `"schema":1`, `"schema":2`, 1),
		"a file less":       strings.Replace(text, `"`+files[0]+`",`, "", 1),
		"another server":    strings.Replace(text, v.UID, "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", 1),
		"another grant key": strings.Replace(text, base64.StdEncoding.EncodeToString(v.Key.Public), base64.StdEncoding.EncodeToString(device.Public()), 1),
		"nothing":           "null",
	} {
		if wrong == text {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := ReadKeptPermit([]byte(wrong)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// The mirrors a client may ask, of a permit's answer (L-27.1-5).
func TestPermitMirrors(t *testing.T) {
	good, bad := strings.Repeat("ab", 32), "nope"
	got := PermitMirrors([]OfflineMirror{{URL: "http://192.0.2.4/lantern"}, {URL: "https://north.example.org/lantern/", SPKI: &good},
		{URL: "https://south.example.org", SPKI: &bad}, {URL: "https://east.example.org?x=1"}, {URL: "https://west.example.org"}})
	want := []OfflineMirror{{URL: "https://north.example.org/lantern", SPKI: &good}, {URL: "https://west.example.org"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}
