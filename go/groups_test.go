// SPDX-License-Identifier: MIT

package lantern_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type groupCase struct {
	Name      string          `json:"name"`
	SaveKey   string          `json:"save_key"`
	KeyID     string          `json:"key_id"`
	Homebrew  string          `json:"homebrew"`
	Info      string          `json:"info"`
	GroupKey  string          `json:"group_key"`
	DeviceID  string          `json:"device_id"`
	Document  string          `json:"document"`
	Seq       int64           `json:"seq"`
	Nonce     string          `json:"nonce"`
	Plaintext string          `json:"plaintext"`
	Sealed    string          `json:"sealed"`
	Highest   *int64          `json:"highest"`
	Takes     bool            `json:"takes"`
	Last      *int64          `json:"last"`
	Now       int64           `json:"now"`
	Every     int             `json:"every"`
	Quiet     *int64          `json:"quiet"`
	Away      bool            `json:"away"`
	Status    *int            `json:"status"`
	Code      *string         `json:"code"`
	TookPart  bool            `json:"took_part"`
	Offered   *int64          `json:"offered"`
	Is        string          `json:"is"`
	Confirmed []string        `json:"confirmed"`
	Own       string          `json:"own"`
	Member    string          `json:"member"`
	Does      string          `json:"does"`
	Taken     *int64          `json:"taken"`
	Told      []*int64        `json:"told"`
	Keeps     *int64          `json:"keeps"`
	Sent      json.RawMessage `json:"sent"`
	Listed    json.RawMessage `json:"listed"`
	Again     []string        `json:"again"`
	Devices   json.RawMessage `json:"devices"`
}

type groupVectors struct {
	Keys, Sealed, Refused, Takes, Seqs, Aways, Resends, Answers, Members, Minutes []groupCase
}

func groupKeyOf(t *testing.T, c groupCase) *lantern.GroupKey {
	t.Helper()
	raw, err := hex.DecodeString(c.SaveKey)
	if err != nil {
		t.Fatal(err)
	}
	save, err := lantern.NewSaveKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	key, err := lantern.GroupKeyFromSaveKey(save, c.Homebrew)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func or[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// L-28-15, L-28-16, L-28-18, L-28-20 to L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, L-28-34, L-28-40: every
// section of vectors/groups.json.
func TestGroupVectors(t *testing.T) {
	var v groupVectors
	testutil.Vectors(t, "groups", &v)
	for i, c := range v.Keys {
		key := groupKeyOf(t, c)
		if hex.EncodeToString(key.Bytes()) != c.GroupKey || key.KeyID() != c.KeyID || key.Homebrew() != c.Homebrew {
			t.Errorf("key %d is not the vector's", i)
		}
		alone, err := lantern.NewGroupKey(c.Homebrew, key.Bytes(), key.KeyID())
		if err != nil || !bytes.Equal(alone.Bytes(), key.Bytes()) {
			t.Errorf("key %d alone: %v", i, err)
		}
		if said := fmt.Sprintf("%v %+v %#v %s", key, key, key, key); strings.Contains(said, c.GroupKey[:16]) {
			t.Errorf("key %d is shown: %s", i, said)
		}
	}
	for _, c := range v.Sealed {
		key, nonce := groupKeyOf(t, c), must(hex.DecodeString(c.Nonce))
		sent, err := lantern.SealWithNonce(key, nonce, c.DeviceID, c.Document, c.Seq, []byte(c.Plaintext))
		if err != nil || base64.StdEncoding.EncodeToString(sent.Sealed) != c.Sealed {
			t.Errorf("%s: sealed otherwise (%v)", c.Name, err)
		}
		plain, err := key.OpenText(c.DeviceID, c.Document, c.Seq, c.Sealed)
		if err != nil || string(plain) != c.Plaintext || lantern.GroupKeyIDOf(sent.Sealed) != key.KeyID() {
			t.Errorf("%s: %v", c.Name, err)
		}
		said, ok := lantern.ReadGroupPlaintext(c.Document, plain)
		if !ok {
			t.Errorf("%s: not read", c.Name)
			continue
		}
		var mine []byte
		if c.Document == "presence" {
			mine, err = lantern.EncodeGroupPresence(said.Member, said.Every)
		} else {
			mine, err = lantern.EncodeGroupDocument(said.Member, said.Doc)
		}
		if err != nil || string(mine) != c.Plaintext {
			t.Errorf("%s: written otherwise (%v)", c.Name, err)
		}
	}
	for _, c := range v.Refused {
		if _, err := groupKeyOf(t, c).OpenText(c.DeviceID, c.Document, c.Seq, c.Sealed); !errors.Is(err, lantern.ErrDecryption) {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range v.Takes {
		if lantern.GroupTakes(or(c.Highest), c.Seq) != c.Takes {
			t.Errorf("takes %q", c.Name)
		}
	}
	for _, c := range v.Seqs {
		if got := lantern.NextGroupSeq(or(c.Last), c.Now); got != c.Seq {
			t.Errorf("seq %q: %d", c.Name, got)
		}
	}
	for _, c := range v.Aways {
		if lantern.GroupAway(c.Every, time.Duration(or(c.Quiet))*time.Second, c.Quiet != nil) != c.Away {
			t.Errorf("away %q", c.Name)
		}
	}
	for _, c := range v.Resends {
		var sent, listed map[string]int64
		if err := errors.Join(json.Unmarshal(c.Sent, &sent), json.Unmarshal(c.Listed, &listed)); err != nil {
			t.Fatal(err)
		}
		if got := lantern.GroupToResend(sent, listed); !slices.Equal(got, c.Again) {
			t.Errorf("resend %q: %v", c.Name, got)
		}
	}
	for _, c := range v.Answers {
		if got := lantern.ReadGroupAnswer(or(c.Status), or(c.Code), c.TookPart, c.Offered); string(got) != c.Is {
			t.Errorf("answer %q: %s", c.Name, got)
		}
	}
	for _, c := range v.Members {
		var devices map[string]string
		if err := json.Unmarshal(c.Devices, &devices); err != nil {
			t.Fatal(err)
		}
		if got := lantern.JudgeGroupMember(c.Confirmed, devices, c.Own, c.Member, c.DeviceID); string(got) != c.Does {
			t.Errorf("member %q: %s", c.Name, got)
		}
	}
	for _, c := range v.Minutes {
		got := lantern.GroupDayCount(c.Taken, c.Told...)
		if (got == nil) != (c.Keeps == nil) || or(got) != or(c.Keeps) {
			t.Errorf("minutes %q", c.Name)
		}
	}
	for name, n := range map[string]int{"keys": len(v.Keys), "sealed": len(v.Sealed), "refused": len(v.Refused), "takes": len(v.Takes),
		"seqs": len(v.Seqs), "aways": len(v.Aways), "resends": len(v.Resends), "answers": len(v.Answers), "members": len(v.Members),
		"minutes": len(v.Minutes)} {
		if n == 0 {
			t.Errorf("no %s vector was read", name)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// L-28-16, L-28-20
func TestGroupDocuments(t *testing.T) {
	key, err := lantern.NewGroupKey("org.example.frostline", make([]byte, 32), "0011223344556677")
	if err != nil {
		t.Fatal(err)
	}
	one, err1 := key.Seal("d_1", "state", 1, []byte("{}"))
	two, err2 := key.Seal("d_1", "state", 1, []byte("{}"))
	if err := errors.Join(err1, err2); err != nil || bytes.Equal(one.Sealed[16:40], two.Sealed[16:40]) {
		t.Errorf("a new nonce each time: %v", err)
	}
	for name, try := range map[string]func() error{
		"name": func() error { _, err := key.Seal("d_1", "Not/A name", 1, nil); return err },
		"seq":  func() error { _, err := key.Seal("d_1", "state", 0, nil); return err },
		"too large": func() error {
			_, err := key.Seal("d_1", "state", 1, make([]byte, lantern.GroupSealedLimit))
			return err
		},
		"member": func() error { _, err := lantern.EncodeGroupPresence("A B", 60); return err },
		"every":  func() error { _, err := lantern.EncodeGroupPresence("a1", 29); return err },
		"doc":    func() error { _, err := lantern.EncodeGroupDocument("a1", json.RawMessage("3")); return err },
		"homebrew": func() error {
			_, err := lantern.NewGroupKey("../x", make([]byte, 32), "0011223344556677")
			return err
		},
	} {
		if try() == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for _, plain := range []string{"not json", `{"schema":2,"member":"a1","doc":null}`, `{"schema":1,"member":"A B","doc":null}`,
		`{"schema":1,"member":"a1"}`, `{"schema":1,"member":"a1","doc":3}`} {
		if _, ok := lantern.ReadGroupPlaintext("state", []byte(plain)); ok {
			t.Errorf("%s: read", plain)
		}
	}
}
