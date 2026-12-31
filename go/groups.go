// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// One account's devices together (SPEC.md § 28): what a device seals for the others, and what it concludes from what it
// reads. A server is a letterbox that reads nothing: each device seals its documents with the group key, made from the
// save key of § 9.4, sends what changed with client.Client.GroupExchange, and takes the others'. What to do with them is
// the application's; what follows holds the rules every application shares. Vectors: vectors/groups.json.
//
//	key, err := lantern.GroupKeyFromSaveKey(saveKey, "org.example.frostline")
//	plain, err := lantern.EncodeGroupPresence("5a0c3e11", 60)
//	sent, err := key.Seal(deviceID, "presence", lantern.NextGroupSeq(last, time.Now().Unix()), plain)
//	answer, err := c.GroupExchange(ctx, key.Homebrew(), []lantern.GroupDocument{sent}, since)
//
// The library keeps nothing: the highest seq taken of each member and name (L-28-22), the device under which a member
// was first taken (L-28-28) and the largest count of a period (L-28-31) are the application's to keep across restarts.

// The sealed document lantern-group-e2e-1 and its bounds (SPEC.md § 28).
const (
	GroupMagic       = "LTNGRP01" // its first bytes
	GroupSealedLimit = 16384      // the largest sealed document (L-28-10)
	GroupSealedLeast = 56         // the smallest: the first bytes, the key id, the nonce and the tag (L-28-9)
	GroupNamesLimit  = 16         // the most names a device keeps for one homebrew (L-28-10)
	GroupSeqLimit    = MaxIJSONInteger
)

// The time between two exchanges while what is shared is in use, otherwise, and at the least (L-28-35, L-28-36).
const (
	GroupInUse         = 60 * time.Second
	GroupAtRest        = 300 * time.Second
	GroupLeastInterval = 30 * time.Second
)

const groupInfo = "lantern-group-e2e-1 wrap "

var (
	groupName   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	groupMember = regexp.MustCompile(`^[0-9a-z_-]{1,32}$`)
	groupKeyID  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// IsGroupName reports whether name names a document of a group.
func IsGroupName(name string) bool { return groupName.MatchString(name) }

// GroupDocument is a document as it is sent: its name, its turn and its sealed bytes.
type GroupDocument struct {
	Name   string
	Seq    int64
	Sealed []byte
}

// GroupKey is the key of one homebrew's group, and its key id (§ 9.4's). A process that only exchanges is given these
// two, with NewGroupKey, and never the save key nor its phrase (L-28-15). Never send the key anywhere (L-28-14).
type GroupKey struct {
	homebrew string
	key      [32]byte
	keyID    string
}

// NewGroupKey is the group key of homebrew, from its 32 bytes and its key id.
func NewGroupKey(homebrew string, key []byte, keyID string) (*GroupKey, error) {
	if !IsHomebrewID(homebrew) {
		return nil, fmt.Errorf("lantern: %q is not a homebrew id", Clip(homebrew, 80))
	}
	if len(key) != 32 || !groupKeyID.MatchString(keyID) {
		return nil, errors.New("lantern: a group key is 32 bytes and its key id 16 lower-case hex digits")
	}
	g := &GroupKey{homebrew: homebrew, keyID: keyID}
	copy(g.key[:], key)
	return g, nil
}

// GroupKeyFromSaveKey is HKDF-SHA-256 of the save key, with an empty salt and the info
// "lantern-group-e2e-1 wrap <homebrew>".
func GroupKeyFromSaveKey(save *SaveKey, homebrew string) (*GroupKey, error) {
	if !IsHomebrewID(homebrew) {
		return nil, fmt.Errorf("lantern: %q is not a homebrew id", Clip(homebrew, 80))
	}
	id, err := save.KeyID()
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, save.key[:], nil, groupInfo+homebrew, 32)
	if err != nil {
		return nil, err
	}
	return NewGroupKey(homebrew, key, id)
}

// Homebrew is the id of the homebrew whose group this is.
func (g *GroupKey) Homebrew() string { return g.homebrew }

// KeyID is the key id, the save key's.
func (g *GroupKey) KeyID() string { return g.keyID }

// Bytes is a copy of the key's 32 bytes, for the process that only exchanges. Keep them where the system protects keys.
func (g *GroupKey) Bytes() []byte { return append([]byte(nil), g.key[:]...) }

// String does not show the key.
func (g *GroupKey) String() string { return "GroupKey(" + g.homebrew + ", key_id=" + g.keyID + ")" }

// GoString does not show the key.
func (g *GroupKey) GoString() string { return g.String() }

// aad is the additional data: the head of the document, then what it is said to be, so that a server cannot give it for
// another.
func (g *GroupKey) aad(head []byte, deviceID, name string, seq int64) []byte {
	said := g.homebrew + "\n" + deviceID + "\n" + name + "\n" + strconv.FormatInt(seq, 10)
	return append(append([]byte(nil), head...), said...)
}

// Seal seals plaintext as this device's document name of turn seq, with a new nonce each time (L-28-16).
func (g *GroupKey) Seal(deviceID, name string, seq int64, plaintext []byte) (GroupDocument, error) {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return GroupDocument{}, err
	}
	return g.seal(nonce, deviceID, name, seq, plaintext)
}

func (g *GroupKey) seal(nonce []byte, deviceID, name string, seq int64, plaintext []byte) (GroupDocument, error) {
	switch {
	case !IsGroupName(name):
		return GroupDocument{}, fmt.Errorf("lantern: %q is not a document's name", Clip(name, 40))
	case seq < 1 || seq > GroupSeqLimit:
		return GroupDocument{}, errors.New("lantern: seq is 1 to 2^53-1")
	case len(plaintext) > GroupSealedLimit-GroupSealedLeast:
		return GroupDocument{}, fmt.Errorf("lantern: a sealed document is %d bytes at most", GroupSealedLimit)
	}
	id, err := hex.DecodeString(g.keyID)
	if err != nil {
		return GroupDocument{}, err
	}
	aead, err := chacha20poly1305.NewX(g.key[:])
	if err != nil {
		return GroupDocument{}, err
	}
	head := append(append([]byte(GroupMagic), id...), nonce...)
	sealed := aead.Seal(head, nonce, plaintext, g.aad(head, deviceID, name, seq))
	return GroupDocument{Name: name, Seq: seq, Sealed: sealed}, nil
}

// Open is the plaintext of a sealed document. It fails with ErrDecryption for another key, another device, name,
// homebrew or turn, or a changed byte: take nothing of it (L-28-18). GroupKeyIDOf says which key it needs (L-28-19).
func (g *GroupKey) Open(deviceID, name string, seq int64, sealed []byte) ([]byte, error) {
	id := GroupKeyIDOf(sealed)
	if id == "" || len(sealed) > GroupSealedLimit {
		return nil, fmt.Errorf("%w: not a group's document", ErrDecryption)
	}
	if id != g.keyID {
		return nil, fmt.Errorf("%w: sealed with another key", ErrDecryption)
	}
	aead, err := chacha20poly1305.NewX(g.key[:])
	if err != nil {
		return nil, err
	}
	out, err := aead.Open(nil, sealed[16:40], sealed[40:], g.aad(sealed[:40], deviceID, name, seq))
	if err != nil {
		return nil, ErrDecryption
	}
	return out, nil
}

// OpenText is Open of the base64 that an answer gives.
func (g *GroupKey) OpenText(deviceID, name string, seq int64, sealed string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: not a group's document", ErrDecryption)
	}
	return g.Open(deviceID, name, seq, raw)
}

// GroupKeyIDOf is the key id of a sealed document, in clear; "" for anything else.
func GroupKeyIDOf(sealed []byte) string {
	if len(sealed) < GroupSealedLeast || !bytes.HasPrefix(sealed, []byte(GroupMagic)) {
		return ""
	}
	return hex.EncodeToString(sealed[8:16])
}

// GroupPlaintext is what a document says once open: Member, the application's name for the device; Every, of the
// document `presence` alone, the seconds until its next exchange; Doc, of any other, the application's document, nil
// once withdrawn.
type GroupPlaintext struct {
	Member string
	Every  int
	Doc    json.RawMessage
}

func groupJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, errors.New("lantern: a group's document is not JSON")
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// EncodeGroupPresence is the plaintext of the document `presence`, sent anew at each exchange (L-28-23). every is 30 to
// 900 seconds.
func EncodeGroupPresence(member string, every int) ([]byte, error) {
	if !groupMember.MatchString(member) || every < 30 || every > 900 {
		return nil, errors.New("lantern: member is 1 to 32 of [0-9a-z_-] and every is 30 to 900")
	}
	return groupJSON(struct {
		Schema int    `json:"schema"`
		Member string `json:"member"`
		Every  int    `json:"every"`
	}{Schema, member, every})
}

// EncodeGroupDocument is the plaintext of any other document. doc is a JSON object with its own `schema`, or nil once
// the application withdraws it. Put no password, PIN, token or key in it (L-28-17).
func EncodeGroupDocument(member string, doc json.RawMessage) ([]byte, error) {
	if !groupMember.MatchString(member) {
		return nil, errors.New("lantern: member is 1 to 32 of [0-9a-z_-]")
	}
	if doc != nil && !bytes.HasPrefix(bytes.TrimSpace(doc), []byte("{")) {
		return nil, errors.New("lantern: a group's doc is a JSON object, or nil")
	}
	return groupJSON(struct {
		Schema int             `json:"schema"`
		Member string          `json:"member"`
		Doc    json.RawMessage `json:"doc"`
	}{Schema, member, doc})
}

// ReadGroupPlaintext is what an open document says; false, as absent and without an error, for a newer schema or
// another form (L-28-20). Read the `schema` of Doc the same way: it is the application's.
func ReadGroupPlaintext(name string, plaintext []byte) (GroupPlaintext, bool) {
	var none GroupPlaintext
	value, err := LoadJSON(plaintext, LoadOptions{Where: "a group's document"})
	if err != nil {
		return none, false
	}
	said, ok := value.(map[string]any)
	if !ok || !isNumber(said["schema"], Schema, Schema) {
		return none, false
	}
	member, ok := said["member"].(string)
	if !ok || !groupMember.MatchString(member) {
		return none, false
	}
	if name == "presence" {
		if !isNumber(said["every"], 30, 900) {
			return none, false
		}
		every, _ := said["every"].(json.Number).Int64()
		return GroupPlaintext{Member: member, Every: int(every)}, true
	}
	doc, present := said["doc"]
	if _, object := doc.(map[string]any); !present || (doc != nil && !object) {
		return none, false
	}
	out := GroupPlaintext{Member: member}
	if doc != nil {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(plaintext, &raw); err != nil {
			return none, false
		}
		out.Doc = raw["doc"]
	}
	return out, true
}

// isNumber reports whether value is an integer of least to most.
func isNumber(value any, least, most int64) bool {
	n, ok := value.(json.Number)
	if !ok {
		return false
	}
	i, err := n.Int64()
	return err == nil && i >= least && i <= most
}

// NextGroupSeq is the seq to send for a name: above every one sent before, and no less than the clock's Unix time
// (L-28-21). last is the highest sent, or the one the server says it keeps when higher; 0 when there is none.
func NextGroupSeq(last, now int64) int64 { return max(now, last+1) }

// GroupTakes reports whether a document of turn seq is taken, highest being the highest taken for its member and name,
// 0 when there is none (L-28-22).
func GroupTakes(highest, seq int64) bool { return seq > highest }

// GroupAway reports whether a member is away (L-28-24). quiet is the time, by this device's own clock, since its
// `presence` last took a higher seq than an earlier exchange gave since this process started; heard is false when it
// never did: what a first exchange gives says nothing.
func GroupAway(every int, quiet time.Duration, heard bool) bool {
	return !heard || quiet >= max(3*time.Duration(every)*time.Second, 180*time.Second)
}

// GroupToResend are the names to send again, with a higher seq, in order: those an answer does not list at the seq last
// sent (L-28-40).
func GroupToResend(sent, listed map[string]int64) []string {
	var again []string
	for _, name := range slices.Sorted(maps.Keys(sent)) {
		if seq, ok := listed[name]; !ok || seq != sent[name] {
			again = append(again, name)
		}
	}
	return again
}

// GroupAnswer is what an exchange's answer is to a client.
type GroupAnswer string

// The three things an answer is (L-28-33, L-28-34).
const (
	GroupOK          GroupAnswer = "ok"
	GroupUnreachable GroupAnswer = "unreachable"
	GroupWithdrawn   GroupAnswer = "withdrawn"
)

// ReadGroupAnswer reads an exchange's answer (L-28-33, L-28-34). status is 0 when the server was not reached; code is
// the problem's; tookPart, whether this device kept something there before; offered, `features.groups` of a handshake
// taken with that token, nil when none was. Once withdrawn, stop applying what came by this channel alone, and say so.
func ReadGroupAnswer(status int, code string, tookPart bool, offered *int64) GroupAnswer {
	switch {
	case offered != nil && *offered == 0, status == 401 && code == "unauthorized", status == 403 && code == "account_frozen":
		return GroupWithdrawn
	case status == 403 && code == "forbidden":
		if tookPart {
			return GroupWithdrawn
		}
		return GroupOK // limits.groups_new, for a device that never took part
	case status >= 200 && status < 300:
		return GroupOK
	}
	return GroupUnreachable
}

// GroupVerdict is what to do with a member's document.
type GroupVerdict string

// What to do with a member's document (L-28-26 to L-28-28).
const (
	GroupTake    GroupVerdict = "take"
	GroupAsk     GroupVerdict = "ask"     // its user is asked to confirm the member
	GroupChanged GroupVerdict = "changed" // its device changed: take nothing until confirmed again
	GroupIgnore  GroupVerdict = "ignore"  // this device's own member
)

// JudgeGroupMember says what to do with a member's document. devices maps a confirmed member to the device_id it was
// first taken under.
func JudgeGroupMember(confirmed []string, devices map[string]string, own, member, deviceID string) GroupVerdict {
	switch {
	case member == own:
		return GroupIgnore
	case !slices.Contains(confirmed, member):
		return GroupAsk
	}
	if first, ok := devices[member]; ok && first != deviceID {
		return GroupChanged
	}
	return GroupTake
}

// GroupDayCount is a count that only grows within a period, such as the minutes played in a day: the largest of what was
// taken and what every channel told, never their sum (L-28-30, L-28-31); nil when nothing says.
func GroupDayCount(taken *int64, told ...*int64) *int64 {
	var most *int64
	for _, v := range append([]*int64{taken}, told...) {
		if v != nil && (most == nil || *v > *most) {
			n := *v
			most = &n
		}
	}
	return most
}
