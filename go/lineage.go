// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Saves between consoles (SPEC.md § 9.6): a backup says what it was made from (Save.Parents) and, encrypted, whose it
// is and what it holds (Save.Sealed, a SaveBlock sealed with the save key). The server compares and merges nothing: the
// client reads, and its user decides.
//
// Save.Parents and UploadRequest.Parents tell absent from empty: nil says nothing of the backup's line, an empty slice
// ([]string{}) says that it starts a line of its own.

const (
	// SealScheme is the scheme of a sealed block: that of the saves but for its first bytes and its wrapping key.
	SealScheme = "lantern-save-seal-1"
	// MaxSaveParents is the most backups one says it was made from.
	MaxSaveParents = 8
	// MaxSaveBlock is the most a sealed block's JSON holds, in bytes.
	MaxSaveBlock = 1024
	// MaxSealedChars is the most a sealed block takes in Base64.
	MaxSealedChars = 1536

	sealMagic = "LTNSEAL1"
)

// SaveBlock is what a sealed block says of its backup. Its Schema, SHA256 and Parents are the backup's: a reader ignores
// a block whose SHA256 or Parents are not the listed entry's (L-9.6-7).
type SaveBlock struct {
	Schema int64
	// SHA256 is that of the backup's bytes as sent.
	SHA256 string
	// Parents are the entry's: nil when it has none, empty when it starts a line.
	Parents []string
	// Person, for a save of kind account, is who plays: NewPersonID, drawn once for each person.
	Person string
	// Name is the profile's name.
	Name string
	// ContentSHA256 is ContentSHA256 of the save's files.
	ContentSHA256 string
}

type saveBlockWire struct {
	Schema        int64     `json:"schema"`
	SHA256        string    `json:"sha256"`
	Parents       *[]string `json:"parents,omitempty"`
	Person        string    `json:"person,omitempty"`
	Name          string    `json:"name,omitempty"`
	ContentSHA256 string    `json:"content_sha256,omitempty"`
}

func sealUsage(platform, titleID string) (usage, error) {
	if !IsPlatform(platform) || !CoreIDPattern.MatchString(titleID) {
		return usage{}, fmt.Errorf("lantern: %q and %q are not a platform and a title id", Clip(platform, 40), Clip(titleID, 40))
	}
	return usage{scheme: SealScheme, magic: sealMagic, title: platform + " " + titleID,
		unopened: "the block does not open: another title, or changed"}, nil
}

// SealSaveBlock seals what a backup of a platform's title says of itself, with a new file key and wrap nonce (L-9.4-3),
// and gives it in Base64, for Save.Sealed. block.Schema is set to 1. An error for a block of more than MaxSaveBlock
// bytes of JSON.
func SealSaveBlock(key *SaveKey, platform, titleID string, block SaveBlock) (string, error) {
	wire := saveBlockWire{Schema: Schema, SHA256: block.SHA256, Person: block.Person, Name: block.Name,
		ContentSHA256: block.ContentSHA256}
	if block.Parents != nil {
		wire.Parents = &block.Parents
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(wire); err != nil {
		return "", err
	}
	return SealSaveBlockFrom(key, platform, titleID, bytes.TrimSuffix(out.Bytes(), []byte("\n")), rand.Reader)
}

// SealSaveBlockFrom is SealSaveBlock of the JSON given, with the file key (32 bytes) and the wrap nonce (24 bytes) read
// from random, for tests with fixed values: never for a real backup.
func SealSaveBlockFrom(key *SaveKey, platform, titleID string, block []byte, random io.Reader) (string, error) {
	if len(block) > MaxSaveBlock {
		return "", fmt.Errorf("lantern: a sealed block holds %d bytes at most, not %d", MaxSaveBlock, len(block))
	}
	use, err := sealUsage(platform, titleID)
	if err != nil {
		return "", err
	}
	b, err := newBackup(key, use, random)
	if err != nil {
		return "", err
	}
	defer b.Wipe()
	sealed, err := io.ReadAll(b.Encrypt(bytes.NewReader(block)))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// ReadSaveBlock is what the sealed block of a listed entry says, or false when there is nothing to read: no block, one
// that does not open with this key for the entry's platform and title, one of another schema, one whose SHA256 or
// Parents are not the entry's, or a malformed one (L-9.6-7). It is never an error that stops a listing.
func ReadSaveBlock(key *SaveKey, save *Save) (*SaveBlock, bool) {
	if key == nil || save == nil || save.Sealed == nil || len(*save.Sealed) > MaxSealedChars {
		return nil, false
	}
	data, err := base64.StdEncoding.DecodeString(*save.Sealed)
	if err != nil || len(data) < SaveHeader+SaveTag || len(data) > SaveHeader+MaxSaveBlock+SaveTag {
		return nil, false
	}
	use, err := sealUsage(save.Platform, save.TitleID)
	if err != nil {
		return nil, false
	}
	plain, err := io.ReadAll(newOpener(key, use, bytes.NewReader(data)))
	if err != nil || !utf8.Valid(plain) {
		return nil, false
	}
	// read key by key: encoding/json would take "Schema" for "schema"
	var object map[string]json.RawMessage
	if json.Unmarshal(plain, &object) != nil || object == nil {
		return nil, false
	}
	var wire saveBlockWire
	for name, into := range map[string]any{"schema": &wire.Schema, "sha256": &wire.SHA256, "parents": &wire.Parents,
		"person": &wire.Person, "name": &wire.Name, "content_sha256": &wire.ContentSHA256} {
		if raw, ok := object[name]; ok && json.Unmarshal(raw, into) != nil {
			return nil, false
		}
	}
	block := &SaveBlock{Schema: wire.Schema, SHA256: wire.SHA256, Person: wire.Person, Name: wire.Name,
		ContentSHA256: wire.ContentSHA256}
	if wire.Parents != nil {
		block.Parents = *wire.Parents
	}
	if block.Schema != Schema || block.SHA256 != save.SHA256 || (block.Parents == nil) != (save.Parents == nil) ||
		!slices.Equal(block.Parents, save.Parents) {
		return nil, false
	}
	return block, true
}

// NewPersonID draws a new person's identifier: 32 lower-case hex digits from the secure random source, never made from
// an account or a piece of hardware (L-9.6-6). Draw one once for each person, and keep it on every console they play on.
func NewPersonID() string {
	var id [16]byte
	_, _ = rand.Read(id[:]) // never fails
	return hex.EncodeToString(id[:])
}

// SaveFile is one file of a save, as ContentSHA256 counts it: its path from the save's root (names joined by '/'), its
// size, and the SHA-256 of its bytes in lower-case hex, which a caller reads as a stream. Folders are not listed.
type SaveFile struct {
	Path   string
	Size   int64
	SHA256 string
}

// ContentSHA256 is the digest of what a save holds (SPEC.md § 9.6), the same on every console for the same files,
// whatever the zip or the encryption. The files are given in any order. An error for a path that is empty, holds a zero
// byte, is not UTF-8 or is given twice, a negative size, or a SHA-256 of another form.
func ContentSHA256(files []SaveFile) (string, error) {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b SaveFile) int { return strings.Compare(a.Path, b.Path) }) // by their UTF-8 bytes
	out := sha256.New()
	for i, f := range sorted {
		if f.Path == "" || strings.ContainsRune(f.Path, 0) || !utf8.ValidString(f.Path) || (i > 0 && f.Path == sorted[i-1].Path) {
			return "", fmt.Errorf("lantern: %q is not the path of one file of a save", Clip(f.Path, 80))
		}
		if f.Size < 0 || !SHA256Pattern.MatchString(f.SHA256) {
			return "", errors.New("lantern: a save's file needs its size and its SHA-256 in lower-case hex")
		}
		digest, err := hex.DecodeString(f.SHA256)
		if err != nil {
			return "", err
		}
		out.Write([]byte(f.Path + "\x00" + strconv.FormatInt(f.Size, 10) + "\x00"))
		out.Write(digest)
	}
	return hex.EncodeToString(out.Sum(nil)), nil
}

// SaveVerdict is what a client concludes of a save's backups.
type SaveVerdict string

// The three verdicts of SPEC.md § 9.6.
const (
	// SaveSame: there is nothing newer than the console's base.
	SaveSame SaveVerdict = "same"
	// SaveNewer: one newer backup, made from the base. The client may offer it.
	SaveNewer SaveVerdict = "newer"
	// SaveAsk: it cannot know which the person wants. Show each choice, the console's own save among them.
	SaveAsk SaveVerdict = "ask"
)

// SaveConclusion is what ConcludeSaves concludes.
type SaveConclusion struct {
	Verdict SaveVerdict
	// SaveID is the base for SaveSame, the newer backup for SaveNewer; "" for SaveAsk.
	SaveID string
	// Heads are, for SaveAsk, the backups no other names as parent, newest first.
	Heads []string
}

// ConcludeSaves concludes of the backups of one person, kind and slot of a title, the newest first as a server lists
// them, given the base of the console's save: the save_id of the backup last sent from it or written into it, "" for
// none. It writes nothing: a client writes a backup into a console only when its user asks (L-9.6-8), and after
// SaveAsk, or when the console's save changed since its base and a newer one exists, shows each choice and erases none
// by itself (L-9.6-9).
//
// The backup sent after a choice names in its parents every head shown, MaxSaveParents at most, the newest first
// (L-9.6-10): Heads[:min(len(Heads), MaxSaveParents)].
func ConcludeSaves(entries []Save, base string) SaveConclusion {
	byID := make(map[string]Save, len(entries))
	named := map[string]bool{}
	for _, e := range entries {
		byID[e.SaveID] = e
		for _, p := range e.Parents {
			named[p] = true
		}
	}
	var heads []string
	for _, e := range entries {
		if !named[e.SaveID] {
			heads = append(heads, e.SaveID)
		}
	}
	if len(heads) == 1 && base != "" {
		if heads[0] == base {
			return SaveConclusion{Verdict: SaveSame, SaveID: base}
		}
		seen, todo := map[string]bool{}, []string{heads[0]}
		for len(todo) > 0 {
			next := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			for _, parent := range byID[next].Parents {
				if parent == base {
					return SaveConclusion{Verdict: SaveNewer, SaveID: heads[0]}
				}
				if !seen[parent] {
					seen[parent] = true
					todo = append(todo, parent)
				}
			}
		}
	}
	return SaveConclusion{Verdict: SaveAsk, Heads: heads}
}
