// SPDX-License-Identifier: MIT

package lantern_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

const (
	aFrostline = "org.example.frostline"
	aLamp      = "org.example.lamp"
)

type appVectors struct {
	Backups []struct {
		Name      string          `json:"name"`
		Homebrew  string          `json:"homebrew"`
		SaveKey   string          `json:"save_key"`
		FileKey   string          `json:"file_key"`
		WrapNonce string          `json:"wrap_nonce"`
		Content   json.RawMessage `json:"content"`
		Header    string          `json:"header"`
		Size      int             `json:"size"`
		SHA256    string          `json:"sha256"`
		Encrypted *string         `json:"encrypted"`
		ChunkTags []string        `json:"chunk_tags"`
	} `json:"backups"`
	Refused []struct {
		Name     string `json:"name"`
		SaveKey  string `json:"save_key"`
		Homebrew string `json:"homebrew"`
		Data     string `json:"data"`
		Opens    bool   `json:"opens"`
	} `json:"refused"`
}

// L-9.4-3: the file key and the wrap nonce are the vectors' here, and random everywhere else.
func TestAppBackupsVectors(t *testing.T) {
	var v appVectors
	testutil.Vectors(t, "app-backups", &v)
	if len(v.Backups) == 0 {
		t.Fatal("no backup in the vectors")
	}
	for _, b := range v.Backups {
		t.Run(b.Name, func(t *testing.T) {
			key, err := lantern.NewSaveKey(unhex(t, b.SaveKey))
			if err != nil {
				t.Fatal(err)
			}
			content := archiveOf(t, e2eBackup{Archive: b.Content})
			random := append(unhex(t, b.FileKey), unhex(t, b.WrapNonce)...)
			made, err := lantern.NewAppBackupFrom(key, b.Homebrew, bytes.NewReader(random))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(made.Header()) != b.Header {
				t.Errorf("the header %x", made.Header())
			}
			id, _ := key.KeyID()
			if e := made.Encryption(); e.Scheme != lantern.AppScheme || lantern.EncryptionHeader(e) != "lantern-app-e2e-1; key_id="+id {
				t.Errorf("sent as %+v", e)
			}
			sealed, err := io.ReadAll(made.Encrypt(bytes.NewReader(content)))
			if err != nil {
				t.Fatal(err)
			}
			if len(sealed) != b.Size || lantern.SHA256Hex(sealed) != b.SHA256 || int64(b.Size) != lantern.EncryptedSize(int64(len(content))) {
				t.Errorf("%d bytes of SHA-256 %s", len(sealed), lantern.SHA256Hex(sealed))
			}
			if b.Encrypted != nil && hex.EncodeToString(sealed) != *b.Encrypted {
				t.Error("other bytes than the vector's")
			}
			var tags []string
			for chunk := range slices.Chunk(sealed[lantern.SaveHeader:], lantern.SaveChunk+lantern.SaveTag) {
				tags = append(tags, hex.EncodeToString(chunk[len(chunk)-lantern.SaveTag:]))
			}
			if !slices.Equal(tags, b.ChunkTags) {
				t.Errorf("the chunks' tags %v", tags)
			}
			if lantern.AppKeyIDOf(sealed) != id || lantern.SaveKeyIDOf(sealed) != "" {
				t.Errorf("the key id read back: %q, a save's: %q", lantern.AppKeyIDOf(sealed), lantern.SaveKeyIDOf(sealed))
			}
			if back, err := lantern.DecryptAppBytes(key, b.Homebrew, sealed); err != nil || !bytes.Equal(back, content) {
				t.Errorf("it does not open again: %v", err)
			}
		})
	}
}

// L-9.4-1
func TestAppBackupsRefusedVectors(t *testing.T) {
	var v appVectors
	testutil.Vectors(t, "app-backups", &v)
	if len(v.Refused) == 0 {
		t.Fatal("nothing refused in the vectors")
	}
	for _, r := range v.Refused {
		key, err := lantern.NewSaveKey(unhex(t, r.SaveKey))
		if err != nil {
			t.Fatal(err)
		}
		got, err := lantern.DecryptAppBytes(key, r.Homebrew, unhex(t, r.Data))
		if r.Opens != (err == nil) || (err != nil && !errors.Is(err, lantern.ErrDecryption)) || (err != nil && got != nil) {
			t.Errorf("%s: %d bytes, %v", r.Name, len(got), err)
		}
	}
}

// L-9.4-1, L-9.4-3: a new file key and nonce for each; one that is cut after its first chunk gives nothing.
func TestAppBackupIsNoSaveAndNoOtherApps(t *testing.T) {
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	seal := func(homebrew string, content []byte) []byte {
		t.Helper()
		sealed, err := lantern.EncryptAppBytes(key, homebrew, content)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	one, two := seal(aFrostline, []byte("play history")), seal(aFrostline, []byte("play history"))
	if !bytes.Equal(one[:16], two[:16]) || bytes.Equal(one[16:40], two[16:40]) || bytes.Equal(one[40:88], two[40:88]) {
		t.Error("two backups share a wrap nonce or a file key")
	}
	if _, err := lantern.DecryptBytes(key, one); !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("opened as a save: %v", err)
	}
	if _, err := lantern.DecryptAppBytes(key, aLamp, one); !errors.Is(err, lantern.ErrDecryption) || !strings.Contains(err.Error(), "another homebrew") {
		t.Errorf("opened for another homebrew: %v", err)
	}
	long := seal(aFrostline, make([]byte, 2*lantern.SaveChunk))
	cut := long[:lantern.SaveHeader+lantern.SaveChunk+lantern.SaveTag]
	if got, err := lantern.DecryptAppBytes(key, aFrostline, cut); got != nil || !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("a backup cut gives %d bytes, %v", len(got), err)
	}
	for _, bad := range []string{"", "frostline", "org.example.Frost line", "../saves"} {
		if _, err := lantern.EncryptAppBytes(key, bad, []byte("x")); err == nil {
			t.Errorf("encrypted for %q", bad)
		}
		if _, err := lantern.DecryptAppBytes(key, bad, one); err == nil {
			t.Errorf("opened for %q", bad)
		}
	}
	key.Wipe()
	if _, err := lantern.NewAppBackup(key, aFrostline); err == nil {
		t.Error("a wiped key encrypts")
	}
}
