// SPDX-License-Identifier: MIT

package lantern_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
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

// The partial reads of the vectors: a header, some chunks and the last one. L-9.5-24
func TestAppBackupsPartialVectors(t *testing.T) {
	var v struct {
		appVectors
		Partial []struct {
			Name   string              `json:"name"`
			Backup string              `json:"backup"`
			Size   int64               `json:"size"`
			Ranges map[string][2]int64 `json:"ranges"`
			Opens  bool                `json:"opens"`
			SHA256 map[string]string   `json:"sha256"`
		} `json:"partial"`
	}
	testutil.Vectors(t, "app-backups", &v)
	if len(v.Partial) == 0 {
		t.Fatal("no partial read in the vectors")
	}
	for _, p := range v.Partial {
		t.Run(p.Name, func(t *testing.T) {
			i := 0
			for i < len(v.Backups) && v.Backups[i].Name != p.Backup {
				i++
			}
			if i == len(v.Backups) {
				t.Fatalf("no backup %q", p.Backup)
			}
			b := v.Backups[i]
			key, err := lantern.NewSaveKey(unhex(t, b.SaveKey))
			if err != nil {
				t.Fatal(err)
			}
			random := append(unhex(t, b.FileKey), unhex(t, b.WrapNonce)...)
			made, err := lantern.NewAppBackupFrom(key, b.Homebrew, bytes.NewReader(random))
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(made.Encrypt(bytes.NewReader(archiveOf(t, e2eBackup{Archive: b.Content}))))
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case p.Name == "A chunk given for another":
				one := lantern.SaveHeader + lantern.SaveChunk + lantern.SaveTag
				moved := make([]byte, one-lantern.SaveHeader)
				copy(moved, data[one:])
				data = slices.Concat(data[:lantern.SaveHeader], moved, data[one:])
			case p.Size > int64(len(data)):
				data = append(data, make([]byte, p.Size-int64(len(data)))...)
			}
			got, err := openPartial(key, b.Homebrew, data, p.Size, p.Ranges)
			switch {
			case p.Opens && (err != nil || !maps.Equal(got, p.SHA256)):
				t.Errorf("%v, %v", got, err)
			case !p.Opens && !errors.Is(err, lantern.ErrDecryption):
				t.Errorf("it opens: %v, %v", got, err)
			}
		})
	}
}

// openPartial opens the chunks at ranges of data, the last one first, and gives the SHA-256 of each.
func openPartial(key *lantern.SaveKey, homebrew string, data []byte, size int64, ranges map[string][2]int64) (map[string]string, error) {
	count, err := lantern.AppChunkCount(size)
	if err != nil {
		return nil, err
	}
	at, ok := ranges[strconv.FormatInt(count-1, 10)]
	if !ok {
		return nil, fmt.Errorf("%w: the last chunk was not read", lantern.ErrDecryption)
	}
	reader, err := lantern.NewAppBackupChunks(key, homebrew, data[:lantern.SaveHeader], size, data[at[0]:at[1]+1])
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, at := range ranges {
		index, err := strconv.ParseInt(name, 10, 64)
		if err != nil {
			return nil, err
		}
		plain, err := reader.Chunk(index, data[at[0]:at[1]+1])
		if err != nil {
			return nil, err
		}
		out[name] = lantern.SHA256Hex(plain)
	}
	return out, nil
}

// L-9.5-24: the sizes no backup has, the ranges of the chunks, and nothing more once a chunk did not open.
func TestAppBackupChunks(t *testing.T) {
	const sealedChunk = lantern.SaveChunk + lantern.SaveTag
	for size, want := range map[int64]int64{
		lantern.AppBackupLeast:                  1,
		lantern.SaveHeader + sealedChunk:        1,
		lantern.SaveHeader + sealedChunk + 16:   2,
		0:                                       0,
		lantern.AppBackupLeast - 1:              0,
		lantern.SaveHeader + sealedChunk + 1:    0,
		lantern.SaveHeader + sealedChunk + 15:   0,
		lantern.SaveHeader + 2*sealedChunk:      2,
		lantern.SaveHeader + 2*sealedChunk + 16: 3,
	} {
		got, err := lantern.AppChunkCount(size)
		if got != want || (want == 0) != errors.Is(err, lantern.ErrDecryption) {
			t.Errorf("%d bytes: %d chunks, %v", size, got, err)
		}
	}
	size := int64(lantern.SaveHeader + sealedChunk + 116)
	if first, last, err := lantern.AppChunkRange(size, 1); err != nil || first != lantern.SaveHeader+sealedChunk || last != size-1 {
		t.Errorf("the last chunk: %d to %d, %v", first, last, err)
	}
	for _, index := range []int64{-1, 2} {
		if _, _, err := lantern.AppChunkRange(size, index); err == nil {
			t.Errorf("a chunk %d", index)
		}
	}
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("a fictional history"), 5000)
	data, err := lantern.EncryptAppBytes(key, aFrostline, content)
	if err != nil {
		t.Fatal(err)
	}
	size = int64(len(data))
	head, chunk0, chunk1 := data[:lantern.SaveHeader], data[lantern.SaveHeader:lantern.SaveHeader+sealedChunk], data[lantern.SaveHeader+sealedChunk:]
	if _, err := lantern.NewAppBackupChunks(key, aLamp, head, size, chunk1); !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("another homebrew's: %v", err)
	}
	c, err := lantern.NewAppBackupChunks(key, aFrostline, head, size, chunk1)
	if err != nil {
		t.Fatal(err)
	}
	if c.Count() != 2 || c.ContentSize() != int64(len(content)) || c.Size() != size || !bytes.Equal(c.Last(), content[lantern.SaveChunk:]) {
		t.Errorf("%d chunks, %d bytes", c.Count(), c.ContentSize())
	}
	if _, err := c.Chunk(0, chunk0[:len(chunk0)-1]); !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("a chunk cut: %v", err)
	}
	if got, err := c.Chunk(0, chunk0); got != nil || !errors.Is(err, lantern.ErrDecryption) {
		t.Errorf("given after a chunk did not open: %v", err)
	}
}
