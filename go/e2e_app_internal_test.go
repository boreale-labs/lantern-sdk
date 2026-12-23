// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/hex"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The wrapping key that each homebrew's id gives, which nothing outside the package sees.
func TestAppWrappingKeysVectors(t *testing.T) {
	var v struct {
		Magic    string `json:"magic"`
		Chunk    int    `json:"chunk"`
		Header   int    `json:"header"`
		Wrapping []struct {
			SaveKey     string `json:"save_key"`
			KeyID       string `json:"key_id"`
			Homebrew    string `json:"homebrew"`
			WrappingKey string `json:"wrapping_key"`
		} `json:"wrapping"`
	}
	testutil.Vectors(t, "app-backups", &v)
	if v.Magic != appMagic || v.Chunk != SaveChunk || v.Header != SaveHeader || len(v.Wrapping) == 0 {
		t.Fatalf("the constants: %q, %d, %d, %d wrapping keys", v.Magic, v.Chunk, v.Header, len(v.Wrapping))
	}
	for _, w := range v.Wrapping {
		raw, err := hex.DecodeString(w.SaveKey)
		if err != nil {
			t.Fatal(err)
		}
		key, err := NewSaveKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := key.KeyID(); err != nil || id != w.KeyID {
			t.Errorf("%s: key id %s, not %s: %v", w.Homebrew, id, w.KeyID, err)
		}
		wrap, err := forApp(w.Homebrew).wrappingKey(key)
		if err != nil || hex.EncodeToString(wrap) != w.WrappingKey {
			t.Errorf("%s: wrapping key %x, not %s: %v", w.Homebrew, wrap, w.WrappingKey, err)
		}
	}
}
