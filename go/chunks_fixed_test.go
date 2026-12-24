// SPDX-License-Identifier: MIT

package lantern_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"testing/iotest"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type fixedVectors struct {
	Cases []struct {
		Name    string `json:"name"`
		File    seeded `json:"file"`
		SHA256  string `json:"file_sha256"`
		Chunker struct {
			Alg  string `json:"alg"`
			Size int64  `json:"size"`
		} `json:"chunker"`
		Index       string `json:"index"`
		IndexSHA256 string `json:"index_sha256"`
	} `json:"cases"`
	Refused []struct {
		Name       string            `json:"name"`
		FileSHA256 string            `json:"file_sha256"`
		FileSize   int64             `json:"file_size"`
		Chunks     lantern.ChunksRef `json:"chunks"`
		Index      string            `json:"index"`
		Usable     bool              `json:"usable"`
	} `json:"refused"`
	Streamed struct {
		File    seeded `json:"file"`
		SHA256  string `json:"file_sha256"`
		Chunker struct {
			Size int64 `json:"size"`
		} `json:"chunker"`
		Reads []struct {
			Name       string   `json:"name"`
			Raw        [][2]any `json:"chunks"`
			Changed    *int     `json:"changed_byte"`
			HandedOver int      `json:"handed_over"`
			Final      bool     `json:"final"`
		} `json:"reads"`
	} `json:"streamed"`
}

type seeded struct {
	Seed  string `json:"seed"`
	Size  int    `json:"size"`
	Zeros int    `json:"zeros"`
}

func (s seeded) bytes() []byte {
	if s.Zeros > 0 {
		return make([]byte, s.Zeros)
	}
	return stream(s.Seed, s.Size)
}

func loadFixedVectors(t *testing.T) fixedVectors {
	t.Helper()
	var v struct {
		Fixed fixedVectors `json:"fixed"`
	}
	if err := json.Unmarshal(testutil.Read(t, "vectors", "chunks.json"), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Fixed.Cases) == 0 || len(v.Fixed.Refused) == 0 || len(v.Fixed.Streamed.Reads) == 0 {
		t.Fatal("no vectors")
	}
	return v.Fixed
}

// L-22.4-1, L-22.4-2
func TestFixedIndexVectors(t *testing.T) {
	v := loadFixedVectors(t)
	for _, c := range v.Cases {
		data := c.File.bytes()
		list, raw, err := lantern.BuildFixedIndex(iotest.HalfReader(bytes.NewReader(data)), c.Chunker.Size)
		if err != nil || string(raw) != c.Index || lantern.SHA256Hex(raw) != c.IndexSHA256 || list.SHA256 != c.SHA256 || list.Alg != c.Chunker.Alg {
			t.Errorf("%s: %v\n%s", c.Name, err, raw)
			continue
		}
		ref := lantern.ChunksRefFor("/x", raw)
		read, err := lantern.ReadChunkIndex(raw, &ref, c.SHA256, int64(len(data)))
		if err != nil || len(read.Chunks) != len(list.Chunks) {
			t.Errorf("%s, read again: %v", c.Name, err)
		}
	}
	for _, c := range v.Refused {
		if _, err := lantern.ReadChunkIndex([]byte(c.Index), &c.Chunks, c.FileSHA256, c.FileSize); (err == nil) != c.Usable || err != nil && !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	if list, _, err := lantern.BuildFixedIndex(bytes.NewReader([]byte("x")), 0); err != nil || list.ChunkSize != lantern.FixedChunkSize {
		t.Errorf("the usual size: %+v %v", list, err)
	}
	if _, _, err := lantern.BuildFixedIndex(bytes.NewReader(nil), 100); err == nil {
		t.Error("a size no chunker has")
	}
	if _, _, err := lantern.BuildFixedIndex(iotest.ErrReader(errors.New("the disk")), 0); err == nil {
		t.Error("a file that cannot be read")
	}
}

// L-22.5-1, L-22.5-2, L-22.5-3
func TestCheckedChunksVectors(t *testing.T) {
	s := loadFixedVectors(t).Streamed
	for _, c := range s.Reads {
		data := s.File.bytes()
		index := &lantern.ChunkList{Schema: 1, SHA256: s.SHA256, Size: int64(len(data)), Alg: lantern.FixedChunker, ChunkSize: s.Chunker.Size}
		for _, raw := range c.Raw {
			index.Chunks = append(index.Chunks, lantern.ChunkEntry{Size: int64(raw[0].(float64)), SHA256: raw[1].(string)})
		}
		if c.Changed != nil {
			data[*c.Changed] ^= 1
		}
		handed := 0
		var last error
		for chunk, err := range lantern.CheckedChunks(index, bytes.NewReader(data)) {
			if last = err; err == nil {
				handed++
				if len(chunk) == 0 {
					t.Errorf("%s: an empty chunk", c.Name)
				}
			}
		}
		if handed != c.HandedOver || (last == nil) != c.Final || last != nil && !errors.Is(last, lantern.ErrIntegrity) {
			t.Errorf("%s: %d handed over, %v", c.Name, handed, last)
		}
	}
}

// Two versions cut by lantern-fixed-1: what did not move is taken from the older one, and the rest read.
func TestFixedIndexUpdates(t *testing.T) {
	older := stream("fixed update", 400_000)
	newer := bytes.Clone(older)
	newer[70_000] ^= 1
	index, _, err := lantern.BuildFixedIndex(bytes.NewReader(newer), 65536)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := lantern.DeltaPlan(index, [][]byte{older})
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, p := range plan {
		if !p.FromSeed() {
			read++
		}
	}
	if read != 1 {
		t.Errorf("%d chunks to read", read)
	}
}
