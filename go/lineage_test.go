// SPDX-License-Identifier: MIT

package lantern_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type lineageEntry struct {
	Platform string   `json:"platform"`
	TitleID  string   `json:"title_id"`
	SHA256   string   `json:"sha256"`
	Parents  []string `json:"parents"`
}

func (e lineageEntry) save(sealed string) *lantern.Save {
	return &lantern.Save{Platform: e.Platform, TitleID: e.TitleID, SHA256: e.SHA256, Parents: e.Parents, Sealed: &sealed}
}

// L-9.6-7
func TestSaveLineageVectors(t *testing.T) {
	var v struct {
		SaveKey  string `json:"save_key"`
		Contents []struct {
			Name   string            `json:"name"`
			Files  map[string]string `json:"files"`
			SHA256 string            `json:"content_sha256"`
		} `json:"contents"`
		Sealed struct {
			Entry     lineageEntry `json:"entry"`
			Block     string       `json:"block"`
			FileKey   string       `json:"file_key"`
			WrapNonce string       `json:"wrap_nonce"`
			Sealed    string       `json:"sealed"`
		} `json:"sealed"`
		Refused []struct {
			Name   string       `json:"name"`
			Entry  lineageEntry `json:"entry"`
			Sealed string       `json:"sealed"`
		} `json:"refused"`
		Cases []struct {
			Name    string         `json:"name"`
			Backups []lantern.Save `json:"-"`
			Raw     []struct {
				SaveID  string   `json:"save_id"`
				Parents []string `json:"parents"`
			} `json:"backups"`
			Base      *string `json:"base"`
			Concludes string  `json:"concludes"`
			Of        any     `json:"of"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "save-lineage", &v)
	key, err := lantern.NewSaveKey(unhex(t, v.SaveKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Contents {
		var files []lantern.SaveFile
		for path, data := range c.Files { // in a map's order: any
			b := unhex(t, data)
			files = append(files, lantern.SaveFile{Path: path, Size: int64(len(b)), SHA256: lantern.SHA256Hex(b)})
		}
		if got, err := lantern.ContentSHA256(files); err != nil || got != c.SHA256 {
			t.Errorf("%s: %s %v", c.Name, got, err)
		}
	}

	s := v.Sealed
	random := bytes.NewReader(append(unhex(t, s.FileKey), unhex(t, s.WrapNonce)...))
	sealed, err := lantern.SealSaveBlockFrom(key, s.Entry.Platform, s.Entry.TitleID, []byte(s.Block), random)
	if err != nil || sealed != s.Sealed {
		t.Fatalf("sealed: %s %v", sealed, err)
	}
	block, ok := lantern.ReadSaveBlock(key, s.Entry.save(s.Sealed))
	if !ok || block.Person != "5f0c9a1e7b3d4c2a8e6f1b9d0a4c7e35" || block.Name != "Lea" || block.SHA256 != s.Entry.SHA256 ||
		!reflect.DeepEqual(block.Parents, s.Entry.Parents) || block.ContentSHA256 == "" {
		t.Fatalf("%+v %v", block, ok)
	}
	// sealed again from the fields: the same block, read back
	again, err := lantern.SealSaveBlock(key, s.Entry.Platform, s.Entry.TitleID, *block)
	if back, ok := lantern.ReadSaveBlock(key, s.Entry.save(again)); err != nil || !ok || !reflect.DeepEqual(back, block) || again == s.Sealed {
		t.Fatalf("%+v %v %v", back, ok, err)
	}
	for _, c := range v.Refused {
		if got, ok := lantern.ReadSaveBlock(key, c.Entry.save(c.Sealed)); ok {
			t.Errorf("%s: read as %+v", c.Name, got)
		}
	}

	for _, c := range v.Cases {
		var entries []lantern.Save
		for _, b := range c.Raw {
			entries = append(entries, lantern.Save{SaveID: b.SaveID, Parents: b.Parents})
		}
		base := ""
		if c.Base != nil {
			base = *c.Base
		}
		got := lantern.ConcludeSaves(entries, base)
		var of any = got.SaveID
		if got.Verdict == lantern.SaveAsk {
			heads := []any{}
			for _, h := range got.Heads {
				heads = append(heads, h)
			}
			of = heads
		}
		if string(got.Verdict) != c.Concludes || !reflect.DeepEqual(of, c.Of) {
			t.Errorf("%s: %+v, want %s %v", c.Name, got, c.Concludes, c.Of)
		}
	}
}

// L-9.6-6, L-9.6-7
func TestSaveBlocks(t *testing.T) {
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	const platform, title = "switch", "0100ABCD00010000"
	read := func(sealed string, parents []string) bool {
		_, ok := lantern.ReadSaveBlock(key, &lantern.Save{Platform: platform, TitleID: title, SHA256: "ab", Parents: parents, Sealed: &sealed})
		return ok
	}
	seal := func(json string) string {
		sealed, err := lantern.SealSaveBlockFrom(key, platform, title, []byte(json), bytes.NewReader(make([]byte, 56)))
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	// absent and empty parents are not the same
	absent, empty := seal(`{"schema":1,"sha256":"ab"}`), seal(`{"schema":1,"sha256":"ab","parents":[]}`)
	if !read(absent, nil) || read(absent, []string{}) || !read(empty, []string{}) || read(empty, nil) {
		t.Error("absent and empty parents confused")
	}
	for _, bad := range []string{`[]`, `null`, `{"Schema":1,"sha256":"ab"}`, `{"schema":"1","sha256":"ab"}`, `{"schema":1,"sha256":"ab","name":3}`, "{"} {
		if read(seal(bad), nil) {
			t.Error("read:", bad)
		}
	}
	for _, bad := range []string{"", "not base64", base64.StdEncoding.EncodeToString(make([]byte, 104))} {
		if read(bad, nil) {
			t.Error("read:", bad)
		}
	}
	if _, err := lantern.SealSaveBlock(key, platform, title, lantern.SaveBlock{Name: strings.Repeat("a", 1024)}); err == nil {
		t.Error("a block above 1,024 bytes sealed")
	}
	largest, err := lantern.SealSaveBlockFrom(key, platform, title, make([]byte, 1024), bytes.NewReader(make([]byte, 56)))
	if raw, _ := base64.StdEncoding.DecodeString(largest); err != nil || len(raw) != 1128 || len(largest) > lantern.MaxSealedChars {
		t.Error("the largest block:", len(largest), err)
	}
	a, b := lantern.NewPersonID(), lantern.NewPersonID()
	if a == b || len(a) != 32 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Error("person ids", a, b)
	}
	sum := lantern.SHA256Hex(nil)
	for _, bad := range [][]lantern.SaveFile{{{Path: "", SHA256: sum}}, {{Path: "a", SHA256: sum}, {Path: "a", SHA256: sum}},
		{{Path: "a", Size: -1, SHA256: sum}}, {{Path: "a", SHA256: "zz"}}} {
		if _, err := lantern.ContentSHA256(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
}

// The copy a backup is (L-9.6-11 to L-9.6-13).
func TestSaveCopies(t *testing.T) {
	var v struct {
		SaveKey string `json:"save_key"`
		Sealed  struct {
			Entry     lineageEntry `json:"entry"`
			FileKey   string       `json:"file_key"`
			WrapNonce string       `json:"wrap_nonce"`
		} `json:"sealed"`
		Copies []struct {
			Name        string   `json:"name"`
			Block       string   `json:"block"`
			Sealed      string   `json:"sealed"`
			Copy        string   `json:"copy"`
			CopyParents []string `json:"copy_parents"`
		} `json:"copies"`
	}
	testutil.Vectors(t, "save-lineage", &v)
	key, err := lantern.NewSaveKey(unhex(t, v.SaveKey))
	if err != nil || len(v.Copies) == 0 {
		t.Fatal(err)
	}
	s := v.Sealed
	for _, c := range v.Copies {
		block, ok := lantern.ReadSaveBlock(key, s.Entry.save(c.Sealed))
		if !ok || block.Name != "Lea" || block.Copy != c.Copy || !reflect.DeepEqual(block.CopyParents, c.CopyParents) {
			t.Errorf("%s: %+v %v", c.Name, block, ok)
		}
		random := bytes.NewReader(append(unhex(t, s.FileKey), unhex(t, s.WrapNonce)...))
		made, err := lantern.SealSaveBlockFrom(key, s.Entry.Platform, s.Entry.TitleID, []byte(c.Block), random)
		if err != nil || made != c.Sealed {
			t.Errorf("%s: sealed %s %v", c.Name, made, err)
		}
	}

	var ids []string
	for n := range 10 {
		ids = append(ids, fmt.Sprintf("%032x", n))
	}
	const platform, title = "switch", "0100ABCD00010000"
	read := func(line []string, name string) []string {
		t.Helper()
		block := lantern.SaveBlock{SHA256: "ab", Parents: []string{"s_03"}, Name: name, Copy: ids[1], CopyParents: line}
		sealed, err := lantern.SealSaveBlock(key, platform, title, block)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := lantern.ReadSaveBlock(key, &lantern.Save{Platform: platform, TitleID: title, SHA256: "ab", Parents: []string{"s_03"}, Sealed: &sealed})
		if !ok || got.Copy != ids[1] {
			t.Fatalf("%+v %v", got, ok)
		}
		return got.CopyParents
	}
	for _, c := range []struct {
		line, want []string
		name       string
	}{
		{ids, ids[:8], ""},
		{ids, ids[:4], strings.Repeat("x", 762)},
		{ids, nil, strings.Repeat("x", 900)},
		{[]string{}, []string{}, ""},
	} {
		if got := read(c.line, c.name); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%d of name: %v, want %v", len(c.name), got, c.want)
		}
	}
	for _, bad := range []lantern.SaveBlock{{Copy: strings.Repeat("A", 32)}, {CopyParents: append(slices.Clone(ids[:8]), "no")}} {
		if _, err := lantern.SealSaveBlock(key, platform, title, bad); err == nil {
			t.Errorf("%+v sealed", bad)
		}
	}
}
