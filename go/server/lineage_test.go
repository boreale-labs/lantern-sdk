// SPDX-License-Identifier: MIT

package server_test

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func (k *keep) saved(token string, data []byte, headers ...string) lantern.Save {
	k.t.Helper()
	r := k.post(token, saveTitle, data, headers...)
	if r.StatusCode != 201 {
		k.t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	var save lantern.Save
	r.json(k.t, &save)
	return save
}

func (k *keep) ids(user string) []string {
	k.t.Helper()
	all, err := k.saves.Saves(k.t.Context(), user)
	if err != nil {
		k.t.Fatal(err)
	}
	var out []string
	for _, s := range all {
		out = append(out, s.SaveID)
	}
	return out
}

// L-9.6-1, L-9.6-2
func TestSaveLineageHeaders(t *testing.T) {
	k := newKeep(t, server.Options{EncryptedSaves: true})
	const parents = "Lantern-Save-Parents"
	first := k.saved("et_lea", zipOf(t, 10), parents, "none")
	second := k.saved("et_lea", zipOf(t, 10), parents, first.SaveID+", s_gone")
	if first.Parents == nil || len(first.Parents) != 0 || !slices.Equal(second.Parents, []string{first.SaveID, "s_gone"}) {
		t.Fatal(first.Parents, second.Parents)
	}
	if third := k.saved("et_lea", zipOf(t, 10)); third.Parents != nil || third.Sealed != nil {
		t.Fatal("absent kept as something", third.Parents)
	}
	listed := k.as("et_lea", "GET", "/saves", nil)
	if strings.Count(string(listed.body), `"parents"`) != 2 || !strings.Contains(string(listed.body), `"parents":[]`) ||
		strings.Contains(string(listed.body), "device_id") {
		t.Fatalf("%s", listed.body)
	}

	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	data, err := lantern.EncryptBytes(key, zipOf(t, 10))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := key.KeyID()
	encrypted := []string{"Lantern-Save-Encryption", lantern.SaveScheme + "; key_id=" + id}
	with := func(name, value string) []string { return append(slices.Clone(encrypted), name, value) }
	sealed, err := lantern.SealSaveBlock(key, "switch", saveTitle, lantern.SaveBlock{})
	if err != nil {
		t.Fatal(err)
	}
	if got := k.saved("et_lea", data, with("Lantern-Save-Sealed", sealed)...); got.Sealed == nil || *got.Sealed != sealed {
		t.Fatal("sealed not given back")
	}
	other, _ := lantern.GenerateSaveKey()
	foreign, _ := lantern.SealSaveBlock(other, "switch", saveTitle, lantern.SaveBlock{})
	before := k.ids("lea")
	for name, headers := range map[string][]string{
		"empty":           {parents, ""},
		"not an id":       {parents, "a b"},
		"9 ids":           {parents, "a,b,c,d,e,f,g,h,i"},
		"twice":           {parents, "a,a"},
		"another key":     with("Lantern-Save-Sealed", foreign),
		"not Base64":      with("Lantern-Save-Sealed", "not base64"),
		"too long":        with("Lantern-Save-Sealed", strings.Repeat("A", 1540)),
		"too short":       with("Lantern-Save-Sealed", base64.StdEncoding.EncodeToString([]byte("LTNSEAL1"))),
		"sealed in clear": {"Lantern-Save-Sealed", sealed},
		"an empty sealed": with("Lantern-Save-Sealed", ""),
	} {
		body := data
		if len(headers) == 2 {
			body = zipOf(t, 10)
		}
		if r := k.post("et_lea", saveTitle, body, headers...); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	if !slices.Equal(k.ids("lea"), before) {
		t.Error("a refused one was kept")
	}
	preflight := k.do("OPTIONS", "/api/lantern/v1/saves/"+saveTitle, nil, "Origin", "https://app.example.org", "Access-Control-Request-Method", "POST")
	if allowed := preflight.Header.Get("Access-Control-Allow-Headers"); allowed != "" &&
		!(strings.Contains(allowed, "Lantern-Save-Parents") && strings.Contains(allowed, "Lantern-Save-Sealed")) {
		t.Error(allowed)
	}
}

// L-9.6-3
func TestHeadsAndEachDevicesNewestAreKept(t *testing.T) {
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Kept: 2}})
	if _, err := k.accounts.AddToken("et_lea2", "lea", "Lea's other Switch", []string{"saves"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	const parents = "Lantern-Save-Parents"
	base := k.saved("et_lea", zipOf(t, 10), parents, "none").SaveID
	fork := k.saved("et_lea", zipOf(t, 10), parents, base).SaveID
	other := k.saved("et_lea2", zipOf(t, 10)).SaveID // no parents: no head, but the other device's newest
	tip := base
	for range 3 {
		tip = k.saved("et_lea", zipOf(t, 10), parents, tip).SaveID
	}
	if got := k.ids("lea"); !slices.Equal(got, []string{fork, other, tip}) {
		t.Fatalf("%v, not %v", got, []string{fork, other, tip})
	}
}

// L-9.6-4, L-9.6-5
func TestAFullAccountOfSaves(t *testing.T) {
	size := int64(len(zipOf(t, 100)))
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: size, Size: size, Chunk: 64, Total: 2 * size, Kept: 3}})
	var hello lantern.Handshake
	k.as("et_lea", "GET", "", nil).json(t, &hello)
	if l := hello.Limits; l == nil || l.SaveLineage == nil || !*l.SaveLineage || l.SavesTotalSize == nil || *l.SavesTotalSize != 2*size {
		t.Fatalf("%+v", hello.Limits)
	}
	data := zipOf(t, 100)
	opening := map[string]any{"schema": 1, "size": size, "sha256": lantern.SHA256Hex(data), "parents": []string{}}
	open := func() response { return k.json("et_lea", "POST", "/saves/"+saveTitle+"/uploads", opening) }
	k.saved("et_lea", data)
	var upload lantern.Upload // opened while there is room
	r := open()
	if r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.json(t, &upload)
	k.saved("et_lea", data)
	before := k.ids("lea")
	k.post("et_lea", saveTitle, data).problem(t, 413, "too_large")
	open().problem(t, 413, "too_large")
	path := upload.Upload[strings.Index(upload.Upload, "/uploads/"):]
	for at := 0; at < len(data); at += 64 {
		part := data[at:min(at+64, len(data))]
		r = k.as("et_lea", "PATCH", path, part, "Content-Type", "application/offset+octet-stream", "Upload-Offset", strconv.Itoa(at))
		if at+64 >= len(data) {
			r.problem(t, 413, "too_large")
		} else if r.StatusCode != 204 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
	}
	if left, err := k.saves.Uploads(t.Context()); err != nil || len(left) != 0 || !slices.Equal(k.ids("lea"), before) {
		t.Fatalf("kept or dropped something: %v %v %v", left, k.ids("lea"), err)
	}
	// what the limit per title drops makes the room
	k = newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: size, Size: size, Total: 2 * size, Kept: 2, Chunk: 64}})
	for range 3 {
		k.saved("et_lea", data)
	}
}

// plainSaves is an app's own store that keeps no lineage.
type plainSaves struct{ server.SaveStore }

func TestAStoreWithoutLineageStillWorks(t *testing.T) {
	k := newKeep(t, server.Options{Saves: plainSaves{server.NewMemorySaves()}})
	var hello lantern.Handshake
	k.as("et_lea", "GET", "", nil).json(t, &hello)
	if l := hello.Limits; l == nil || l.SaveLineage != nil || l.SavesTotalSize == nil || *l.SavesTotalSize != 2<<30 {
		t.Fatalf("%+v", hello.Limits)
	}
	if got := k.saved("et_lea", zipOf(t, 10), "Lantern-Save-Parents", "none"); got.Parents != nil {
		t.Fatal("parents taken by a server that does not keep them", got.Parents)
	}
}
