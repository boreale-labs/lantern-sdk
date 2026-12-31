// SPDX-License-Identifier: MIT

package lantern_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// L-5.4-18: a server that moved is known by the key pinned there.
func TestAKeptKeyServesItsOriginOrItsPin(t *testing.T) {
	pin, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	k := lantern.KeptKey{URL: "https://192.0.2.10/", Key: "c2VlZA==", SPKI: pin}
	if !k.Serves("https://shelf.example.org/", strings.ToUpper(pin)) || !k.Serves("https://192.0.2.10:443/", other) {
		t.Error("not served")
	}
	if k.Serves("https://shelf.example.org/", other) || k.Serves("https://shelf.example.org/", "") {
		t.Error("served to another")
	}
	k.SPKI = ""
	if k.Serves("https://shelf.example.org/", "") || k.Serves("http://192.0.2.10/", "") {
		t.Error("served to another without a pin")
	}
	if strings.Contains(fmt.Sprint(k, &k), k.Key) {
		t.Error("the key is shown")
	}
}

// L-5.4-17, L-5.8-8: the file of the servers, Python's too.
func TestTheFileKeepsTheKeysOfForgottenServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	const uid = "0a1b2c3d-0000-4000-8000-000000000000"
	write(`{"schema":1,"later":true,"keys":null,"servers":{"` + uid + `":{"uid":"` + uid + `","url":"https://shelf.example.org/","token":"et_a","key":"c2VlZA==","spki":"ab"}}}`)
	store := &lantern.FileServerStore{Path: path}
	if err := store.Forget(uid); err != nil {
		t.Fatal(err)
	}
	want := `"keys":{"` + uid + `":{"url":"https://shelf.example.org/","key":"c2VlZA==","spki":"ab"}}`
	if got := read(); !strings.Contains(got, want) || !strings.Contains(got, `"later":true`) || strings.Contains(got, "et_a") {
		t.Errorf("once forgotten: %s", got)
	}
	k, err := (&lantern.FileServerStore{Path: path}).KeptKey(uid)
	if err != nil || k == nil || *k != (lantern.KeptKey{URL: "https://shelf.example.org/", Key: "c2VlZA==", SPKI: "ab"}) {
		t.Errorf("read again: %v %v", k, err)
	}
	if err := store.Save(&lantern.ServerRecord{UID: uid, URL: "https://shelf.example.org/", Token: "et_b", Key: "b3RoZXI="}); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, `"keys":{}`) {
		t.Errorf("a new key takes the kept one's place: %s", got)
	}

	// a newer schema is absent and never written over
	newer := `{"schema":2,"keys":{"` + uid + `":{"url":"https://shelf.example.org/","key":"c2VlZA=="}}}`
	write(newer)
	if k, err := store.KeptKey(uid); k != nil || err != nil {
		t.Errorf("of a newer file: %v %v", k, err)
	}
	if err := store.Forget(uid); !errors.Is(err, lantern.ErrNewerOnDisk) || read() != newer {
		t.Errorf("written over: %v", err)
	}
}
