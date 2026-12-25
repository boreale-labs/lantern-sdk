// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func at(url string) lantern.GrantSource { return lantern.GrantSource{URL: url} }

// urlsOf are the sources a grant names to the caller at address.
func urlsOf(t *testing.T, address string, namer server.SourceNamer) []string {
	t.Helper()
	f := newFixture(t, server.Options{GrantKey: demo.GrantKey(), Sources: namer, ClientAddr: func(*http.Request) string { return address }})
	apps, _ := f.apps("?platform=switch&page_size=5")
	r := f.do("GET", "/api/lantern/v1/grants/sha256/"+apps.Items[0].SHA256, nil)
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "grant")
	var grant lantern.Grant
	r.json(t, &grant)
	if len(grant.Sources) == 0 && bytes.Contains(r.body, []byte(`"sources"`)) {
		t.Error("an empty `sources` is sent")
	}
	var all []string
	for _, s := range grant.Sources {
		all = append(all, s.URL)
	}
	return all
}

// L-19.7-1
func TestAServerNamesOnlyUsableSourcesEightAtMost(t *testing.T) {
	upper, right := strings.Repeat("4A", 32), strings.Repeat("4a", 32)
	var asked server.SourceQuery
	named := []lantern.GrantSource{
		at("http://mirror.example.org/f"), {URL: "https://a.example.org/f", SPKI: &upper}, at("ftp://b.example.org/f"),
		{URL: "https://c.example.org/f", SPKI: &right}, at("https://user:secret@d.example.org/f"),
	}
	for i := range 9 {
		named = append(named, at(fmt.Sprintf("https://m%d.example.org/f", i)))
	}
	got := urlsOf(t, "203.0.113.7", func(_ context.Context, q server.SourceQuery) ([]lantern.GrantSource, error) {
		asked = q
		return named, nil
	})
	if len(got) != lantern.SourcesLimit || got[0] != "https://c.example.org/f" || got[1] != "https://m0.example.org/f" {
		t.Errorf("%q", got)
	}
	if asked.Address != "203.0.113.7" || !lantern.SHA256Pattern.MatchString(asked.SHA256) || asked.Size == 0 || asked.Account != "" {
		t.Errorf("%+v", asked)
	}
}

// L-19.7-4
func TestAPrivateMirrorIsNamedToAPrivateCallerAlone(t *testing.T) {
	namer := func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) {
		return []lantern.GrantSource{at("http://192.168.1.4:8080/f"), at("https://[fd00::4]/f"), at("https://m.example.org/f")}, nil
	}
	for address, want := range map[string]int{"203.0.113.7": 1, "2001:db8::7": 1, "::ffff:203.0.113.7": 1, "not an address": 1,
		"192.168.1.9": 3, "::ffff:192.168.1.9": 3, "fd00::9": 3, "127.0.0.1": 3} {
		if got := urlsOf(t, address, namer); len(got) != want {
			t.Errorf("%s: %q", address, got)
		}
	}
}

func TestANamerThatFailsCostsNoGrant(t *testing.T) {
	for name, namer := range map[string]server.SourceNamer{
		"an error": func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) {
			return []lantern.GrantSource{at("https://m.example.org/f")}, errors.New("the list of mirrors")
		},
		"a panic": func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) { panic("x") },
		"none":    func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) { return nil, nil },
	} {
		if got := urlsOf(t, "203.0.113.7", namer); got != nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	if _, err := server.New(server.NewMemoryLibrary(demo.Base), server.Options{UID: uid, Name: "x", Sources: func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) { return nil, nil }}); err == nil {
		t.Error("Sources without a GrantKey")
	}
}

// L-19.7-19
func TestCallersAreSpreadOverTheMirrors(t *testing.T) {
	low, high, odd := lantern.LoadLow, lantern.LoadHigh, "someday"
	mirrors := []lantern.GrantSource{{URL: "https://busy.example.org/f", Load: &high}, at("https://a.example.org/f"),
		{URL: "https://b.example.org/f", Load: &odd}, at("https://c.example.org/f"), {URL: "https://free.example.org/f", Load: &low}}
	second := map[string]int{}
	for i := range 300 {
		q := server.SourceQuery{SHA256: strings.Repeat("0", 64), Address: fmt.Sprintf("192.0.2.%d", i%256)}
		got := server.Spread(mirrors, q)
		if got[0].URL != "https://free.example.org/f" || got[4].URL != "https://busy.example.org/f" {
			t.Fatalf("%+v", got)
		}
		if !slices.EqualFunc(got, server.Spread(mirrors, q), func(a, b lantern.GrantSource) bool { return a.URL == b.URL }) {
			t.Fatal("another order for the same caller")
		}
		second[got[1].URL]++
	}
	for url, n := range second {
		if n < 50 {
			t.Errorf("%s is first for %d callers of 300", url, n)
		}
	}
	if len(second) != 3 {
		t.Errorf("%v", second)
	}
}

// L-22.4-1: a library cuts its files by lantern-fixed-1, and refuses one that is not what was announced.
func TestWithFixedChunks(t *testing.T) {
	lib := server.NewMemoryLibrary(demo.Base, server.WithFixedChunks(65536))
	data := demo.Blob("fixed", 200_000)
	app := lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Format: "nsp"}
	listed, err := lib.AddAppBytes(app, data)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := lib.ChunkIndex(context.Background(), listed.SHA256)
	index, err := lantern.ReadChunkIndex(raw, listed.Chunks, listed.SHA256, listed.Size)
	if err != nil || index.Alg != lantern.FixedChunker || len(index.Chunks) != 4 {
		t.Errorf("%+v %v", index, err)
	}
	file := server.FileOfBytes(data)
	file.SHA256 = strings.Repeat("0", 64)
	if _, err := lib.AddApp(app, file); err == nil {
		t.Error("a file that is not the one announced")
	}
}
