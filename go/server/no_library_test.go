package server_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// noLibrary is a server with no library (SPEC.md § 6), with the homebrew asked.
func noLibrary(t *testing.T, homebrew bool) (*httptest.Server, string) {
	t.Helper()
	lib := server.NewMemoryLibrary("/api/lantern", server.WithoutLibrary(), server.WithJournal(0))
	var url string
	if homebrew {
		p, file, err := server.MakePackage([]byte("a tool"), "nro", "switch", "org.example.nightlight", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		added, err := lib.AddHomebrew(lantern.Homebrew{ID: "org.example.nightlight", Platform: "switch", Kind: ptr("tool"),
			Name: "Night Light", Version: "1.0.0", Build: 100, Package: p}, map[string]server.File{p.File: file})
		if err != nil {
			t.Fatal(err)
		}
		url = added.Package.File
	}
	s, err := server.New(lib, server.Options{UID: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", Name: "Shelf", Public: true})
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	return h, url
}

func status(t *testing.T, method, url string) int {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// L-6-1, L-6-2, L-6-4
func TestNoLibrary(t *testing.T) {
	h, file := noLibrary(t, true)
	for _, path := range []string{"apps", "changes", "sections"} {
		if got := status(t, http.MethodGet, h.URL+"/api/lantern/v1/"+path); got != http.StatusNotFound {
			t.Errorf("%s: %d", path, got)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if got := status(t, method, h.URL+file); got != http.StatusOK {
			t.Errorf("%s of a homebrew's file: %d", method, got)
		}
	}
	bare, _ := noLibrary(t, false)
	if got := status(t, http.MethodGet, bare.URL+"/api/lantern/v1/files/f_nothing"); got != http.StatusNotFound {
		t.Errorf("a file with no family that names one: %d", got)
	}
}
