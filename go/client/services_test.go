// SPDX-License-Identifier: MIT

package client_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The services a server requires (SPEC.md § 5.12) and saves closed to new ones (§ 9.1): what the client sends, and
// what it does not.

const theServices = `{"services": {"required": ["app_backups"], "proposed": ["saves"]}}`

func agreeingToServices(services ...string) client.PairOptions {
	return client.PairOptions{Bearer: true, AgreedServices: services}
}

// L-5.12-8: only the required services whose scope is asked for, to a server that requires one.
func TestServicesAgreedGoToAServerThatRequiresAndToNoOther(t *testing.T) {
	for name, c := range map[string]struct {
		asks   string
		scopes []string
		agreed []any
	}{
		"the required one alone":         {theServices, []string{"library", "app_backups", "saves"}, []any{"app_backups"}},
		"the required one is not asked":  {theServices, []string{"library", "saves"}, nil},
		"no asks":                        {"", []string{"library", "saves"}, nil},
		"a service that is only offered": {`{"services": {"required": [], "proposed": ["saves"]}}`, []string{"library", "saves"}, nil},
	} {
		a, cl := newAsking(t, c.asks)
		if _, err := cl.Pair(t.Context(), "Lea's Switch", c.scopes, agreeingToServices("saves", "app_backups")); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		sent := a.sent()
		if len(sent) != 1 {
			t.Errorf("%s: %d requests", name, len(sent))
			continue
		}
		got, has := sent[0]["agreed_services"]
		if has != (c.agreed != nil) || (has && !slices.Equal(got.([]any), c.agreed)) {
			t.Errorf("%s: agreed_services %v, not %v", name, got, c.agreed)
		}
	}
}

// L-5.12-7, L-5.12-13: no code is asked for, and nothing is sent; with an invitation too.
func TestServicesNoCodeIsAskedForWithoutARequiredOne(t *testing.T) {
	invited := agreeingToServices()
	invited.Invitation = "ABCD-EFGH"
	for name, c := range map[string]struct {
		asks string
		opts client.PairOptions
		why  string
	}{
		"never asked":     {theServices, bearer, "refused"},
		"another one":     {theServices, agreeingToServices("saves"), "refused"},
		"an invitation":   {theServices, invited, "refused"},
		"a later service": {`{"services": {"required": ["wishes"], "proposed": []}}`, agreeingToServices("wishes"), "older"},
	} {
		a, cl := newAsking(t, c.asks)
		_, err := cl.Pair(t.Context(), "Lea's Switch", []string{"library", "app_backups"}, c.opts)
		var not *lantern.NotAgreedError
		if !errors.As(err, &not) || not.Why != c.why {
			t.Errorf("%s: %v", name, err)
		}
		if sent := a.sent(); len(sent) != 0 {
			t.Errorf("%s: a request was sent: %v", name, sent)
		}
	}
}

// savesServer offers saves with these limits, and counts in sent every request but the handshake's.
func savesServer(t *testing.T, limits string, sent *int) *client.Client {
	t.Helper()
	var hello map[string]json.RawMessage
	if err := json.Unmarshal(testutil.Read(t, "examples", "v1", "handshake.json"), &hello); err != nil {
		t.Fatal(err)
	}
	delete(hello, "asks")
	hello["features"], hello["limits"] = json.RawMessage(`{"library": 1, "saves": 1}`), json.RawMessage(limits)
	body, err := json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/lantern" {
			*sent++
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// L-9.1-5: nothing but the handshake leaves.
func TestServicesNoSaveIsSentToAServerClosedToNewOnes(t *testing.T) {
	for name, closed := range map[string]bool{"closed": true, "open": false} {
		sent := 0
		limits := `{"saves_new": true}`
		if closed {
			limits = `{"saves_new": false}`
		}
		c := savesServer(t, limits, &sent)
		open, err := c.SavesOpen(t.Context())
		if err != nil || open == closed {
			t.Errorf("%s: open %v %v", name, open, err)
		}
		if !closed {
			continue
		}
		_, one := c.UploadSave(t.Context(), "0100000000010000", client.SaveMeta{}, []byte("PK\x05\x06"+strings.Repeat("\x00", 18)))
		_, two := c.StartSaveUpload(t.Context(), "0100000000010000", client.SaveMeta{}, 1, strings.Repeat("0", 64))
		for _, err := range []error{one, two} {
			if err == nil || !strings.Contains(err.Error(), "no more saves") {
				t.Errorf("%v", err)
			}
		}
		if sent != 0 {
			t.Errorf("%d requests left", sent)
		}
	}
}
