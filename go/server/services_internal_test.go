// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The services a server requires (SPEC.md § 5.12): the server's rules, on the specification's vectors
// (vectors/asks.json).

// L-5.12-9
func TestServicesVectorsOfWhatAPairingRequestLacks(t *testing.T) {
	var vectors struct {
		Requests []struct {
			Name     string
			Required []string
			Scopes   []string
			Agreed   []string `json:"agreed_services"`
			Lacks    []string
			Status   int
		} `json:"service_requests"`
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Requests) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Requests {
		t.Run(c.Name, func(t *testing.T) {
			levels := map[string]string{}
			for _, name := range c.Required {
				levels[name] = ServiceRequired
			}
			s, err := New(NewMemoryLibrary("/api/lantern"), Options{UID: "3f6b2c1e-9d4a-4e8b-a1c7-5d2e0f9b8a34", Name: "Demo shelf",
				Accounts: NewMemoryAccounts(), Saves: NewMemorySaves(), AppBackups: NewMemoryAppBackups(), AppBackupsMode: AppBackupsOpen, Services: levels})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Shutdown()
			request := map[string]any{"schema": 1, "device": "Deck", "scopes": c.Scopes}
			if c.Agreed != nil {
				request["agreed_services"] = c.Agreed
			}
			body, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "https://lantern.example.org/api/lantern/v1/pairing", strings.NewReader(string(body)))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != c.Status {
				t.Fatalf("%d, not %d: %s", w.Code, c.Status, w.Body)
			}
			waiting := s.Pairing().Waiting()
			if len(c.Lacks) != 0 {
				var problem lantern.Problem
				if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil {
					t.Fatal(err)
				}
				if problem.Code != "agreement_required" || problem.Asks == nil || problem.Asks.Services == nil ||
					!slices.Equal(problem.Asks.Services.Required, c.Required) || len(waiting) != 0 {
					t.Errorf("%s, %d waiting", w.Body, len(waiting))
				}
				return
			}
			var kept []string
			for _, name := range c.Required {
				if slices.Contains(c.Agreed, name) {
					kept = append(kept, name)
				}
			}
			if len(waiting) != 1 || !slices.Equal(waiting[0].AgreedServices, kept) {
				t.Errorf("%+v", waiting)
			}
		})
	}
}
