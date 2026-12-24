// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"slices"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type sourceVectors struct {
	Lists []struct {
		Name    string          `json:"name"`
		Sources json.RawMessage `json:"sources"`
		Usable  []int           `json:"usable"`
	} `json:"lists"`
	Connections []struct {
		Name       string              `json:"name"`
		Source     lantern.GrantSource `json:"source"`
		Presented  *string             `json:"certificate_spki"`
		Vouched    *bool               `json:"ca_store_accepts"`
		SendsGrant bool                `json:"sends_grant"`
	} `json:"connections"`
	Answers []struct {
		Name    string             `json:"name"`
		Status  *int               `json:"status"`
		Matches *bool              `json:"matches"`
		Then    lantern.SourceStep `json:"then"`
	} `json:"answers"`
	Choices []struct {
		Name    string                `json:"name"`
		Sources []lantern.GrantSource `json:"sources"`
		Rates   []*float64            `json:"rates"`
		Takes   *int                  `json:"takes"`
	} `json:"choices"`
}

func loadSourceVectors(t *testing.T) (v sourceVectors) {
	t.Helper()
	if err := json.Unmarshal(testutil.Read(t, "vectors", "sources.json"), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Lists) == 0 || len(v.Connections) == 0 || len(v.Answers) == 0 || len(v.Choices) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

// L-19.7-5
func TestSourceListVectors(t *testing.T) {
	for _, c := range loadSourceVectors(t).Lists {
		doc := map[string]any{"schema": 1, "sha256": "", "size": 1, "grant": "g", "expires": ""}
		if c.Sources != nil {
			doc["sources"] = c.Sources
		}
		raw, _ := json.Marshal(doc)
		var grant lantern.Grant
		if err := json.Unmarshal(raw, &grant); err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var given []struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(c.Sources, &given)
		var want, got []string
		for _, i := range c.Usable {
			want = append(want, given[i].URL)
		}
		for _, s := range grant.Sources {
			got = append(got, s.URL)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", c.Name, got, want)
		}
	}
}

// L-19.7-6, L-19.7-18
func TestSourceConnectionVectors(t *testing.T) {
	for _, c := range loadSourceVectors(t).Connections {
		presented := ""
		if c.Presented != nil {
			presented = *c.Presented
		}
		if got := lantern.SourceTrusted(c.Source, presented, c.Vouched != nil && *c.Vouched); got != c.SendsGrant {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
}

// L-19.7-9, L-19.7-11, L-19.7-12
func TestSourceAnswerVectors(t *testing.T) {
	for _, c := range loadSourceVectors(t).Answers {
		status := 0
		if c.Status != nil {
			status = *c.Status
		}
		if got := lantern.AfterSource(status, c.Matches != nil && *c.Matches); got != c.Then {
			t.Errorf("%s: %s, want %s", c.Name, got, c.Then)
		}
	}
}

// L-19.7-20, L-19.7-21
func TestSourceChoiceVectors(t *testing.T) {
	for _, c := range loadSourceVectors(t).Choices {
		loads, rates, want := []string{}, []float64{}, -1
		for _, s := range c.Sources {
			load := ""
			if s.Load != nil {
				load = *s.Load
			}
			loads = append(loads, load)
		}
		for _, r := range c.Rates {
			if r == nil {
				rates = append(rates, -1)
			} else {
				rates = append(rates, *r)
			}
		}
		if c.Takes != nil {
			want = *c.Takes
		}
		if got := lantern.ChooseSource(loads, rates); got != want {
			t.Errorf("%s: %d, want %d", c.Name, got, want)
		}
	}
}
