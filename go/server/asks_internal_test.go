// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"strconv"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// What a server asks for (SPEC.md § 5.10): the server's rules, on the specification's vectors (vectors/asks.json).

// L-5.10-73, L-5.10-74: a use that is required, never a section.
func TestAsksVectorsOfWhatAPairingRequestLacks(t *testing.T) {
	var vectors struct {
		Requests []struct {
			Name             string
			Required, Agreed []string
			Lacks            []string
			Status           int
		}
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Requests) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Requests {
		t.Run(c.Name, func(t *testing.T) {
			lacks := asksLacking(c.Required, c.Agreed)
			status := 200
			if len(lacks) > 0 {
				status = 403
			}
			if !slices.Equal(lacks, c.Lacks) || status != c.Status {
				t.Errorf("lacks %v (%d), not %v (%d)", lacks, status, c.Lacks, c.Status)
			}
		})
	}
}

// L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83
func TestAsksVectorsOfWhetherADeviceMeetsWhatIsRequiredAndIsHeld(t *testing.T) {
	var vectors struct {
		Devices []struct {
			Name     string
			Required []string
			Entries  []struct{ Uses, Refused, Stopped []string }
			Paired   string
			Now      string
			HeldFrom *string `json:"held_from"`
			Account  bool
			Meets    bool
			Held     bool
		}
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Devices) == 0 {
		t.Fatal("no vectors")
	}
	when := func(text string) time.Time {
		t.Helper()
		at, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for _, c := range vectors.Devices {
		t.Run(c.Name, func(t *testing.T) {
			var entries []StoredTelemetry
			for i, e := range c.Entries {
				entries = append(entries, StoredTelemetry{TelemetryKey: TelemetryKey{User: "lea", Console: "k7Xc2Rj9TqLw4VbZs81NfA", Homebrew: "org.example.app" + strconv.Itoa(i)},
					DeviceID: "d_1", Uses: e.Uses, Refused: e.Refused, Stopped: e.Stopped})
			}
			var heldFrom time.Time
			if c.HeldFrom != nil {
				heldFrom = when(*c.HeldFrom)
			}
			if got := asksMet(c.Required, entries); got != c.Meets {
				t.Errorf("meets %v", got)
			}
			if got := asksHeld(c.Required, entries, when(c.Paired), when(c.Now), heldFrom, c.Account); got != c.Held {
				t.Errorf("held %v", got)
			}
		})
	}
}

// L-5.10-68: what the owner's choices are, in the text's order.
func TestAsksChosenInTheTextsOrder(t *testing.T) {
	required, proposed, err := asksChosen([]string{"view", "play"}, []string{"system"}, lantern.TelemetrySections, []string{"view"})
	if err != nil || !slices.Equal(required, []string{"play", "view"}) || !slices.Equal(proposed, []string{"system"}) {
		t.Errorf("%v %v %v", required, proposed, err)
	}
}
