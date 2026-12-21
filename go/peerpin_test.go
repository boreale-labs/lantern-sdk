// SPDX-License-Identifier: MIT

package lantern_test

import (
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

func TestPeerPinningVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name string `json:"name"`
			Pin  *struct {
				Mode string `json:"mode"`
				SPKI string `json:"spki"`
			} `json:"pin"`
			TLS       bool     `json:"tls"`
			Announced *string  `json:"announced_spki"`
			Presented *string  `json:"presented_spki"`
			State     string   `json:"state"`
			Asks      bool     `json:"asks"`
			Choices   []string `json:"choices"`
			Default   *string  `json:"default"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "peer-pinning", &v)
	if len(v.Cases) == 0 {
		t.Fatal("no vectors")
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, c := range v.Cases {
		var pin *lantern.PeerPin
		if c.Pin != nil {
			pin = &lantern.PeerPin{Mode: lantern.PeerPinMode(c.Pin.Mode), SPKI: c.Pin.SPKI}
		}
		state := lantern.ClassifyPeer(pin, lantern.PeerObservation{TLS: c.TLS, Announced: str(c.Announced), Presented: str(c.Presented)})
		if string(state) != c.State || state.Asks() != c.Asks {
			t.Errorf("%s: %s (asks %t), want %s (asks %t)", c.Name, state, state.Asks(), c.State, c.Asks)
		}
		if state.Asks() {
			if state.Reason() == "" {
				t.Errorf("%s: no words for the user", c.Name)
			}
			if len(lantern.PeerChoices) != len(c.Choices) || string(lantern.PeerChoices[len(c.Choices)-1]) != str(c.Default) {
				t.Errorf("%s: choices %v, default %s", c.Name, lantern.PeerChoices, str(c.Default))
			}
			for i, ch := range c.Choices {
				if string(lantern.PeerChoices[i]) != ch {
					t.Errorf("%s: choice %d is %s, want %s", c.Name, i, lantern.PeerChoices[i], ch)
				}
			}
		} else if state.Reason() != "" {
			t.Errorf("%s: words for a state that does not ask", c.Name)
		}
	}
}

func TestMemoryPeerPinStore(t *testing.T) {
	var s lantern.MemoryPeerPinStore
	if p, err := s.Pin("a"); p != nil || err != nil {
		t.Fatal("a pin out of nothing")
	}
	s.Save("a", lantern.PeerPin{Mode: lantern.PinPlain})
	s.Save("a", lantern.PeerPin{Mode: lantern.PinTLS, SPKI: "x"}) // in place of the former
	if p, _ := s.Pin("a"); p == nil || p.Mode != lantern.PinTLS {
		t.Fatalf("%+v", p)
	}
	if p, _ := s.Pin("b"); p != nil {
		t.Fatal("a pin of one uid for another")
	}
	if all, _ := s.Pins(); len(all) != 1 {
		t.Fatalf("%v", all)
	}
	s.Forget("a")
	if p, _ := s.Pin("a"); p != nil {
		t.Fatal("a forgotten pin")
	}
}

// The peers with no uid (vectors/peer-pinning.json, "no_uid"; L-19.5-6, L-19.6-10): no pin counts,
// the state asks, and the user is offered trust once and refuse.
func TestPeerWithNoUIDVectors(t *testing.T) {
	var v struct {
		NoUID []struct {
			Name      string   `json:"name"`
			TLS       bool     `json:"tls"`
			Announced *string  `json:"announced_spki"`
			Presented *string  `json:"presented_spki"`
			State     string   `json:"state"`
			Asks      bool     `json:"asks"`
			Choices   []string `json:"choices"`
			Default   string   `json:"default"`
		} `json:"no_uid"`
	}
	testutil.Vectors(t, "peer-pinning", &v)
	if len(v.NoUID) == 0 {
		t.Fatal("no vectors")
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, c := range v.NoUID {
		// a pin that matches, kept for something else, must not matter
		pin := &lantern.PeerPin{Mode: lantern.PinTLS, SPKI: str(c.Presented)}
		for _, held := range []*lantern.PeerPin{nil, pin} {
			state := lantern.ClassifyPeer(held, lantern.PeerObservation{TLS: c.TLS, Announced: str(c.Announced), Presented: str(c.Presented), NoUID: true})
			if string(state) != c.State || state.Asks() != c.Asks {
				t.Errorf("%s: %s (asks %t), want %s", c.Name, state, state.Asks(), c.State)
			}
		}
		choices := lantern.PeerChoicesFor(false)
		if len(choices) != len(c.Choices) || string(choices[len(choices)-1]) != c.Default {
			t.Errorf("%s: choices %v, default %s", c.Name, choices, c.Default)
		}
		for i, ch := range c.Choices {
			if string(choices[i]) != ch {
				t.Errorf("%s: choice %d is %s, want %s", c.Name, i, choices[i], ch)
			}
		}
	}
	if got := lantern.PeerChoicesFor(true); len(got) != 3 {
		t.Errorf("a peer with a uid has three choices, got %v", got)
	}
}
