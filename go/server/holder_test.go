// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// holderVectors is what a holder reads of spec/vectors/offline.json.
type holderVectors struct {
	Time int64  `json:"time"`
	UID  string `json:"uid"`
	Key  struct {
		Public []byte `json:"public_key"`
	} `json:"key"`
	Requests []struct {
		Name       string            `json:"name"`
		Method     string            `json:"method"`
		URI        string            `json:"uri"`
		SHA        string            `json:"sha256"`
		Headers    map[string]string `json:"headers"`
		Withdrawn  json.RawMessage   `json:"withdrawn"`
		ServerTime int64             `json:"server_time"`
		Account    string            `json:"account"`
		SPKI       string            `json:"holder_spki"`
		Names      []string          `json:"holder_names"`
		Serves     bool              `json:"serves"`
	} `json:"requests"`
	Visits []struct {
		Name  string `json:"name"`
		SPKI  string `json:"holder_spki"`
		URI   string `json:"uri"`
		SHA   string `json:"sha256"`
		Steps []struct {
			After     int64             `json:"after"`
			Status    int               `json:"status"`
			Withdrawn json.RawMessage   `json:"withdrawn"`
			Headers   map[string]string `json:"headers"`
			Serves    bool              `json:"serves"`
		} `json:"steps"`
	} `json:"visits"`
}

func readHolderVectors(t *testing.T) *holderVectors {
	t.Helper()
	v := &holderVectors{}
	testutil.Vectors(t, "offline", v)
	if len(v.Requests) == 0 || len(v.Visits) == 0 {
		t.Fatal("no vector")
	}
	return v
}

func headersOf(values map[string]string) http.Header {
	h := http.Header{}
	for name, value := range values {
		h.Set(name, value)
	}
	return h
}

func unixDate(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}

// What a holder serves (L-27.4-1, L-27.4-2, L-27.4-3, L-27.4-4, L-27.4-9, L-27.4-11, L-27.5-6).
func TestHolderRequests(t *testing.T) {
	v := readHolderVectors(t)
	for _, c := range v.Requests {
		t.Run(c.Name, func(t *testing.T) {
			holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, Account: c.Account, SPKI: c.SPKI, Hosts: c.Names,
				Now: func() time.Time { return time.Unix(v.Time, 0) },
				Ask: func(context.Context) lantern.WithdrawnAnswer {
					return lantern.WithdrawnAnswer{Status: 200, Document: c.Withdrawn, Date: unixDate(c.ServerTime)}
				}})
			if err != nil {
				t.Fatal(err)
			}
			asked := func() Why {
				return holder.whyNot(t.Context(), c.Method, c.URI, headersOf(c.Headers), c.SHA)
			}
			if why := asked(); (why == Allowed) != c.Serves {
				t.Errorf("%q, want served: %v", why, c.Serves)
			}
			if why := asked(); why == Allowed {
				t.Error("the same nonce twice")
			}
		})
	}
}

// How a holder asks its server, through restarts too (L-27.4-5, L-27.4-6, L-27.4-7).
func TestHolderVisits(t *testing.T) {
	v := readHolderVectors(t)
	for _, c := range v.Visits {
		for name, restarts := range map[string]bool{c.Name: false, c.Name + ", through restarts": true} {
			t.Run(name, func(t *testing.T) {
				var after int64
				var said lantern.WithdrawnAnswer
				var kept []byte
				start := func() *Holder {
					var state *HolderState
					if kept != nil {
						if err := json.Unmarshal(kept, &state); err != nil {
							t.Fatal(err)
						}
					}
					holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, SPKI: c.SPKI, Kept: state,
						Save: func(s HolderState) (err error) {
							kept, err = json.Marshal(s)
							return err
						},
						OnError: func(err error) { t.Error(err) },
						Ask:     func(context.Context) lantern.WithdrawnAnswer { return said },
						Now:     func() time.Time { return time.Unix(v.Time+after, 0) },
						Elapsed: func() time.Duration { return time.Duration(after) * time.Second }})
					if err != nil {
						t.Fatal(err)
					}
					return holder
				}
				holder := start()
				for _, step := range c.Steps {
					after = step.After
					said = lantern.WithdrawnAnswer{Status: step.Status, Document: step.Withdrawn, Date: time.Unix(v.Time+after, 0)}
					if restarts && after > 0 && after%60 == 0 {
						holder = start()
					}
					if why := holder.whyNot(t.Context(), http.MethodGet, c.URI, headersOf(step.Headers), c.SHA); (why == Allowed) != step.Serves {
						t.Errorf("after %d s: %q, want served: %v", after, why, step.Serves)
					}
				}
			})
		}
	}
}

// A console that shares still gives its card after a restart while its server is away, until that server refuses it
// (L-27.5-10).
func TestHolderKeepsItsCard(t *testing.T) {
	v := readHolderVectors(t)
	list := v.Requests[0].Withdrawn
	said := lantern.WithdrawnAnswer{Status: 200, Document: list}
	var kept []byte
	start := func() *Holder {
		var state *HolderState
		if kept != nil {
			if err := json.Unmarshal(kept, &state); err != nil {
				t.Fatal(err)
			}
		}
		holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, Kept: state, Save: func(s HolderState) (err error) {
			kept, err = json.Marshal(s)
			return err
		}, Ask: func(context.Context) lantern.WithdrawnAnswer { return said }})
		if err != nil {
			t.Fatal(err)
		}
		return holder
	}
	holder := start()
	holder.Follow(t.Context())
	if holder.Card() != "" || strings.Contains(string(kept), "card") {
		t.Errorf("a card that nobody gave: %s", kept)
	}
	holder = start()
	holder.SetCard("a.card")
	if holder.Keep().Card != "a.card" {
		t.Error("the card is not kept at once")
	}
	holder.Follow(t.Context())
	said = lantern.WithdrawnAnswer{}
	for range 2 { // started again twice, its server away
		if holder = start(); holder.Card() != "a.card" || !holder.Follow(t.Context()) {
			t.Errorf("after a restart: %q", holder.Card())
		}
	}
	holder = start()
	holder.SetCard("")
	holder.Follow(t.Context())
	if holder = start(); holder.Card() != "" {
		t.Errorf("a card given back: %q", holder.Card())
	}
}

// Every refusal is the same, with the holder's own time and no challenge (L-27.4-3, L-27.4-8), and a request from another
// device in clear is one, whatever Host it names (L-27.4-9).
func TestHolderAnswers(t *testing.T) {
	v := readHolderVectors(t)
	served := v.Requests[0]
	late := v.Time + 1000
	holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, SPKI: served.SPKI, Hosts: []string{"north.example.org"},
		Now: func() time.Time { return time.Unix(v.Time, 0) },
		Ask: func(context.Context) lantern.WithdrawnAnswer {
			return lantern.WithdrawnAnswer{Status: 200, Document: served.Withdrawn, Date: time.Unix(late, 0)}
		}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(from string, headers map[string]string) (*httptest.ResponseRecorder, bool) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, strings.Replace(served.URI, "https://", "http://", 1), nil)
		r.RemoteAddr, r.Header = from, headersOf(headers)
		return w, holder.Admits(w, r, served.SHA)
	}
	bodies := map[string]bool{}
	for _, c := range []struct {
		from    string
		headers map[string]string
	}{{"192.0.2.7:4000", served.Headers}, {"127.0.0.1:4000", nil}, {"127.0.0.1:4000", served.Headers}} { // the last was signed long ago, by the server's time
		w, admitted := call(c.from, c.headers)
		if admitted || w.Code != http.StatusForbidden || w.Header().Get("WWW-Authenticate") != "" ||
			w.Header().Get("Date") != time.Unix(late, 0).UTC().Format(http.TimeFormat) && c.from != "192.0.2.7:4000" {
			t.Errorf("%s: %v %d %v", c.from, admitted, w.Code, w.Header())
		}
		bodies[w.Body.String()] = true
	}
	if len(bodies) != 1 {
		t.Errorf("%d different refusals", len(bodies))
	}
}

// A holder behind a proxy of its own device takes what was signed for that name (L-27.4-11).
func TestHolderBehindAProxy(t *testing.T) {
	v := readHolderVectors(t)
	served := v.Requests[0]
	holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, Hosts: []string{"North.example.org"},
		Now: func() time.Time { return time.Unix(v.Time, 0) },
		Ask: func(context.Context) lantern.WithdrawnAnswer {
			return lantern.WithdrawnAnswer{Status: 200, Document: served.Withdrawn}
		}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, strings.Replace(served.URI, "https://", "http://", 1), nil)
	r.RemoteAddr, r.Header = "127.0.0.1:4000", headersOf(served.Headers)
	if why := holder.WhyNot(r, served.SHA); why != Allowed {
		t.Errorf("refused: %q", why)
	}
}

// A console that slept asks its server again (L-27.4-5).
func TestAwakeAndAsleep(t *testing.T) {
	var steady time.Duration
	wall := time.Unix(1000, 0)
	clock := awakeAndAsleep(func() time.Duration { return steady }, func() time.Time { return wall })
	steady, wall = time.Second, wall.Add(time.Hour) // asleep, the monotonic clock stood still
	if got := clock(); got != time.Hour {
		t.Errorf("asleep: %v", got)
	}
	steady, wall = 3*time.Second, time.Unix(0, 0) // the device's clock was put back
	if got := clock(); got != time.Hour+2*time.Second {
		t.Errorf("put back: %v", got)
	}
}

// A holder that watches asks without a request.
func TestHolderWatch(t *testing.T) {
	v := readHolderVectors(t)
	asked := make(chan struct{}, 1)
	holder, err := NewHolder(HolderOptions{UID: v.UID, Key: v.Key.Public, Ask: func(context.Context) lantern.WithdrawnAnswer {
		asked <- struct{}{}
		return lantern.WithdrawnAnswer{Status: 200, Document: v.Requests[0].Withdrawn}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() { holder.Watch(ctx); close(over) }()
	<-asked
	stop()
	<-over
	if !holder.Follow(t.Context()) {
		t.Error("it does not serve")
	}
}
