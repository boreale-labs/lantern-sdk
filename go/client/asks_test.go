// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// What a server asks for (SPEC.md § 5.10), and where a pairing stands (§ 5.2): what the client sends, what it does
// not, and what it shows.

const theAsks = `{"telemetry": {"sections": ["system", "apps", "play"], "uses": ["view", "statistics", "history"],
	"required": ["system", "view"], "proposed": ["play", "statistics"], "history_days": 365}}`

// answer is what a poll is answered: a status, and a body ("" for none).
type answer struct {
	status int
	body   string
}

// asking is a server whose handshake has asks ("" for none), and whose polls are answered in turn, the last one for
// ever.
type asking struct {
	mu       sync.Mutex
	hello    []byte
	refuse   bool // answer a pairing request 403 agreement_required
	polls    []answer
	polled   int
	requests []map[string]any // the pairing requests, as they came
}

func newAsking(t *testing.T, asks string, polls ...answer) (*asking, *client.Client) {
	t.Helper()
	var hello map[string]json.RawMessage
	if err := json.Unmarshal(testutil.Read(t, "examples", "v1", "handshake.json"), &hello); err != nil {
		t.Fatal(err)
	}
	delete(hello, "asks")
	if asks != "" {
		hello["asks"] = json.RawMessage(asks)
	}
	a := &asking{polls: polls}
	a.hello, _ = json.Marshal(hello)
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	c.SleepForTest(func(context.Context, time.Duration) error { return nil })
	return a, c
}

func (a *asking) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	send := func(status int, kind, body string) {
		w.Header().Set("Content-Type", kind)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	switch {
	case r.URL.Path == "/.well-known/lantern":
		send(200, "application/json", string(a.hello))
	case r.URL.Path == "/api/lantern/v1/pairing":
		var request map[string]any
		_ = json.NewDecoder(r.Body).Decode(&request)
		a.requests = append(a.requests, request)
		if a.refuse {
			send(403, "application/problem+json", `{"schema":1,"status":403,"code":"agreement_required","detail":"Update the app.","asks":`+theAsks+`}`)
			return
		}
		send(200, "application/json", `{"schema":1,"code":"KQ4M-7TXD","verify":"https://lantern.example.org/pair",
			"verify_complete":"https://lantern.example.org/pair?code=KQ4M-7TXD","poll":"/api/lantern/v1/pairing/p_1","interval":5,"expires":600}`)
	case r.URL.Path == "/api/lantern/v1/pairing/p_1":
		said := a.polls[min(a.polled, len(a.polls)-1)]
		a.polled++
		switch {
		case said.status >= 400:
			send(said.status, "application/problem+json", said.body)
		case said.body == "":
			w.WriteHeader(said.status)
		default:
			send(said.status, "application/json", said.body)
		}
	default:
		send(404, "application/problem+json", `{"schema":1,"status":404,"code":"not_found"}`)
	}
}

func (a *asking) sent() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.requests)
}

func (a *asking) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.polled
}

var bearer = client.PairOptions{Bearer: true}

func agreeing(choices ...string) client.PairOptions {
	return client.PairOptions{Bearer: true, Agreed: choices}
}

// L-5.10-72: `agreed` goes to a server that requires something, and to no other.
func TestAsksAgreedGoesToAServerThatRequiresAndToNoOther(t *testing.T) {
	ctx := t.Context()
	for name, c := range map[string]struct {
		asks   string
		opts   client.PairOptions
		agreed any
	}{
		"what is required, in the text's order, and nothing else": {theAsks, agreeing("view", "play", "system"), []any{"system", "view"}},
		"without a section, which the app may not read":           {theAsks, agreeing("view"), []any{"view"}},
		"no asks":                              {"", agreeing("system", "view"), nil},
		"nothing is required":                  {`{"telemetry": {"sections": ["system"], "uses": ["view"], "required": [], "proposed": ["view"]}}`, agreeing("view"), nil},
		"a later member that requires nothing": {`{"sync": {"required": [], "proposed": ["wishes"]}}`, bearer, nil},
	} {
		a, cl := newAsking(t, c.asks)
		if _, err := cl.Pair(ctx, "Lea's console", []string{"library"}, c.opts); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		sent := a.sent()
		if len(sent) != 1 {
			t.Errorf("%s: %d requests", name, len(sent))
			continue
		}
		got, has := sent[0]["agreed"]
		if has != (c.agreed != nil) || (has && !slices.Equal(got.([]any), c.agreed.([]any))) {
			t.Errorf("%s: agreed %v, not %v", name, got, c.agreed)
		}
	}
}

// L-5.10-70, L-5.10-71: no code is asked for, and nothing is sent.
func TestAsksNoCodeIsAskedForAndNothingIsSent(t *testing.T) {
	ctx := t.Context()
	for name, c := range map[string]struct {
		asks string
		opts client.PairOptions
		why  string
	}{
		"never asked":       {theAsks, bearer, "refused"},
		"refused":           {theAsks, agreeing(), "refused"},
		"a use refused":     {theAsks, agreeing("system", "statistics"), "refused"},
		"a later choice":    {strings.Replace(theAsks, `"required": ["system", "view"]`, `"required": ["view", "controllers"]`, 1), agreeing("view", "controllers"), "older"},
		"a later member":    {`{"sync": {"required": ["wishes"]}}`, agreeing("wishes"), "older"},
		"a later one first": {strings.Replace(theAsks, `{"telemetry"`, `{"sync": {"required": ["wishes"]}, "telemetry"`, 1), bearer, "older"},
	} {
		a, cl := newAsking(t, c.asks)
		_, err := cl.Pair(ctx, "Lea's console", []string{"library"}, c.opts)
		var not *lantern.NotAgreedError
		if !errors.As(err, &not) || not.Why != c.why || !errors.Is(err, lantern.ErrNotAgreed) {
			t.Errorf("%s: %v", name, err)
		}
		if sent := a.sent(); len(sent) != 0 {
			t.Errorf("%s: a request was sent: %v", name, sent)
		}
	}
}

// L-5.10-73: the server's refusal says what it asks.
func TestAsksTheServersRefusalSaysWhatItAsks(t *testing.T) {
	a, c := newAsking(t, "") // a handshake read before the owner required anything
	a.refuse = true
	_, err := c.Pair(t.Context(), "Lea's console", []string{"library"}, bearer)
	var perr *lantern.ProblemError
	if !errors.As(err, &perr) || !errors.Is(err, lantern.ErrAgreementRequired) || !errors.Is(err, lantern.ErrForbidden) {
		t.Fatalf("%v", err)
	}
	if said := lantern.ReadAsks(perr.Asks); !slices.Equal(said.Required, []string{"system", "view"}) || !slices.Equal(said.Proposed, []string{"play", "statistics"}) {
		t.Errorf("%+v", said)
	}
	if plan := lantern.PlanPairing(perr.Asks, []string{"system"}); plan.Screen == nil || plan.Pair {
		t.Errorf("%+v", plan)
	}
}

// waited polls until the end, and gives what was shown and the error.
func waited(t *testing.T, c *client.Client) (*client.Pairing, []lantern.PairingProgress, error) {
	t.Helper()
	pairing, err := c.Pair(t.Context(), "Lea's console", []string{"library"}, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if first := pairing.Progress(); first.State != "waiting" || first.Left != 600 {
		t.Errorf("before the first poll: %+v", first)
	}
	var shown []lantern.PairingProgress
	pairing.OnProgress = func(p lantern.PairingProgress) { shown = append(shown, p) }
	_, err = c.WaitForPairing(t.Context(), pairing, nil)
	return pairing, shown, err
}

const theToken = `{"schema":1,"token":"et_example","scopes":["library"],"bound":false}`

// L-5.2-19, L-5.2-21: the state in words and the time left, from the last `expires` the server gave; an older
// server says neither, and the client counts alone from the code's own.
func TestAsksTheStateAndTheTimeLeftWhileItWaits(t *testing.T) {
	_, c := newAsking(t, "",
		answer{202, ""}, // an older server
		answer{202, `{"schema":1,"state":"waiting","expires":412}`},
		answer{202, `{"schema":1,"state":"seen","expires":300}`},
		answer{202, `{"schema":1,"state":"signing_in","expires":90}`}, // a state of a later version
		answer{202, `{"schema":1,"state":"seen","expires":86400}`},    // a time that cannot be
		answer{202, `{"schema":1,"state":"seen"}`},
		answer{200, theToken})
	pairing, shown, err := waited(t, c)
	if err != nil {
		t.Fatal(err)
	}
	want := []lantern.PairingProgress{{State: "waiting", Left: 600}, {State: "waiting", Left: 412}, {State: "seen", Left: 300},
		{State: "waiting", Left: 90}, {State: "seen", Left: 90}, {State: "seen", Left: 90}}
	if !slices.Equal(shown, want) {
		t.Errorf("shown %+v", shown)
	}
	if got := pairing.Progress(); got.State != "paired" || !got.Over() || got.Left != 0 || pairing.State != "paired" {
		t.Errorf("%+v", got)
	}
	if left := pairing.Left(); left > 90*time.Second || left < 80*time.Second || pairing.Expired() {
		t.Errorf("%v left", left)
	}
}

// L-5.2-20: the end says which it was, when the server told.
func TestAsksTheEndSaysWhichItWas(t *testing.T) {
	for state, problem := range map[string]string{
		"refused": `{"schema":1,"status":410,"code":"gone","pairing":"refused"}`,
		"expired": `{"schema":1,"status":410,"code":"gone","pairing":"expired"}`,
		"ended":   `{"schema":1,"status":410,"code":"gone"}`,
		"ended ":  `{"schema":1,"status":410,"code":"gone","pairing":"approved"}`,
		"ended  ": `not a problem`,
	} {
		a, c := newAsking(t, "", answer{202, `{"schema":1,"state":"seen","expires":500}`}, answer{410, problem})
		pairing, shown, err := waited(t, c)
		if !errors.Is(err, lantern.ErrGone) {
			t.Fatalf("%s: %v", state, err)
		}
		want := []lantern.PairingProgress{{State: "seen", Left: 500}, {State: strings.TrimSpace(state)}}
		if !slices.Equal(shown, want) || !pairing.Progress().Over() || a.count() != 2 {
			t.Errorf("%s: shown %+v after %d polls", state, shown, a.count())
		}
	}
}

// L-5.2-21: the code expires by the device's own count, and by the server's last word; then no poll.
func TestAsksTheCodeExpiresByTheDevicesOwnCount(t *testing.T) {
	a, c := newAsking(t, "", answer{202, `{"schema":1,"state":"waiting","expires":0}`})
	_, shown, err := waited(t, c)
	if !errors.Is(err, lantern.ErrGone) || !slices.Equal(shown, []lantern.PairingProgress{{State: "expired"}}) || a.count() != 1 {
		t.Errorf("the server's last word: %v, %+v, %d polls", err, shown, a.count())
	}

	a, c = newAsking(t, "", answer{202, ""})
	pairing, err := c.Pair(t.Context(), "Lea's console", []string{"library"}, bearer)
	if err != nil {
		t.Fatal(err)
	}
	pairing.Started = pairing.Started.Add(-601 * time.Second) // its own count is over, whatever the state
	pairing.State = "seen"
	if got := pairing.Progress(); got.State != "expired" || got.Left != 0 || !pairing.Expired() {
		t.Errorf("%+v", got)
	}
	shown = nil
	pairing.OnProgress = func(p lantern.PairingProgress) { shown = append(shown, p) }
	if _, err := c.WaitForPairing(t.Context(), pairing, nil); !errors.Is(err, lantern.ErrGone) || a.count() != 0 ||
		!slices.Equal(shown, []lantern.PairingProgress{{State: "expired"}}) {
		t.Errorf("its own count: %v, %+v, %d polls", err, shown, a.count())
	}
}
