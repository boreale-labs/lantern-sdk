// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A server whose files wait (SPEC.md § 25): what it asks of the application's line, and what it says of it.

const (
	noor = "et_reader-0123456789"
	mira = "et_owner-0123456789"
)

type lined struct {
	t        *testing.T
	clock    *movable
	line     *demo.Line
	m        *server.Maintenance
	s        *server.Server
	file     string // its path
	sha      string
	pace     *lantern.Pace
	failures []error
}

// linedBy is a server whose line has one turn, which somebody else holds, and two passes.
func linedBy(t *testing.T, public bool) *lined {
	t.Helper()
	k := &lined{t: t, clock: newMovable()}
	lib := server.NewMemoryLibrary(demo.Base, server.WithJournal(0))
	app, err := lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Format: "nsp"},
		demo.Blob("a game that others are served before", 300_000))
	if err != nil {
		t.Fatal(err)
	}
	k.file, k.sha = app.File, app.SHA256
	if !strings.Contains(k.file, "/") {
		k.file = server.FilePath(demo.Base, k.file)
	}
	accounts := server.NewMemoryAccounts(server.User{Name: "mira", Scopes: []string{"library"}}, server.User{Name: "noor", Scopes: []string{"library"}})
	for token, name := range map[string]string{mira: "mira", noor: "noor"} {
		if _, err := accounts.AddToken(token, name, "Console", []string{"library"}, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	k.line, k.m = demo.NewLine(1, 2, k.clock.now), server.NewMaintenance(k.clock.now)
	k.s, err = server.New(lib, server.Options{UID: demo.UID, Name: "Test shelf", Base: demo.Base, Accounts: accounts, Public: public, Queue: k.line,
		Maintenance: k.m, Events: &server.EventOptions{}, OnError: func(_ *http.Request, err error) { k.failures = append(k.failures, err) },
		Pace: func(context.Context, server.PaceQuery) (*lantern.Pace, error) { return k.pace, nil }})
	if err != nil {
		t.Fatal(err)
	}
	k.line.Tell = k.s.TurnCame
	k.line.Hold()
	t.Cleanup(func() { k.m.Stop(); k.s.Shutdown() })
	return k
}

type lineAnswer struct {
	status int
	header http.Header
	doc    map[string]any
}

// ask is a request; path is below <base>/v1, or the file's when "file". headers are names and values, one after the other.
func (k *lined) ask(method, path, token string, headers ...string) lineAnswer {
	k.t.Helper()
	switch {
	case path == "file":
		path = k.file
	case !strings.HasPrefix(path, "/."):
		path = demo.Base + "/v1" + path
	}
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "192.0.2.7:4000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	k.s.ServeHTTP(w, r)
	out := lineAnswer{w.Code, w.Header(), map[string]any{}}
	if strings.Contains(w.Header().Get("Content-Type"), "json") && w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out.doc); err != nil {
			k.t.Fatal(err)
		}
	}
	return out
}

func (k *lined) waits(token string, headers ...string) lineAnswer {
	k.t.Helper()
	return k.ask("GET", "file", token, append(headers, lantern.QueueHeader, lantern.QueueCanWait)...)
}

func (k *lined) is(got, want any) {
	k.t.Helper()
	if !reflect.DeepEqual(got, want) {
		k.t.Errorf("%v, not %v", got, want)
	}
}

func (k *lined) offers() any {
	return k.ask("GET", "/.well-known/lantern", noor).doc["features"].(map[string]any)["queue"]
}

// L-25.1-2, L-25.3-1
func TestQueueWhoWaitsIsToldItsPlace(t *testing.T) {
	k := linedBy(t, false)
	k.is(k.offers(), 1.0)
	said := k.waits(noor)
	k.is(said.status, 503)
	k.is(said.doc["code"], "queued")
	k.is(said.doc["queue"], map[string]any{"state": "waiting", "position": 1.0, "retry": 10.0, "keep": 900.0, "passes": 2.0})
	k.is([]string{said.header.Get("Retry-After"), said.header.Get("Lantern-Pace"), said.header.Get("Cache-Control")}, []string{"10", "busy", "no-store"})
	place := func(token string) any { return k.waits(token).doc["queue"].(map[string]any)["position"] }
	k.is(place(mira), 2.0)
	k.is(place(noor), 1.0)
	k.line.Free()
	k.is(k.waits(noor).status, 200)
	k.is(k.waits(mira).status, 503)
}

// L-25.1-1, L-25.1-4
func TestQueueOnlyTheBytesOfAFileWait(t *testing.T) {
	k := linedBy(t, false)
	yes := []string{lantern.QueueHeader, "?1"}
	k.is(k.ask("GET", "/apps", noor, yes...).status, 200)
	k.is(k.ask("HEAD", "file", noor, yes...).status, 200)
	k.is(k.ask("GET", "/files/f_none", noor, yes...).status, 404)
	k.is(k.ask("GET", "file", "", yes...).status, 401)
	k.is(k.waits(noor, "Range", "bytes=900000-").status, 416)
	if _, err := k.m.Plan(server.PlannedMaintenance{End: k.clock.now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	k.is(k.waits(noor).doc["code"], "maintenance")
	k.m.Stop()
	k.is(len(k.line.Asked())+k.line.Places(), 0)
}

// L-25.1-3, L-25.1-5
func TestQueueAClientThatCannotWaitGetsItsBytes(t *testing.T) {
	k := linedBy(t, false)
	for _, headers := range [][]string{nil, {lantern.QueueHeader, "?0"}} {
		said := k.ask("GET", "file", noor, append(headers, "Range", "bytes=0-99")...)
		k.is(said.status, 206)
		k.is(said.header.Get("Lantern-Pace"), "busy")
	}
	asked := k.line.Asked()
	k.is(asked[len(asked)-1].File, server.LineFile{SHA256: k.sha, Size: 300_000, Length: 100})
	k.is(k.line.Places(), 1) // it took its place
	k.pace = &lantern.Pace{Word: lantern.PaceLimited, On: lantern.PaceOnAccount, EndsIn: 60}
	if pace := k.ask("GET", "file", noor).header.Get("Lantern-Pace"); !strings.HasPrefix(pace, "limited") { // what the application says goes first
		t.Error(pace)
	}
	k.pace = nil
	k.line.Free()
	k.is(k.ask("GET", "file", noor).header.Values("Lantern-Pace"), []string(nil))
}

// fakeLine is a line of the tests' own.
type fakeLine struct {
	*demo.Line
	place func() (*lantern.QueuePlace, error)
	seen  []server.LineCaller
}

func (f *fakeLine) Place(context.Context, server.LineCaller, server.LineFile) (*lantern.QueuePlace, error) {
	return f.place()
}

func (f *fakeLine) Look(_ context.Context, caller server.LineCaller) (*lantern.QueuePlace, error) {
	f.seen = append(f.seen, caller)
	return &lantern.QueuePlace{State: lantern.QueueFree}, nil
}

func TestQueueWhoTheLineKnowsACallerBy(t *testing.T) {
	k := linedBy(t, true)
	fake := &fakeLine{Line: k.line}
	k.s.SetQueue(fake)
	for _, token := range []string{noor, mira, "", ""} {
		k.is(k.ask("GET", "/queue", token).status, 200)
	}
	a, b, nobody, again := fake.seen[0], fake.seen[1], fake.seen[2], fake.seen[3]
	k.is([]string{a.Account, b.Account, nobody.Account, nobody.Address}, []string{"noor", "mira", "", "192.0.2.7"})
	k.is(a.Key, "d:"+a.DeviceID)
	k.is(nobody.Key, again.Key)
	if a.Key == b.Key || strings.Contains(nobody.Key, "192.0.2") {
		t.Error(fake.seen)
	}
}

// L-25.2-1, L-25.2-2, L-25.2-3, L-25.2-4
func TestQueueWhereADeviceStands(t *testing.T) {
	k := linedBy(t, false)
	said := k.ask("GET", "/queue", noor)
	k.is(said.header.Get("Cache-Control"), "no-store")
	k.is(said.doc, map[string]any{"schema": 1.0, "state": "full", "position": 1.0, "passes": 2.0})
	k.is(k.line.Places(), 0) // it takes none
	k.waits(noor)
	doc := k.ask("GET", "/queue", noor).doc
	k.is([]any{doc["state"], doc["retry"], doc["keep"]}, []any{"waiting", 10.0, 900.0})
	k.is(k.ask("HEAD", "/queue", noor).status, 200)
	k.line.Free()
	k.is(k.ask("GET", "/queue", noor).doc["state"], "turn")
	for range 2 { // with or without a place
		k.is(k.ask("DELETE", "/queue", noor).status, 204)
	}
	k.is(k.ask("GET", "/queue", noor).doc["state"], "free")
	k.is(k.ask("POST", "/queue", noor).status, 405)
}

// L-25.4-1, L-25.4-2, L-25.4-5
func TestQueueAPassAskedForTwiceCostsOne(t *testing.T) {
	k := linedBy(t, false)
	none := k.ask("PUT", "/queue/pass", noor)
	k.is([]any{none.status, none.doc["code"]}, []any{409, "conflict"})
	k.waits(mira)
	k.waits(noor)
	for range 2 {
		doc := k.ask("PUT", "/queue/pass", noor).doc
		k.is([]any{doc["position"], doc["priority"], doc["passes"]}, []any{1.0, true, 1.0})
	}
	other := k.ask("GET", "/queue", mira).doc
	k.is([]any{other["position"], other["priority"]}, []any{2.0, nil}) // it is not told why
	k.is(k.ask("GET", "/queue/pass", noor).status, 405)
}

func TestQueueAServerWithoutALine(t *testing.T) {
	k := linedBy(t, false)
	k.s.SetQueue(nil)
	k.is(k.offers(), 0.0)
	k.is(k.ask("GET", "/queue", noor).status, 404)
	k.is(k.ask("DELETE", "/queue", noor).status, 404)
	k.is(k.ask("PUT", "/queue/pass", noor).status, 404)
	k.is(k.waits(noor).status, 200)
}

func TestQueueALineThatFailsCostsNobodyItsFile(t *testing.T) {
	k := linedBy(t, false)
	fake := &fakeLine{Line: k.line, place: func() (*lantern.QueuePlace, error) { return nil, errors.New("the line is lost") }}
	k.s.SetQueue(fake)
	k.is(k.waits(noor).status, 200)
	fake.place = func() (*lantern.QueuePlace, error) { panic("the line is broken") }
	k.is(k.waits(noor).status, 200)
	k.is(len(k.failures), 2)
	fake.place = func() (*lantern.QueuePlace, error) { return nil, server.NewProblem(429, "slow_down", "Later.") }
	k.is(k.waits(noor).status, 429)
	fake.place = func() (*lantern.QueuePlace, error) { return &lantern.QueuePlace{State: lantern.QueueTurn}, nil }
	k.is(k.waits(noor).status, 200)
}

// What a line says wrong is left out, or put within its bounds: retry and keep are always there, keep twice retry. L-25.1-2
func TestQueueWhatIsSaidIsWithinItsBounds(t *testing.T) {
	k := linedBy(t, false)
	n := func(n int64) *int64 { return &n }
	fake := &fakeLine{Line: k.line}
	k.s.SetQueue(fake)
	for _, c := range []struct {
		place lantern.QueuePlace
		said  map[string]any
	}{
		{lantern.QueuePlace{}, map[string]any{"state": "waiting", "retry": 60.0, "keep": 120.0}},
		{lantern.QueuePlace{Retry: n(5), Keep: n(20), Position: n(0), Wait: n(-1)}, map[string]any{"state": "waiting", "retry": 5.0, "keep": 60.0}},
		{lantern.QueuePlace{Retry: n(300), Keep: n(100)}, map[string]any{"state": "waiting", "retry": 300.0, "keep": 600.0}},
	} {
		c.place.State = lantern.QueueWaiting
		fake.place = func() (*lantern.QueuePlace, error) { return &c.place, nil }
		k.is(k.waits(noor).doc["queue"], c.said)
	}
}

// L-25.2-5
func TestQueueATurnIsToldToItsDeviceAlone(t *testing.T) {
	k := linedBy(t, false)
	k.waits(noor)
	since := url.QueryEscape(k.ask("GET", "/changes", noor).doc["since"].(string))
	k.line.Free()
	heard := func(token string) (all []any) {
		for _, e := range k.ask("GET", "/changes?since="+since+"&wait=0", token).doc["events"].([]any) {
			ev := e.(map[string]any)
			all = append(all, ev["event"], ev["data"])
		}
		return all
	}
	k.is(heard(noor), []any{"turn", map[string]any{"schema": 1.0, "hold": 60.0}})
	k.is(heard(mira), []any(nil))
	for _, hold := range []int{9, 601} {
		if k.s.TurnCame("d:any", hold) == nil {
			t.Error(hold)
		}
	}
}

func TestQueueATurnOnAStream(t *testing.T) {
	k := linedBy(t, false)
	k.waits(noor)
	since := url.QueryEscape(k.ask("GET", "/changes", noor).doc["since"].(string))
	k.line.Free()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", demo.Base+"/v1/events?since="+since, nil)
	r.Header.Set("Authorization", "Bearer "+noor)
	w := httptest.NewRecorder()
	k.s.ServeHTTP(w, r)
	if text := w.Body.String(); !strings.Contains(text, "event: turn\ndata: {\"hold\":60,\"schema\":1}\n") {
		t.Error(text)
	}
}
