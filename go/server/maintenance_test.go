// SPDX-License-Identifier: MIT

package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A server's maintenance (SPEC.md § 4.4): what it says, closes and lets end.

const (
	theReader = "et_reader-0123456789"
	theOwner  = "et_owner-0123456789"
	unknown   = "et_unknown-0123456789"
	helloPath = "/.well-known/lantern"
)

// movable is a clock that a test moves.
type movable struct{ at atomic.Int64 }

func newMovable() *movable {
	m := &movable{}
	m.at.Store(time.Now().Unix())
	return m
}

func (m *movable) now() time.Time       { return time.Unix(m.at.Load(), 0) }
func (m *movable) pass(d time.Duration) { m.at.Add(int64(d / time.Second)) }

type maintained struct {
	t   *testing.T
	s   *server.Server
	m   *server.Maintenance
	clk *movable
}

// maintainedBy is a server with a file, an owner and a reader, whose maintenance reads a clock the test moves.
func maintainedBy(t *testing.T) *maintained {
	t.Helper()
	clk := newMovable()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	every, some := slices.Clone(server.Scopes), []string{"library", "saves", "requests"}
	accounts := server.NewMemoryAccounts(server.User{Name: "mira", Scopes: every}, server.User{Name: "noor", Scopes: some})
	if _, err := accounts.AddToken(theOwner, "mira", "Mira's console", every, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.AddToken(theReader, "noor", "Noor's console", some, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(lib, server.Options{UID: uid, Name: "Test shelf", Accounts: accounts, Saves: server.NewMemorySaves(),
		Requests: server.NewMemoryRequests(), Events: &server.EventOptions{}, GrantKey: demo.GrantKey(), About: demo.About(),
		Maintenance: server.NewMaintenance(clk.now)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Maintenance().Stop)
	return &maintained{t, s, s.Maintenance(), clk}
}

func (k *maintained) plan(p server.PlannedMaintenance) *server.PlannedMaintenance {
	k.t.Helper()
	planned, err := k.m.Plan(p)
	if err != nil {
		k.t.Fatal(err)
	}
	return planned
}

type said struct {
	*httptest.ResponseRecorder
	doc         map[string]any
	maintenance map[string]any
}

func (k *maintained) request(method, path, token string, headers ...string) *http.Request {
	if !strings.HasPrefix(path, "/.") && !strings.HasPrefix(path, "/api/") {
		path = "/api/lantern/v1" + path
	}
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	return r
}

func (k *maintained) ask(path, token string, headers ...string) said {
	k.t.Helper()
	w := httptest.NewRecorder()
	k.s.ServeHTTP(w, k.request("GET", path, token, headers...))
	out := said{ResponseRecorder: w}
	if strings.Contains(w.Header().Get("Content-Type"), "json") {
		if err := json.Unmarshal(w.Body.Bytes(), &out.doc); err != nil {
			k.t.Fatal(err)
		}
		out.maintenance, _ = out.doc["maintenance"].(map[string]any)
	}
	return out
}

func (k *maintained) expect(status int, path, token string, headers ...string) {
	k.t.Helper()
	if got := k.ask(path, token, headers...); got.Code != status {
		k.t.Errorf("%s: %d, not %d", path, got.Code, status)
	}
}

func keysOf(m map[string]any) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

var twoWords = []string{"active", "retry"}

// L-4.4-2, L-4.4-11
func TestMaintenanceIsSaidByTheHandshake(t *testing.T) {
	k := maintainedBy(t)
	before := k.ask(helloPath, theReader).doc
	if _, there := before["maintenance"]; there {
		t.Fatal("a maintenance nobody planned")
	}
	now := k.clk.now()
	k.plan(server.PlannedMaintenance{Start: now.Add(time.Hour), End: now.Add(2 * time.Hour),
		TextIn: map[string]string{"en": "A larger disk.", "fr": "Un disque plus grand."}})
	got := k.ask(helloPath, theReader, "Accept-Language", "fr").maintenance
	if !slices.Equal(keysOf(got), []string{"active", "end", "start", "text"}) || got["active"] != false || got["text"] != "Un disque plus grand." {
		t.Errorf("planned: %v", got)
	}
	k.expect(200, "/apps", theReader)
	k.clk.pass(time.Hour)
	during := k.ask(helloPath, theReader).doc
	got = during["maintenance"].(map[string]any)
	if got["active"] != true || got["text"] != "A larger disk." || !reflect.DeepEqual(got["open"], []any{"events"}) {
		t.Errorf("under way: %v", got)
	}
	delete(during, "maintenance")
	if !reflect.DeepEqual(during, before) {
		t.Errorf("the handshake changed: %v", during)
	}
	k.clk.pass(time.Hour) // it ends by itself
	if after := k.ask(helloPath, theReader).doc; !reflect.DeepEqual(after, before) {
		t.Errorf("after it: %v", after)
	}
	k.expect(200, "/apps", theReader)
	if k.m.Planned() != nil {
		t.Error("it is over, and still planned")
	}
}

// L-4.4-3
func TestMaintenanceClosesFamilies(t *testing.T) {
	k := maintainedBy(t)
	since, _ := k.ask("/changes", theReader).doc["since"].(string)
	k.plan(server.PlannedMaintenance{End: k.clk.now().Add(20 * time.Minute), Open: []string{"requests"},
		TextIn: map[string]string{"en": "A larger disk.", "fr": "Un disque."}})
	got := k.ask("/apps", theReader, "Accept-Language", "fr-CA")
	retry, _ := got.maintenance["retry"].(float64)
	if got.Code != 503 || got.doc["code"] != "maintenance" || got.doc["detail"] != "Un disque." || got.doc["language"] != "fr" ||
		got.Header().Get("Content-Language") != "fr" || got.Header().Get("Retry-After") != strconv.Itoa(int(retry)) ||
		!reflect.DeepEqual(got.maintenance["open"], []any{"requests"}) {
		t.Errorf("%d %v %v", got.Code, got.Header(), got.doc)
	}
	k.expect(200, "/requests", theReader)
	k.expect(503, "/saves", theReader)
	k.expect(503, "/changes?wait=0&since="+url.QueryEscape(since), theReader)
	about := k.ask(helloPath, theReader).doc["about"].(map[string]any)
	k.expect(200, about["icon"].(map[string]any)["url"].(string), "")
	k.m.Stop()
	k.expect(200, "/apps", theReader)
}

// L-4.4-4
func TestMaintenanceComesAfterTheRefusals(t *testing.T) {
	k := maintainedBy(t)
	k.plan(server.PlannedMaintenance{})
	k.expect(401, "/apps", "")
	k.expect(401, "/apps", unknown)
	k.expect(403, "/admin/users", theReader)
	k.expect(404, "/holograms", theReader)
	k.expect(404, "/files/f_none", theReader)
}

// L-4.4-5
func TestMaintenanceOfTheAccountsRefusesNobody(t *testing.T) {
	k := maintainedBy(t)
	k.plan(server.PlannedMaintenance{AccountsUnread: true, Text: "The accounts are being restored."})
	for _, path := range []string{helloPath, "/apps", "/admin/users"} {
		for _, token := range []string{theOwner, theReader, unknown} {
			if got := k.ask(path, token); got.Code != 503 || !slices.Equal(keysOf(got.maintenance), twoWords) {
				t.Errorf("%s: %d %v", path, got.Code, got.doc)
			}
		}
	}
	if got := k.ask(helloPath, ""); got.Code != 200 || !slices.Equal(keysOf(got.maintenance), twoWords) {
		t.Errorf("anonymous: %d %v", got.Code, got.maintenance)
	}
	k.m.Stop()
	k.expect(401, "/apps", unknown)
}

// L-4.4-6
func TestMaintenanceWordsAreForTheServersPeople(t *testing.T) {
	k := maintainedBy(t)
	k.plan(server.PlannedMaintenance{Start: k.clk.now().Add(time.Minute), Text: "Tonight."})
	if got := k.ask(helloPath, "").maintenance; got != nil {
		t.Errorf("planned: %v", got)
	}
	k.clk.pass(time.Minute)
	if got := k.ask(helloPath, "").maintenance; !slices.Equal(keysOf(got), twoWords) {
		t.Errorf("under way: %v", got)
	}
	if got := k.ask(helloPath, theReader).maintenance; got["text"] != "Tonight." {
		t.Errorf("for its people: %v", got)
	}
}

// L-4.4-7
func TestMaintenanceEndIsStillToCome(t *testing.T) {
	k := maintainedBy(t)
	now := k.clk.now()
	if _, err := k.m.Plan(server.PlannedMaintenance{Start: now, End: now}); err == nil {
		t.Error("an end that is the start")
	}
	k.plan(server.PlannedMaintenance{Longest: 100 * time.Second})
	if got := k.ask(helloPath, theReader).maintenance; got == nil || got["end"] != nil {
		t.Errorf("%v", got)
	}
	k.clk.pass(100 * time.Second)
	if got := k.ask(helloPath, theReader).maintenance; got != nil {
		t.Errorf("%v", got)
	}
	// kept, and over before the server was back
	k.plan(server.PlannedMaintenance{Start: k.clk.now().Add(-100 * time.Second), End: k.clk.now().Add(-time.Second)})
	if k.m.Planned() != nil {
		t.Error("planned in the past")
	}
}

func TestMaintenanceAnOwnerMayNotPlan(t *testing.T) {
	m := server.NewMaintenance(nil)
	for name, p := range map[string]server.PlannedMaintenance{
		"a short spread": {Spread: 59 * time.Second}, "a long spread": {Spread: 3601 * time.Second},
		"a spread of parts of seconds": {Spread: 61500 * time.Millisecond}, "a negative length": {Longest: -1},
		"an unknown family": {Open: []string{"holograms"}}, "a long text": {Text: strings.Repeat("x", 513)},
		"an empty text": {TextIn: map[string]string{"en": " "}}, "a control character": {Text: "a\x1b[2J"},
	} {
		if _, err := m.Plan(p); err == nil {
			t.Errorf("%s is planned", name)
		}
	}
	if m.Planned() != nil {
		t.Error("something is planned")
	}
}

// L-4.4-8, L-4.4-9
func TestMaintenanceRetryIsDrawn(t *testing.T) {
	for _, c := range []struct{ left, spread int }{{0, 60}, {7200, 60}, {7200, 3600}, {30, 60}, {30, 900}, {899, 3600}} {
		k := maintainedBy(t)
		p := server.PlannedMaintenance{Spread: time.Duration(c.spread) * time.Second}
		if c.left > 0 {
			p.End = k.clk.now().Add(time.Duration(c.left) * time.Second)
		}
		k.plan(p)
		least, most := 1<<30, 0
		for range 400 {
			retry := int(k.ask(helloPath, "").maintenance["retry"].(float64))
			least, most = min(least, retry), max(most, retry)
		}
		if least < 1 || most > 3600 || float64(most-least) < 0.7*float64(min(c.spread, 3600-c.left)) || c.left > 0 && c.left <= 900 && least <= c.left {
			t.Errorf("%+v: %d to %d", c, least, most)
		}
	}
}

func (k *maintained) file() string {
	k.t.Helper()
	for _, item := range k.ask("/apps", theOwner).doc["items"].([]any) {
		if app := item.(map[string]any); app["size"].(float64) > 1000 {
			return app["file"].(string)
		}
	}
	k.t.Fatal("no file")
	return ""
}

// L-4.4-10
func TestMaintenanceAFileBegunGoesOnForAWhile(t *testing.T) {
	k := maintainedBy(t)
	file := k.file()
	k.expect(206, file, theReader, "Range", "bytes=0-99")
	k.plan(server.PlannedMaintenance{Start: k.clk.now().Add(5 * time.Minute), Grace: 10 * time.Minute})
	k.clk.pass(5 * time.Minute)
	k.expect(206, file, theReader, "Range", "bytes=100-199")
	w := httptest.NewRecorder()
	if k.s.ServeHTTP(w, k.request("HEAD", file, theReader)); w.Code != 200 {
		t.Errorf("a HEAD: %d", w.Code)
	}
	k.clk.pass(599 * time.Second)
	k.expect(206, file, theReader, "Range", "bytes=200-299")
	k.expect(416, file, theReader, "Range", "bytes=99999999-")
	k.clk.pass(time.Second)
	k.expect(503, file, theReader, "Range", "bytes=300-399")
}

// L-4.4-10
func TestMaintenanceWhoHadNotBegunAFileWaits(t *testing.T) {
	k := maintainedBy(t)
	file := k.file()
	k.s.ServeHTTP(httptest.NewRecorder(), k.request("HEAD", file, theReader)) // no byte of it
	k.plan(server.PlannedMaintenance{CloseToAdmin: true})
	k.expect(503, file, theReader)
	k.m.Stop()
	k.expect(200, file, theOwner)
	k.clk.pass(700 * time.Second) // and long since over
	k.plan(server.PlannedMaintenance{CloseToAdmin: true})
	k.expect(503, file, theOwner)
	k.m.Stop()
	k.expect(200, file, theOwner)
	k.plan(server.PlannedMaintenance{CloseToAdmin: true, Grace: -1})
	k.expect(503, file, theOwner)
}

// L-4.4-12
func TestMaintenanceTheOwnerLooksBeforeTheOthers(t *testing.T) {
	k := maintainedBy(t)
	k.plan(server.PlannedMaintenance{Open: []string{}})
	k.expect(200, "/apps", theOwner)
	k.expect(200, "/admin/users", theOwner)
	got := k.ask(helloPath, theOwner)
	offered := 0
	for _, level := range got.doc["features"].(map[string]any) {
		if level.(float64) > 0 {
			offered++
		}
	}
	if open := got.maintenance["open"].([]any); len(open) != offered {
		t.Errorf("%d families of %d go on", len(open), offered)
	}
	k.plan(server.PlannedMaintenance{Open: []string{}, CloseToAdmin: true})
	k.expect(503, "/apps", theOwner)
}

// L-4.4-11
func TestMaintenanceARestartChangesNothing(t *testing.T) {
	clk := newMovable()
	first := server.NewMaintenance(clk.now)
	if _, err := first.Plan(server.PlannedMaintenance{TextIn: map[string]string{"en": "A disk."}, Open: []string{}, Grace: -1, Longest: 1000 * time.Second, Spread: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	kept, err := json.Marshal(first.Planned())
	if err != nil {
		t.Fatal(err)
	}
	clk.pass(400 * time.Second)
	var read server.PlannedMaintenance
	if err := json.Unmarshal(kept, &read); err != nil {
		t.Fatal(err)
	}
	again := server.NewMaintenance(clk.now)
	if _, err := again.Plan(read); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Planned(), first.Planned()) || !again.Active() || !first.Active() {
		t.Errorf("%+v, then %+v", first.Planned(), again.Planned())
	}
	clk.pass(600 * time.Second)
	if again.Active() || first.Active() {
		t.Error("longer than planned")
	}
}

type toldMaintenance struct {
	active bool
	spread time.Duration
}

// L-4.4-13
func TestMaintenanceIsToldOnceBeforeAnyAnswer(t *testing.T) {
	k := maintainedBy(t)
	var mu sync.Mutex
	var heard []toldMaintenance
	k.m.Listen(func(active bool, spread time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		heard = append(heard, toldMaintenance{active, spread})
	})
	expect := func(path string, want ...toldMaintenance) {
		t.Helper()
		if path != "" {
			k.ask(path, theReader)
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(heard, want) {
			t.Errorf("%v, not %v", heard, want)
		}
		heard = nil
	}
	now := k.clk.now()
	p := server.PlannedMaintenance{Start: now.Add(100 * time.Second), End: now.Add(200 * time.Second), Spread: 5 * time.Minute}
	k.plan(p)
	p.End = now.Add(250 * time.Second)
	k.plan(p)
	k.plan(p) // the same
	expect("/apps", toldMaintenance{false, 5 * time.Minute}, toldMaintenance{false, 5 * time.Minute})
	k.clk.pass(100 * time.Second)
	expect(helloPath, toldMaintenance{true, 5 * time.Minute})
	k.clk.pass(150 * time.Second)
	expect("/apps", toldMaintenance{false, 5 * time.Minute})
	k.plan(server.PlannedMaintenance{Start: k.clk.now().Add(100 * time.Second)})
	k.m.Stop()
	k.m.Stop()
	expect("", toldMaintenance{false, time.Minute}, toldMaintenance{false, time.Minute})
}

func TestMaintenanceBeginsAndEndsWithNobodyAsking(t *testing.T) {
	m := server.NewMaintenance(nil)
	m.Listen(func(bool, time.Duration) { panic("one that fails keeps nothing from the others") })
	type at struct {
		active bool
		when   time.Time
	}
	told := make(chan at, 10)
	m.Listen(func(active bool, _ time.Duration) { told <- at{active, time.Now()} })
	start := time.Now().Add(200 * time.Millisecond)
	end := start.Add(2 * time.Second) // long enough that a slow machine does not sleep through it
	if _, err := m.Plan(server.PlannedMaintenance{Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []at{{false, time.Time{}}, {true, start}, {false, end}} {
		select {
		case got := <-told:
			if got.active != want.active || got.when.Before(want.when) {
				t.Errorf("%d: %+v, not %+v", i, got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("nothing is told")
		}
	}
}

func TestMaintenanceWhatComesWhileTheOthersAreToldIsToldToo(t *testing.T) {
	var now atomic.Pointer[time.Time]
	first := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	start, end := first.Add(time.Minute), first.Add(time.Hour)
	now.Store(&first)
	m := server.NewMaintenance(func() time.Time { return *now.Load() })
	told := make(chan bool, 10)
	m.Listen(func(active bool, _ time.Duration) {
		if active { // it begins, then ends, before the next look
			now.Store(&end)
		} else {
			now.Store(&start)
		}
		told <- active
	})
	if _, err := m.Plan(server.PlannedMaintenance{Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, true, false} {
		select {
		case got := <-told:
			if got != want {
				t.Errorf("%d: %v, not %v", i, got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("nothing is told")
		}
	}
}

// stream opens the events, and gives the lines that say something as they come; closed at its end.
func (k *maintained) stream(ts *httptest.Server) <-chan string {
	k.t.Helper()
	r, _ := http.NewRequestWithContext(k.t.Context(), "GET", ts.URL+"/api/lantern/v1/events", nil)
	r.Header.Set("Authorization", "Bearer "+theReader)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		k.t.Fatal(err)
	}
	if res.StatusCode != 200 {
		k.t.Fatalf("the stream: %d", res.StatusCode)
	}
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		defer res.Body.Close()
		for sc := bufio.NewScanner(res.Body); sc.Scan(); {
			if text := sc.Text(); strings.HasPrefix(text, "event:") || strings.HasPrefix(text, "data:") {
				lines <- text
			}
		}
	}()
	k.next(lines, "event: ready")
	k.next(lines, `data: {"schema":1}`)
	return lines
}

func (k *maintained) next(lines <-chan string, want string) {
	k.t.Helper()
	select {
	case got := <-lines:
		if got != want {
			k.t.Errorf("%q, not %q", got, want)
		}
	case <-time.After(10 * time.Second):
		k.t.Fatalf("no %q", want)
	}
}

func (k *maintained) served() *httptest.Server {
	ts := httptest.NewServer(k.s)
	k.t.Cleanup(func() { k.s.Shutdown(); ts.Close() })
	return ts
}

func TestMaintenanceOfAStream(t *testing.T) {
	const began, ended = `data: {"active":true,"schema":1,"spread":60}`, `data: {"active":false,"schema":1,"spread":60}`
	for name, p := range map[string]server.PlannedMaintenance{
		"it goes on when events are open":          {},
		"it outlives accounts that cannot be read": {AccountsUnread: true},
	} {
		t.Run(name, func(t *testing.T) {
			k := maintainedBy(t)
			lines := k.stream(k.served())
			k.plan(p)
			k.next(lines, "event: maintenance")
			k.next(lines, began)
			k.m.Stop()
			k.next(lines, "event: maintenance")
			k.next(lines, ended)
		})
	}
	t.Run("one that is closed says why first", func(t *testing.T) {
		k := maintainedBy(t)
		lines := k.stream(k.served())
		k.plan(server.PlannedMaintenance{Open: []string{}})
		k.next(lines, "event: maintenance")
		k.next(lines, began)
		select {
		case more, open := <-lines:
			if open {
				t.Errorf("then %q", more)
			}
		case <-time.After(10 * time.Second):
			t.Error("it is not closed")
		}
		k.expect(503, "/events", theReader)
	})
}

func TestMaintenanceIsHeardByALongPoll(t *testing.T) {
	k := maintainedBy(t)
	since, _ := k.ask("/changes", theReader).doc["since"].(string)
	time.AfterFunc(50*time.Millisecond, func() { _, _ = k.m.Plan(server.PlannedMaintenance{}) })
	events, _ := k.ask("/changes?wait=30&since="+url.QueryEscape(since), theReader).doc["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["event"] != "maintenance" {
		t.Errorf("%v", events)
	}
}

func TestMaintenanceAHostClosesItsOwnRoutes(t *testing.T) {
	k := maintainedBy(t)
	ours := k.request("GET", "/ours", theReader)
	if p := k.s.CheckOpen(ours, "library", "f_ours", 10); p != nil {
		t.Fatal(p)
	}
	k.plan(server.PlannedMaintenance{})
	if p := k.s.CheckOpen(ours, "library", "f_ours", 10); p != nil {
		t.Error(p)
	}
	for _, file := range []string{"f_other", ""} {
		p := k.s.CheckOpen(ours, "library", file, 10)
		if p == nil || p.Status != 503 || p.Maintenance == nil {
			t.Fatalf("%q: %v", file, p)
		}
		w := httptest.NewRecorder()
		k.s.WriteProblem(w, ours, p)
		var doc lantern.Problem
		if err := doc.UnmarshalJSON(w.Body.Bytes()); err != nil || w.Code != 503 || doc.Maintenance == nil {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if p := k.s.CheckOpen(k.request("GET", "/ours", unknown), "library", "", 0); p == nil || p.Status != 401 {
		t.Errorf("an unknown token: %v", p)
	}
}

// The event is one of the hub's, with its id: a client that comes back after it reads it.
func TestMaintenanceEventIsKept(t *testing.T) {
	store := server.NewMemoryEvents()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(lib, server.Options{UID: uid, Name: "Test shelf", Events: &server.EventOptions{Store: store}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Maintenance().Plan(server.PlannedMaintenance{}); err != nil {
		t.Fatal(err)
	}
	s.Maintenance().Stop()
	kept, err := store.After(context.Background(), 0)
	if err != nil || len(kept) != 2 || kept[0].Event != "maintenance" || kept[0].Data["active"] != true || kept[1].Data["active"] != false || kept[0].ID == "" {
		t.Errorf("%v %+v", err, kept)
	}
}
