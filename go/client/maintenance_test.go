// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A client of a server in maintenance (SPEC.md § 4.4): what it asks nothing of, when it looks again, and its files.

const (
	readerToken = "et_reader-0123456789"
	ownerToken  = "et_owner-0123456789"
	helloPath   = "/.well-known/lantern"
)

// bench is a server, a client of it, what the client asked, and their time: nothing sleeps.
type bench struct {
	t   *testing.T
	url string
	m   *server.Maintenance
	lib *server.MemoryLibrary
	c   *client.Client
	// line is the server's line for its files, nil without one.
	line *demo.Line
	s    *server.Server

	mu      sync.Mutex
	at      time.Time
	slept   time.Duration
	asked   []string
	ranges  []string // of the files
	before  func(path string)
	said    []string // the Lantern-Queue of the files
	onSleep func()
}

func newBench(t *testing.T, opts client.Options, library ...server.MemoryOption) *bench {
	t.Helper()
	return newBenchOf(t, opts, false, library...)
}

// newBenchOf is newBench, whose server has a line for its files of one turn and two passes when lined.
func newBenchOf(t *testing.T, opts client.Options, lined bool, library ...server.MemoryOption) *bench {
	t.Helper()
	b := &bench{t: t, at: time.Now(), lib: server.NewMemoryLibrary(demo.Base, library...)}
	if _, err := b.lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Format: "nsp"}, sourced); err != nil {
		t.Fatal(err)
	}
	some := []string{"library", "saves", "requests"}
	accounts := server.NewMemoryAccounts(server.User{Name: "mira", Scopes: slices.Clone(server.Scopes)}, server.User{Name: "noor", Scopes: some})
	for token, name := range map[string]string{ownerToken: "mira", readerToken: "noor"} {
		scopes := some
		if name == "mira" {
			scopes = slices.Clone(server.Scopes)
		}
		if _, err := accounts.AddToken(token, name, "Console", scopes, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	b.m = server.NewMaintenance(b.now)
	s, err := server.New(b.lib, server.Options{UID: demo.UID, Name: "Test shelf", Accounts: accounts, Saves: server.NewMemorySaves(),
		Requests: server.NewMemoryRequests(), Events: &server.EventOptions{}, GrantKey: demo.GrantKey(), Maintenance: b.m})
	if err != nil {
		t.Fatal(err)
	}
	if b.s = s; lined {
		b.line = demo.NewLine(1, 2, b.now)
		b.line.Tell = s.TurnCame
		s.SetQueue(b.line)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, demo.Base+"/v1")
		b.mu.Lock()
		b.asked = append(b.asked, path)
		if strings.HasPrefix(path, "/files/") {
			b.ranges = append(b.ranges, r.Header.Get("Range"))
			b.said = append(b.said, r.Header.Get(lantern.QueueHeader))
		}
		before := b.before
		b.mu.Unlock()
		if before != nil {
			before(path)
		}
		s.ServeHTTP(w, r)
	}))
	b.url = ts.URL
	t.Cleanup(func() { b.m.Stop(); s.Shutdown(); ts.Close() })
	if opts.Token == "" {
		opts.Token = readerToken
	}
	b.c = b.client(opts)
	return b
}

func (b *bench) client(opts client.Options) *client.Client {
	b.t.Helper()
	opts.Platform = "switch"
	c, err := client.New(b.url, opts)
	if err != nil {
		b.t.Fatal(err)
	}
	c.ClockOfMaintenanceForTest(b.now)
	c.ClockOfLineForTest(b.now)
	c.SleepForTest(func(ctx context.Context, d time.Duration) error {
		b.mu.Lock()
		b.slept += d
		b.at = b.at.Add(d)
		onSleep := b.onSleep
		b.mu.Unlock()
		if onSleep != nil {
			onSleep()
		}
		return ctx.Err()
	})
	return c
}

func (b *bench) now() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.at
}

func (b *bench) pass(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.at = b.at.Add(d)
}

func (b *bench) waited() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.slept
}

func (b *bench) paths() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.asked)
}

// count is how many requests began with one of prefixes.
func (b *bench) count(prefixes ...string) (n int) {
	for _, p := range b.paths() {
		if slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(p, prefix) }) {
			n++
		}
	}
	return n
}

func (b *bench) plan(p server.PlannedMaintenance) {
	b.t.Helper()
	if _, err := b.m.Plan(p); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) hello() {
	b.t.Helper()
	if _, err := b.c.Handshake(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) apps() error {
	_, err := b.c.AppsPage(b.t.Context(), client.ListOptions{}, "")
	return err
}

func (b *bench) app() *lantern.App {
	b.t.Helper()
	page, err := b.c.AppsPage(b.t.Context(), client.ListOptions{}, "")
	if err != nil {
		b.t.Fatal(err)
	}
	return &page.Items[0]
}

// refused is the maintenance that err is.
func (b *bench) refused(err error) *lantern.ProblemError {
	b.t.Helper()
	var said *lantern.ProblemError
	if !errors.As(err, &said) || !errors.Is(err, lantern.ErrInMaintenance) || said.Maintenance == nil {
		b.t.Fatalf("%v: not a maintenance", err)
	}
	return said
}

func (b *bench) ok(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

// L-4.4-15, L-4.4-16, L-4.4-17
func TestMaintenanceWaitsThenAsksTheHandshakeOnce(t *testing.T) {
	b := newBench(t, client.Options{})
	ctx := t.Context()
	first := b.app()
	b.plan(server.PlannedMaintenance{Text: "A larger disk."})
	refusal := b.refused(b.apps())
	if errors.Is(refusal, lantern.ErrServer) || errors.Is(refusal, lantern.ErrUnavailable) || refusal.Detail != "A larger disk." {
		t.Error(refusal)
	}
	after := time.Duration(refusal.RetryAfter) * time.Second
	if due, asks := b.c.HandshakeDue(); !asks || due != after || b.c.Maintenance() == nil {
		t.Errorf("due in %s, not %s", due, after)
	}
	asked := len(b.paths())
	for name, call := range map[string]func() error{
		"apps":     b.apps,
		"saves":    func() error { _, err := b.c.Saves(ctx, "", ""); return err },
		"requests": func() error { _, err := b.c.Requests(ctx, ""); return err },
		"changes":  func() error { _, err := b.c.Changes(ctx, "", ""); return err },
	} {
		if e := b.refused(call()); e.Maintenance.Text == nil || *e.Maintenance.Text != "A larger disk." || e.RetryAfter > refusal.RetryAfter {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if len(b.paths()) != asked {
		t.Errorf("asked %q", b.paths()[asked:])
	}
	b.pass(after)
	b.refused(b.apps())
	if got := b.paths()[asked:]; !slices.Equal(got, []string{helloPath}) {
		t.Errorf("asked %q", got)
	}
	b.m.Stop()
	b.pass(time.Hour)
	if again := b.app(); again.ID != first.ID { // its token was not forgotten
		t.Errorf("%v", again)
	}
	if got := b.paths()[asked+1:]; !slices.Equal(got, []string{helloPath, "/apps"}) {
		t.Errorf("asked %q", got)
	}
	if _, asks := b.c.HandshakeDue(); asks || b.c.Maintenance() != nil {
		t.Error("it is over")
	}
}

func TestMaintenanceAUserWhoTriesAgainIsNotKeptWaiting(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{})
	b.hello()
	if m := b.c.Maintenance(); m == nil || !m.Active {
		t.Fatalf("%+v", m)
	}
	b.m.Stop()
	b.hello()
	b.app()
}

func TestMaintenanceWhatIsOpenGoesOn(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{Open: []string{"requests"}})
	b.hello()
	_, err := b.c.Requests(t.Context(), "")
	b.ok(err)
	b.refused(b.apps())
}

func TestMaintenanceAPlannedOneStopsNothing(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{Start: b.now().Add(100 * time.Second), Text: "Tonight."})
	b.hello()
	if m := b.c.Maintenance(); m == nil || m.Active || m.Text == nil || *m.Text != "Tonight." {
		t.Errorf("%+v", m)
	}
	b.app()
	if _, asks := b.c.HandshakeDue(); asks {
		t.Error("the handshake is due")
	}
}

func TestMaintenanceAnotherTokenIsToldWhatIsItsOwn(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{})
	b.hello()
	b.c.SetToken(ownerToken, nil)
	b.app()
}

func TestMaintenanceOfTheAccountsKeepsTheToken(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{AccountsUnread: true})
	_, err := b.c.Handshake(t.Context())
	b.refused(err)
	b.m.Stop()
	b.pass(time.Hour)
	b.app()
}

func TestMaintenanceCallsThatWaitShareOneHandshake(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{})
	b.hello()
	b.m.Stop()
	b.pass(time.Hour)
	asked := b.count(helloPath)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := b.apps(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := b.count(helloPath); got != asked+1 {
		t.Errorf("%d handshakes", got-asked)
	}
}

// L-18.2-4
func TestMaintenanceEventHasTheHandshakeReadAgain(t *testing.T) {
	b := newBench(t, client.Options{}, server.WithJournal(0))
	ctx := t.Context()
	changes, err := b.c.Changes(ctx, "", "")
	b.ok(err)
	b.plan(server.PlannedMaintenance{Spread: 10 * time.Minute})
	b.m.Stop()
	b.hello()
	heard, err := b.c.PollEvents(ctx, changes.Since, 0)
	b.ok(err)
	if len(heard.Events) != 2 || heard.Events[0].Event != "maintenance" {
		t.Fatalf("%+v", heard.Events)
	}
	due, asks := b.c.HandshakeDue()
	if !asks || due < 0 || due > 10*time.Minute {
		t.Fatalf("due in %s, %v", due, asks)
	}
	b.pass(due)
	asked := b.count(helloPath)
	b.app()
	b.app()
	if got := b.count(helloPath); got != asked+1 {
		t.Errorf("%d handshakes", got-asked)
	}
}

func TestMaintenanceAStreamWaitsForItsEnd(t *testing.T) {
	b := newBench(t, client.Options{})
	b.hello()
	b.plan(server.PlannedMaintenance{Open: []string{}, Spread: time.Minute})
	var waits []time.Duration
	events := b.c.Events(client.EventOptions{Tries: 2, OnReconnect: func(err error, wait time.Duration) {
		if e := b.refused(err); wait < time.Duration(e.RetryAfter)*time.Second {
			t.Errorf("waits %s, not %d s", wait, e.RetryAfter)
		}
		if waits = append(waits, wait); len(waits) == 3 {
			b.m.Stop()
		}
	}})
	for ev, err := range events.All(t.Context()) {
		if err != nil || ev.Event != "ready" {
			t.Errorf("%+v %v", ev, err)
		}
		break
	}
	if len(waits) != 3 || b.count("/events") != 2 { // the handshake says it, meanwhile
		t.Errorf("waited %v, asked %q", waits, b.paths())
	}
	b.plan(server.PlannedMaintenance{Open: []string{}})
	b.hello()
	for _, err := range b.c.Events(client.EventOptions{Tries: 1}).All(t.Context()) { // an app may wait by itself
		b.refused(err)
	}
}

func TestMaintenanceAPairingGoesOnAfterIt(t *testing.T) {
	b := newBench(t, client.Options{})
	c := b.client(client.Options{})
	pairing, err := c.Pair(t.Context(), "Oren's console", []string{"library"}, client.PairOptions{})
	b.ok(err)
	b.plan(server.PlannedMaintenance{Open: []string{}, End: b.now().Add(90 * time.Second)})
	var waits []time.Duration
	enough := errors.New("the test stops it")
	c.SleepForTest(func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		b.pass(d)
		if len(waits) == 3 {
			return enough
		}
		return nil
	})
	if _, err := c.WaitForPairing(t.Context(), pairing, nil); !errors.Is(err, enough) || waits[0] <= 90*time.Second || waits[1] >= time.Minute {
		t.Errorf("%v, waited %v", err, waits)
	}
}

func TestMaintenanceSigningOutLooksAgainFirst(t *testing.T) {
	b := newBench(t, client.Options{})
	b.plan(server.PlannedMaintenance{})
	b.hello()
	b.m.Stop()
	if !b.c.SignOut(t.Context()) {
		t.Error("the server did not say yes")
	}
	other := b.client(client.Options{Token: ownerToken})
	b.plan(server.PlannedMaintenance{CloseToAdmin: true})
	_, err := other.Handshake(t.Context())
	b.ok(err)
	if other.SignOut(t.Context()) {
		t.Error("it is closed")
	}
}

const left = 100_000 // the bytes an earlier call left of a file

// ways are those of a client to read a file that has no index.
var ways = map[string]func(b *bench, app *lantern.App, path string, progress func(done, total int64)) error{
	"Download": func(b *bench, app *lantern.App, path string, progress func(done, total int64)) error {
		return b.c.Download(b.t.Context(), app, path, progress)
	},
	"DownloadVia": func(b *bench, app *lantern.App, path string, progress func(done, total int64)) error {
		_, err := b.c.DownloadVia(b.t.Context(), app, path, client.Sources{}, progress)
		return err
	},
}

// stopped is where a file goes, of which an earlier call left some.
func stopped(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "got.nsp")
	if err := os.WriteFile(path+".part", sourced[:left], 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (b *bench) got(path string, want []byte) {
	b.t.Helper()
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		b.t.Fatalf("%d bytes that are not the file's (%v)", len(got), err)
	}
}

// L-4.4-18: it goes on where it stopped, hours later, whatever LongestWait says.
func TestMaintenanceAFileGoesOnWhereItStopped(t *testing.T) {
	for name, get := range ways {
		t.Run(name, func(t *testing.T) {
			var said, heard int
			var longest time.Duration
			b := newBench(t, client.Options{LongestWait: 10 * time.Second,
				OnPace: func(h client.Heard) {
					if longest = max(longest, h.Wait); h.Wait > 0 {
						heard++
					}
				},
				OnMaintenance: func(m *lantern.Maintenance) bool {
					if said++; m.Text == nil || *m.Text != "A larger disk." {
						t.Errorf("%+v", m)
					}
					return true
				}})
			app, path := b.app(), stopped(t)
			b.plan(server.PlannedMaintenance{End: b.now().Add(5 * time.Hour), Text: "A larger disk."})
			b.mu.Lock()
			b.before = func(string) {
				if slept := b.waited(); slept > time.Hour && slept < 3*time.Hour {
					panic(http.ErrAbortHandler) // nobody answers
				}
			}
			b.mu.Unlock()
			b.ok(get(b, app, path, nil))
			b.got(path, sourced)
			if b.waited() < 5*time.Hour || heard < 5*3600 || said == 0 || longest < time.Minute { // it hears the time left
				t.Errorf("waited %s, heard %d (%s at most), said %d", b.waited(), heard, longest, said)
			}
			want := []string{"bytes=100000-", "bytes=100000-"}
			if name == "DownloadVia" { // it learns it from the grant
				want = want[1:]
			}
			for i, r := range b.ranges {
				if !strings.HasPrefix(r, "bytes=100000-") && i < len(want) {
					t.Errorf("%q", b.ranges)
				}
			}
			if len(b.ranges) < len(want) || b.count("/apps") != 1 || len(b.paths()) >= 80 {
				t.Errorf("%q, %d requests", b.ranges, len(b.paths()))
			}
		})
	}
}

// L-4.4-18
func TestMaintenanceWithoutWaitingWhatThereIsIsKept(t *testing.T) {
	for name, get := range ways {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, client.Options{})
			app, path := b.app(), stopped(t)
			b.plan(server.PlannedMaintenance{})
			for range 3 {
				b.refused(get(b, app, path, nil))
			}
			if part, _ := os.ReadFile(path + ".part"); len(part) != left || b.count("/files/", "/grants/") != 1 {
				t.Errorf("%d bytes kept, asked %q", len(part), b.paths())
			}
			b.m.Stop()
			b.pass(time.Hour)
			var first int64
			b.ok(get(b, app, path, func(done, _ int64) {
				if first == 0 {
					first = done
				}
			}))
			b.got(path, sourced)
			if first < left {
				t.Errorf("began at %d", first)
			}
		})
	}
}

func TestMaintenanceAnAppThatSaysNoIsTold(t *testing.T) {
	b := newBench(t, client.Options{OnMaintenance: func(*lantern.Maintenance) bool { return false }})
	app := b.app()
	b.plan(server.PlannedMaintenance{})
	_, err := b.c.DownloadVia(t.Context(), app, filepath.Join(t.TempDir(), "got.nsp"), client.Sources{}, nil)
	if b.refused(err); b.waited() != 0 {
		t.Errorf("waited %s", b.waited())
	}
}

func TestMaintenanceAWaitThatIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	b := newBench(t, client.Options{OnMaintenance: func(*lantern.Maintenance) bool { cancel(); return true }})
	app := b.app()
	b.plan(server.PlannedMaintenance{})
	if _, err := b.c.DownloadVia(ctx, app, stopped(t), client.Sources{}, nil); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// closing plans a maintenance as the first bytes of a file are asked for.
func (b *bench) closing(length time.Duration) {
	var once sync.Once
	b.mu.Lock()
	defer b.mu.Unlock()
	b.before = func(path string) {
		if strings.HasPrefix(path, "/files/") {
			once.Do(func() { b.plan(server.PlannedMaintenance{End: b.now().Add(length), Grace: -1}) })
		}
	}
}

func wait(*lantern.Maintenance) bool { return true }

// § 22.5: a file read by chunks waits too, and gives no byte twice.
func TestMaintenanceAFileReadByChunksWaits(t *testing.T) {
	b := newBench(t, client.Options{OnMaintenance: wait}, server.WithFixedChunks(piece))
	app := b.app()
	b.closing(2 * time.Hour)
	var got []byte
	for chunk, err := range b.c.ReadChecked(t.Context(), app, client.Sources{}) {
		b.ok(err)
		got = append(got, chunk...)
	}
	if !bytes.Equal(got, sourced) || b.waited() < 2*time.Hour {
		t.Errorf("%d bytes, waited %s", len(got), b.waited())
	}
}

// older is a version of the file that lacks its chunks 4 to 7.
func older() []byte {
	out := bytes.Clone(sourced)
	for at := 4; at < 8; at++ {
		out[at*piece] ^= 1
	}
	return out
}

func TestMaintenanceADeltaWaits(t *testing.T) {
	b := newBench(t, client.Options{OnMaintenance: wait}, server.WithFixedChunks(piece))
	app, path := b.app(), filepath.Join(t.TempDir(), "got.nsp")
	b.closing(2 * time.Hour)
	report, err := b.c.DownloadWithSeeds(t.Context(), app, path, [][]byte{older()}, nil)
	b.ok(err)
	b.got(path, sourced)
	if report == nil || report.Read != 4*piece || b.waited() < 2*time.Hour {
		t.Errorf("%+v, waited %s", report, b.waited())
	}
}

// A delta that does not wait keeps what is there, and does not read the whole file; the next call goes on from it.
func TestMaintenanceADeltaThatDoesNotWaitIsKept(t *testing.T) {
	b := newBench(t, client.Options{}, server.WithFixedChunks(piece))
	app, path := b.app(), filepath.Join(t.TempDir(), "got.nsp")
	b.closing(2 * time.Hour)
	_, err := b.c.DownloadWithSeeds(t.Context(), app, path, [][]byte{older()}, nil)
	b.refused(err)
	if part, _ := os.ReadFile(path + ".part"); len(part) == 0 || !bytes.HasPrefix(sourced, part) || b.count("/files/") != 1 {
		t.Errorf("%d bytes kept, asked %q", len(part), b.paths())
	}
	b.m.Stop()
	b.hello()
	report, err := b.c.DownloadWithSeeds(t.Context(), app, path, [][]byte{older()}, nil)
	b.ok(err)
	b.got(path, sourced)
	if report == nil || report.Read != 4*piece {
		t.Errorf("%+v", report)
	}
}

// A mirror's 503 is not the server's.
func TestMaintenanceOfAMirrorIsNotTheServers(t *testing.T) {
	b := newBench(t, client.Options{})
	app := b.app()
	asked := 0
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Retry-After", "600")
		writeJSON(w, 503, map[string]any{"schema": 1, "status": 503, "code": "maintenance", "title": "x", "type": "about:blank"})
	}))
	defer mirror.Close()
	app.Mirrors = []lantern.Mirror{{URL: mirror.URL + "/game.nsp"}}
	path := filepath.Join(t.TempDir(), "got.nsp")
	_, err := b.c.DownloadVia(t.Context(), app, path, client.Sources{Mirrors: true}, nil)
	b.ok(err)
	b.got(path, sourced)
	if asked == 0 || b.c.Maintenance() != nil {
		t.Errorf("asked %d times, %+v", asked, b.c.Maintenance())
	}
}
