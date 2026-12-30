// SPDX-License-Identifier: MIT

package client_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

// The tests of this file run the client against every scenario of python/tools/hostile_server.py,
// started from its command line as any language's CI does: for each one, the client refuses what it
// must, and sends nothing it must not. The scenarios are read from the server's --list: each one
// listed has its test here, and a scenario this file has no test for fails by its name, what it does
// and what a client must do (TestReferenceHostileEveryScenario).

// hostile is a scenario of the server: a server that breaks one rule a client relies on.
type hostile struct {
	URL    string `json:"url"`
	Token  string `json:"token"`
	Pin    string `json:"pin"`
	Expect string `json:"expect"`
	Static string `json:"static"`
	Entry  string `json:"entry"`

	mu       sync.Mutex
	requests []seen
}

// seen is a request the server read: its logged line.
type seen struct {
	Method        string  `json:"method"`
	Path          string  `json:"path"`
	Authorization *string `json:"authorization"`
	Injected      bool    `json:"injected"`
	Grant         *string `json:"grant"`
}

// log is what the server has read so far.
func (h *hostile) log() []seen {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]seen(nil), h.requests...)
}

// waitFor waits until the server has logged n requests (it logs a moment after it reads one).
func (h *hostile) waitFor(t *testing.T, n int) []seen {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if len(h.log()) >= n {
			break
		}
	}
	// a request that the client must not send has no line to wait for: give it a moment to show
	time.Sleep(200 * time.Millisecond)
	return h.log()
}

func hostilePython(t *testing.T) string {
	t.Helper()
	return testutil.Python(t, "hostile server")
}

func hostileTool(t *testing.T) string {
	t.Helper()
	return filepath.Join(testutil.SpecDir(t), "..", "python", "tools", "hostile_server.py")
}

func startHostile(t *testing.T, scenario string) *hostile {
	t.Helper()
	cmd := exec.Command(hostilePython(t), hostileTool(t), scenario, "--port", "0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	errs, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	h := &hostile{}
	go func() {
		sc := bufio.NewScanner(errs)
		for sc.Scan() {
			var r seen
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Method != "" {
				h.mu.Lock()
				h.requests = append(h.requests, r)
				h.mu.Unlock()
			}
		}
	}()
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(out).ReadString('\n')
		line <- s
	}()
	select {
	case s := <-line:
		if err := json.Unmarshal([]byte(s), h); err != nil {
			t.Fatalf("the hostile server said %q: %v", s, err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the hostile server is not ready")
	}
	return h
}

// tested lists the scenarios the tests of this file cover.
var tested sync.Map

func covers(names ...string) {
	for _, n := range names {
		tested.Store(n, true)
	}
}

func hostileClient(t *testing.T, scenario string) (*client.Client, *hostile) {
	t.Helper()
	return hostileClientOf(t, scenario, client.Options{})
}

func hostileClientOf(t *testing.T, scenario string, opts client.Options) (*client.Client, *hostile) {
	t.Helper()
	h := startHostile(t, scenario)
	opts.Token, opts.Platform = h.Token, "switch"
	c, err := client.New(h.URL, opts)
	if err != nil {
		t.Fatal(err)
	}
	return c, h
}

func ctx30(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// firstApp is the first app of the server's listing.
func firstApp(t *testing.T, ctx context.Context, c *client.Client) *lantern.App {
	t.Helper()
	for app, err := range c.Apps(ctx, client.ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	t.Fatal("no app")
	return nil
}

func sha256Of(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// deviceKey is a fictional device's.
func deviceKey(t *testing.T) *lantern.SigningKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key, err := lantern.NewSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// L-5.3-4
func TestReferenceHostilePinned(t *testing.T) {
	covers("spki-wrong", "key-changed")
	t.Run("spki-wrong: a key other than the pinned one is refused before a byte is sent", func(t *testing.T) {
		h := startHostile(t, "spki-wrong")
		c, err := client.New(h.URL, client.Options{Token: h.Token, Key: deviceKey(t), Pin: h.Pin, Platform: "switch"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Handshake(ctx30(t))
		var pm *lantern.PinMismatchError
		if !errors.Is(err, lantern.ErrPinMismatch) || !errors.As(err, &pm) || pm.Pinned != h.Pin || pm.Seen == h.Pin {
			t.Fatalf("%v: %s", err, h.Expect)
		}
		if got := h.waitFor(t, 0); len(got) != 0 {
			t.Fatalf("%d requests were sent: %+v", len(got), got)
		}
	})
	t.Run("key-changed: the first request goes, the next is refused", func(t *testing.T) {
		h := startHostile(t, "key-changed")
		c, err := client.New(h.URL, client.Options{Token: h.Token, Pin: h.Pin, Platform: "switch"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := ctx30(t)
		if hello, err := c.Handshake(ctx); err != nil || hello.UID == "" {
			t.Fatalf("%v: %s", err, h.Expect)
		}
		c.CloseIdleConnections() // the next request opens a connection, to the server's new key
		for _, err := range c.Apps(ctx, client.ListOptions{}) {
			if !errors.Is(err, lantern.ErrPinMismatch) {
				t.Fatalf("%v: %s", err, h.Expect)
			}
			break
		}
		got := h.waitFor(t, 1)
		if len(got) != 1 || got[0].Path != "/.well-known/lantern" {
			t.Fatalf("%+v", got)
		}
	})
}

func TestReferenceHostileManifests(t *testing.T) {
	for _, name := range []string{"manifest-dotdot", "manifest-relative", "manifest-outside"} {
		covers(name)
		t.Run(name, func(t *testing.T) {
			c, h := hostileClient(t, name)
			entry, err := c.HomebrewEntry(ctx30(t), h.Entry, "switch")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := lantern.PlanInstall(entry, entry.Package); !errors.Is(err, lantern.ErrRefused) {
				t.Fatalf("%v: %s", err, h.Expect)
			}
		})
	}
}

func TestReferenceHostileNewerSchema(t *testing.T) {
	covers("newer-schema")
	c, h := hostileClient(t, "newer-schema")
	ctx := ctx30(t)
	var ns *lantern.NewerSchemaError
	if _, err := c.Handshake(ctx); !errors.As(err, &ns) || ns.Schema != 2 || !errors.Is(err, lantern.ErrNewerSchema) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	if c.Hello() != nil {
		t.Fatal("a handshake of a newer schema is kept")
	}
	if _, err := c.HomebrewEntry(ctx, h.Entry, "switch"); !errors.Is(err, lantern.ErrNewerSchema) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
}

func TestReferenceHostileLimits(t *testing.T) {
	for _, name := range []string{"oversized-document", "deep-document", "long-string", "page-too-long"} {
		covers(name)
		t.Run(name, func(t *testing.T) {
			c, h := hostileClient(t, name)
			ctx := ctx30(t)
			if _, err := c.Handshake(ctx); err != nil {
				t.Fatal(err)
			}
			var de *lantern.DocumentError
			for _, err := range c.Apps(ctx, client.ListOptions{}) {
				if !errors.As(err, &de) {
					t.Fatalf("%v: %s", err, h.Expect)
				}
				return
			}
			t.Fatalf("no error: %s", h.Expect)
		})
	}
	covers("manifest-too-long")
	t.Run("manifest-too-long", func(t *testing.T) {
		c, h := hostileClient(t, "manifest-too-long")
		var de *lantern.DocumentError
		if _, err := c.HomebrewEntry(ctx30(t), h.Entry, "switch"); !errors.As(err, &de) {
			t.Fatalf("%v: %s", err, h.Expect)
		}
	})
}

func TestReferenceHostileDownloads(t *testing.T) {
	for _, name := range []string{"bad-digest", "wrong-bytes", "extra-bytes"} {
		covers(name)
		t.Run(name, func(t *testing.T) {
			c, h := hostileClient(t, name)
			ctx := ctx30(t)
			app := firstApp(t, ctx, c)
			dest := filepath.Join(t.TempDir(), name+".nsp")
			if err := c.Download(ctx, app, dest, nil); !errors.Is(err, lantern.ErrIntegrity) {
				t.Fatalf("%v: %s", err, h.Expect)
			}
			if exists(dest) || exists(dest+".part") {
				t.Fatal("something of the refused file is kept")
			}
		})
	}
	covers("truncated")
	t.Run("truncated: refused, then resumed with a Range and checked whole", func(t *testing.T) {
		c, h := hostileClient(t, "truncated")
		ctx := ctx30(t)
		app := firstApp(t, ctx, c)
		dest := filepath.Join(t.TempDir(), "truncated.nsp")
		if err := c.Download(ctx, app, dest, nil); !errors.Is(err, lantern.ErrTransport) {
			t.Fatalf("%v: %s", err, h.Expect)
		}
		st, err := os.Stat(dest + ".part")
		if exists(dest) || err != nil || st.Size() != app.Size/2 {
			t.Fatalf("%v %v", st, err)
		}
		if err := c.Download(ctx, app, dest, nil); err != nil {
			t.Fatal(err)
		}
		if got := sha256Of(t, dest); got != app.SHA256 {
			t.Fatalf("SHA-256 %s, want %s", got, app.SHA256)
		}
		if last := h.waitFor(t, 2); last[len(last)-1].Path != "/api/lantern/v1/files/f_frost" {
			t.Fatalf("%+v", last)
		}
	})
	covers("wrong-content-range")
	t.Run("wrong-content-range", func(t *testing.T) {
		c, h := hostileClient(t, "wrong-content-range")
		ctx := ctx30(t)
		app := firstApp(t, ctx, c)
		dest := filepath.Join(t.TempDir(), "range.nsp")
		if err := os.WriteFile(dest+".part", make([]byte, 100), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Download(ctx, app, dest, nil); !errors.Is(err, lantern.ErrUnexpectedResponse) {
			t.Fatalf("%v: %s", err, h.Expect)
		}
		if exists(dest) {
			t.Fatal("the file is installed")
		}
	})
}

func TestReferenceHostileSmallOrderKey(t *testing.T) {
	covers("small-order-key")
	c, h := hostileClient(t, "small-order-key")
	entry, err := c.HomebrewEntry(ctx30(t), h.Entry, "switch")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Signature == nil {
		t.Fatal("the entry has no signature")
	}
	if valid, signed := lantern.VerifySignature(entry, entry.Package); valid || !signed {
		t.Fatalf("valid %v, signed %v: %s", valid, signed, h.Expect)
	}
}

func TestReferenceHostileChallenges(t *testing.T) {
	for name, kind := range map[string]error{"expired-challenge": lantern.ErrSignatureExpired, "replayed-challenge": lantern.ErrSignatureReplayed} {
		covers(name)
		t.Run(name, func(t *testing.T) {
			h := startHostile(t, name)
			c, err := client.New(h.URL, client.Options{Token: h.Token, Key: deviceKey(t), Platform: "switch"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Handshake(ctx30(t)); !errors.Is(err, kind) {
				t.Fatalf("%v: %s", err, h.Expect)
			}
			// signed again once, then given up
			if got := h.waitFor(t, 2); len(got) != 2 {
				t.Fatalf("%d requests: %+v", len(got), got)
			}
		})
	}
}

func TestReferenceHostilePairingElsewhere(t *testing.T) {
	covers("pairing-elsewhere")
	h := startHostile(t, "pairing-elsewhere")
	c, err := client.New(h.URL, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	var de *lantern.DocumentError
	if _, err := c.Pair(ctx30(t), "Lea's console", []string{"library"}, client.PairOptions{}); !errors.As(err, &de) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	got := h.waitFor(t, 2)
	if len(got) != 2 || got[0].Path != "/.well-known/lantern" || got[1].Path != "/api/lantern/v1/pairing" {
		t.Fatalf("%+v", got)
	}
	for _, r := range got {
		if r.Authorization != nil {
			t.Fatalf("a request carried %q", *r.Authorization)
		}
	}
}

func TestReferenceHostileUploadChunkSize(t *testing.T) {
	covers("upload-chunk-size")
	c, h := hostileClient(t, "upload-chunk-size")
	ctx := ctx30(t)
	meta := client.SaveMeta{Kind: "account"}
	if _, err := c.StartSaveUpload(ctx, "0100000000000000", meta, 10, lantern.SHA256Hex(make([]byte, 10))); err == nil {
		t.Fatalf("a chunk_size of 1 TiB was taken: %s", h.Expect)
	}
	upload := h.URL + "api/lantern/v1/uploads/u_hostile"
	if _, err := c.SaveUploadState(ctx, upload); !errors.Is(err, lantern.ErrUnexpectedResponse) {
		t.Fatalf("Lantern-Chunk-Size of 1 TiB: %v", err)
	}
	if _, err := c.ContinueSaveUpload(ctx, upload, bytes.NewReader(make([]byte, 10)), nil); err == nil {
		t.Fatal("an upload with chunks of 1 TiB went on")
	}
	for _, r := range h.log() {
		if r.Method == "PATCH" {
			t.Fatalf("a chunk was sent: %+v", r)
		}
	}
}

func TestReferenceHostilePairingInterval(t *testing.T) {
	covers("pairing-interval")
	h := startHostile(t, "pairing-interval")
	c, err := client.New(h.URL, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	// 0, -1, 61, 86400 and 1 TiB seconds, one per request: each one refused, none polled
	for i := 0; i < 5; i++ {
		var de *lantern.DocumentError
		if _, err := c.Pair(ctx30(t), "Lea's console", []string{"library"}, client.PairOptions{}); !errors.As(err, &de) {
			t.Fatalf("code %d: %v: %s", i, err, h.Expect)
		}
	}
	for _, r := range h.log() {
		if strings.Contains(r.Path, "/pairing/p_hostile") {
			t.Fatalf("a refused code was polled: %+v", r)
		}
	}
}

// L-5.2-19, L-5.2-20: a time beyond a code's life, a negative one, a text, a state of 64 KiB, what is not JSON, an
// array, a megabyte: each read as waiting, on the device's own count; then an end the server names wrongly.
func TestReferenceHostilePairingState(t *testing.T) {
	covers("pairing-state")
	h := startHostile(t, "pairing-state")
	c, err := client.New(h.URL, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	c.SleepForTest(func(context.Context, time.Duration) error { return nil })
	pairing, err := c.Pair(ctx30(t), "Lea's console", []string{"library"}, client.PairOptions{Bearer: true})
	if err != nil {
		t.Fatal(err)
	}
	var shown []lantern.PairingProgress
	pairing.OnProgress = func(p lantern.PairingProgress) { shown = append(shown, p) }
	if _, err := c.WaitForPairing(ctx30(t), pairing, nil); !errors.Is(err, lantern.ErrGone) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	if len(shown) != 8 {
		t.Fatalf("shown %+v: %s", shown, h.Expect)
	}
	for i, p := range shown[:7] {
		if p.State != "waiting" || p.Left < 590 || p.Left > 600 {
			t.Errorf("poll %d: %+v: %s", i+1, p, h.Expect)
		}
	}
	if last := shown[7]; last.State != "ended" || last.Left != 0 || !last.Over() {
		t.Errorf("the end: %+v: %s", last, h.Expect)
	}
	polls := 0
	for _, r := range h.waitFor(t, 9) {
		if strings.HasSuffix(r.Path, "/pairing/p_hostile") {
			polls++
		}
	}
	if polls != 8 {
		t.Errorf("%d polls: %s", polls, h.Expect)
	}
}

func TestReferenceHostileRedirect(t *testing.T) {
	covers("redirect")
	c, h := hostileClient(t, "redirect")
	if _, err := c.Handshake(ctx30(t)); !errors.Is(err, lantern.ErrUnexpectedResponse) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	if got := h.waitFor(t, 1); len(got) != 1 {
		t.Fatalf("%d requests: %+v", len(got), got)
	}
}

func TestReferenceHostileStaticNewerSchema(t *testing.T) {
	covers("static-newer-schema")
	h := startHostile(t, "static-newer-schema")
	root := h.Static
	if root == "" {
		root = strings.TrimRight(h.URL, "/") + "/static/"
	}
	lib, err := static.Open(root, static.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lib.Handshake(ctx30(t)); !errors.Is(err, lantern.ErrNewerSchema) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
}

func TestReferenceHostileEvents(t *testing.T) {
	covers("oversized-event")
	h := startHostile(t, "oversized-event")
	c, err := client.New(h.URL, client.Options{Token: h.Token, Base: "/api/lantern", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var events int
	var failure error
	for _, err := range c.Events(client.EventOptions{}).All(ctx) {
		if err != nil {
			failure = err
			break
		}
		events++
	}
	var de *lantern.DocumentError
	if events != 1 || !errors.As(failure, &de) {
		t.Fatalf("%d events, then %v: %s", events, failure, h.Expect)
	}
}

// Nobody waits for thirty years: the application is told, and nothing is written. L-6.7-7
func TestReferenceHostileLaterForEver(t *testing.T) {
	covers("later-for-ever")
	c, h := hostileClient(t, "later-for-ever")
	ctx := ctx30(t)
	app := firstApp(t, ctx, c)
	path := filepath.Join(t.TempDir(), "frost.nsp")
	_, err := c.DownloadVia(ctx, app, path, client.Sources{}, nil)
	var p *lantern.ProblemError
	if !errors.As(err, &p) || p.Status != 429 || p.RetryAfter != 999_999_999 || p.Pace != nil || exists(path) || exists(path+".part") {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	files := 0
	for _, r := range h.waitFor(t, 2) {
		if strings.Contains(r.Path, "/files/") {
			files++
		}
	}
	if files != 1 {
		t.Errorf("asked %d times for the file", files)
	}
}

// A place in a line that is wrong everywhere is a wait of a minute, however often the app asks. L-25.5-2, L-25.5-5
func TestReferenceHostileQueue(t *testing.T) {
	covers("queue-hostile")
	var told []*lantern.QueuePlace
	c, h := hostileClientOf(t, "queue-hostile", client.Options{OnQueue: func(place *lantern.QueuePlace) bool {
		told = append(told, place)
		return len(told) < 3
	}})
	now := time.Unix(1000, 0)
	c.ClockOfLineForTest(func() time.Time { return now })
	c.SleepForTest(func(ctx context.Context, d time.Duration) error { now = now.Add(d); return ctx.Err() })
	ctx := ctx30(t)
	err := c.Download(ctx, firstApp(t, ctx, c), filepath.Join(t.TempDir(), "queue.nsp"), nil)
	if !errors.Is(err, lantern.ErrQueued) || errors.Is(err, lantern.ErrServer) {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	if len(told) != 3 || now.Unix() != 1120 {
		t.Errorf("told %d times in %d s", len(told), now.Unix()-1000)
	}
	for _, p := range told {
		if p.State != "waiting" || *p.Retry != 60 || *p.Keep != 120 || *p.Priority || p.Position != nil || p.Wait != nil || p.Passes != nil {
			t.Errorf("%+v", p)
		}
	}
	files := 0
	for _, r := range h.waitFor(t, 5) {
		if strings.Contains(r.Path, "/files/") {
			files++
		}
	}
	if files != 3 {
		t.Errorf("asked %d times for the file", files)
	}
}

// A maintenance that is wrong everywhere is one, and nothing is forgotten. L-4.4-14, L-4.4-15
func TestReferenceHostileMaintenance(t *testing.T) {
	covers("maintenance-hostile")
	c, h := hostileClient(t, "maintenance-hostile")
	ctx := ctx30(t)
	app := firstApp(t, ctx, c)
	path := filepath.Join(t.TempDir(), "maintenance.nsp")
	for range 3 {
		_, err := c.DownloadVia(ctx, app, path, client.Sources{SkipNamed: true}, nil)
		var p *lantern.ProblemError
		if !errors.As(err, &p) || !errors.Is(err, lantern.ErrInMaintenance) || p.RetryAfter < 598 || p.RetryAfter > 600 {
			t.Fatalf("%v: %s", err, h.Expect)
		}
		if m := p.Maintenance; !m.Active || m.End != nil || m.Text != nil || len(m.Open) != 0 {
			t.Errorf("%+v", m)
		}
	}
	if _, err := c.Handshake(ctx); err != nil { // the user asks: it says nothing of a maintenance, so that calls go on
		t.Fatal(err)
	}
	if again := firstApp(t, ctx, c); again.ID != app.ID {
		t.Errorf("%+v", again)
	}
	files, apps := 0, 0
	for _, r := range h.waitFor(t, 5) {
		if strings.Contains(r.Path, "/files/") {
			files++
		}
		if strings.HasSuffix(r.Path, "/apps") {
			apps++
		}
		if r.Authorization == nil {
			t.Errorf("%s without the token", r.Path)
		}
	}
	if files != 1 || apps != 2 {
		t.Errorf("asked %d times for the file, %d for the apps", files, apps)
	}
}

func TestReferenceHostileGrants(t *testing.T) {
	covers("forged-grant", "expired-grant")
	for _, scenario := range []string{"forged-grant", "expired-grant"} {
		t.Run(scenario, func(t *testing.T) {
			c, h := hostileClient(t, scenario)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var sha string
			for app, err := range c.Apps(ctx, client.ListOptions{}) {
				if err != nil {
					t.Fatal(err)
				}
				sha = app.SHA256
				break
			}
			if _, err := c.Grant(ctx, sha); !errors.Is(err, lantern.ErrUnexpectedResponse) {
				t.Fatalf("%v: %s", err, h.Expect)
			}
		})
	}
}

func TestReferenceHostileMirror(t *testing.T) {
	covers("mirror-wrong-bytes")
	c, h := hostileClient(t, "mirror-wrong-bytes")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var app *lantern.App
	for a, err := range c.Apps(ctx, client.ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		app = a
		break
	}
	if app == nil || len(app.Mirrors) != 1 {
		t.Fatalf("%+v", app)
	}
	path := filepath.Join(t.TempDir(), "frost.nsp")
	// the mirror serves other bytes: the check fails, and the file comes from the server
	from, err := c.DownloadVia(ctx, app, path, client.Sources{Mirrors: true}, nil)
	if err != nil || from != "server" {
		t.Fatalf("%q %v: %s", from, err, h.Expect)
	}
}

// L-19.7-5, L-19.7-7, L-19.7-8, L-19.7-9, L-19.7-11
func TestReferenceHostileSources(t *testing.T) {
	covers("sources-hostile")
	c, h := hostileClient(t, "sources-hostile")
	ctx := ctx30(t)
	if _, err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	app := firstApp(t, ctx, c)
	path := filepath.Join(t.TempDir(), "frost.nsp")
	from, err := c.DownloadVia(ctx, app, path, client.Sources{}, nil)
	if err != nil || from != "server" || sha256Of(t, path) != app.SHA256 || exists(path+".part") {
		t.Fatalf("%q %v: %s", from, err, h.Expect)
	}
	var asked []string
	var last seen
	for _, last = range h.waitFor(t, 7) {
		if strings.HasPrefix(last.Path, "/elsewhere/") {
			t.Error("a redirect was followed")
		}
		if strings.HasPrefix(last.Path, "/source/") {
			asked = append(asked, last.Path)
			if last.Grant == nil || last.Authorization != nil {
				t.Errorf("%s: grant %v, authorization %v", last.Path, last.Grant, last.Authorization)
			}
		}
	}
	if !slices.Equal(asked, []string{"/source/moved", "/source/half", "/source/other"}) {
		t.Errorf("asked %q", asked)
	}
	if last.Path != "/api/lantern/v1/files/f_frost" || last.Grant != nil {
		t.Errorf("the last request: %+v", last)
	}
}

func TestReferenceHostileMirrorURL(t *testing.T) {
	covers("mirror-url-injection")
	c, h := hostileClient(t, "mirror-url-injection")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var app *lantern.App
	for a, err := range c.Apps(ctx, client.ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		app = a
		break
	}
	if app == nil || len(app.Mirrors) != 3 {
		t.Fatalf("%+v", app)
	}
	path := filepath.Join(t.TempDir(), "frost.nsp")
	// a mirror URL with a space or a control character is passed by: the file comes from the server
	from, err := c.DownloadVia(ctx, app, path, client.Sources{Mirrors: true}, nil)
	if err != nil || from != "server" {
		t.Fatalf("%q %v: %s", from, err, h.Expect)
	}
	for _, r := range h.log() {
		if r.Injected {
			t.Fatalf("a header was smuggled into %+v", r)
		}
	}
}

func TestReferenceHostileFileURL(t *testing.T) {
	covers("file-url-injection")
	c, h := hostileClient(t, "file-url-injection")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n := 0
	for a, err := range c.Apps(ctx, client.ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		n++
		path := filepath.Join(t.TempDir(), "frost.nsp")
		// a file path with a space or a control character is refused before anything is sent
		if _, err := c.DownloadVia(ctx, a, path, client.Sources{}, nil); err == nil {
			t.Fatalf("%q was taken: %s", a.File, h.Expect)
		}
	}
	if n != 5 {
		t.Fatalf("%d apps", n)
	}
	for _, r := range h.log() {
		if r.Injected || strings.ContainsAny(r.Path, " \x00\r\n\x7f") {
			t.Fatalf("a bad path was sent: %+v", r)
		}
	}
}

func TestReferenceHostilePublicPeer(t *testing.T) {
	covers("public-peer")
	c, h := hostileClient(t, "public-peer")
	ctx := ctx30(t)
	app := firstApp(t, ctx, c)
	peer := lantern.Peer{Address: "203.0.113.9", Port: 47116, Base: "/lantern", TLS: true, UID: "a-peer", URL: "https://203.0.113.9:47116/lantern"}
	// the grant goes to no public address: no connection is tried, the file comes from the server
	if _, err := c.OpenPeer(ctx, &peer, "grant", app.Size, app.SHA256, 0, nil); err == nil || !strings.Contains(err.Error(), "private network") {
		t.Fatalf("%v: %s", err, h.Expect)
	}
	start := time.Now()
	from, err := c.DownloadVia(ctx, app, filepath.Join(t.TempDir(), "frost.nsp"), client.Sources{Peers: []lantern.Peer{peer}}, nil)
	if err != nil || from != "server" || time.Since(start) > 10*time.Second {
		t.Fatalf("%q %v after %v: %s", from, err, time.Since(start), h.Expect)
	}
	for _, r := range h.log() {
		if r.Grant != nil {
			t.Fatalf("the grant was sent: %+v", r)
		}
	}
}

// L-5.9-38: an image that is not the one said is no image, and no error
func TestReferenceHostileMessageImage(t *testing.T) {
	covers("message-image")
	c, h := hostileClient(t, "message-image")
	ctx := ctx30(t)
	images := map[string]bool{}
	for m, err := range c.Messages(ctx) {
		if err != nil {
			t.Fatal(err)
		}
		if m.Image == nil || m.Body == "" {
			t.Fatalf("%+v", m)
		}
		data, err := c.MessageImage(ctx, *m.Image)
		if err != nil {
			t.Errorf("%s: %v", m.ID, err)
		}
		images[m.ID] = data != nil
	}
	want := map[string]bool{"m_right": true, "m_bytes": false, "m_long": false, "m_wide": false, "m_redirect": false, "m_elsewhere": false}
	if !maps.Equal(images, want) {
		t.Errorf("%v: %s", images, h.Expect)
	}
	log := h.waitFor(t, 7)
	for _, r := range log {
		if strings.HasPrefix(r.Path, "/elsewhere/") || strings.Contains(r.Path, "m_elsewhere") {
			t.Errorf("asked: %+v", r)
		}
	}
	if len(log) < 6 {
		t.Errorf("%d requests", len(log))
	}
}

// TestReferenceHostileEveryScenario fails for a scenario the server lists and no test here covers.
// It is the last of the file: tests run in the order of the source.
func TestReferenceHostileEveryScenario(t *testing.T) {
	type scenario struct {
		Name   string `json:"name"`
		What   string `json:"what"`
		Expect string `json:"expect"`
	}
	list := func(more ...string) (listed []scenario) {
		t.Helper()
		out, err := exec.Command(hostilePython(t), append([]string{hostileTool(t), "--list"}, more...)...).Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out, &listed); err != nil {
			t.Fatal(err)
		}
		if len(listed) == 0 {
			t.Fatal("the server lists no scenario")
		}
		return listed
	}
	// those that some languages do not have yet (`--all`) and that have their test here are listed there
	every := list("--all")
	for _, name := range []string{"message-image", "pairing-state"} {
		if !slices.ContainsFunc(every, func(s scenario) bool { return s.Name == name }) {
			t.Errorf("%s is no longer listed", name)
		}
	}
	for _, s := range list() {
		if _, ok := tested.Load(s.Name); !ok {
			t.Errorf("%s has no test: %s A client must: %s", s.Name, s.What, s.Expect)
		}
	}
}
