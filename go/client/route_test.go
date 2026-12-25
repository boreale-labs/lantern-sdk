// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The client against the mirrors a server names in its grants (SPEC.md § 19.7), which misbehave.

const piece = 65536 // the chunks of the tests' file

var sourced = demo.Blob("a file that mirrors hold", 10*piece+123)

// misbehaving is a mirror that answers as its behaviour says: "good", "lies", "lies late", a status, "cut", "stalls",
// "drips", "redirect", "whole", "forbidden once", "later once", "gone later".
type misbehaving struct {
	*httptest.Server
	data []byte
	pace string // the Lantern-Pace of its answers

	mu       sync.Mutex
	how      string
	requests []http.Header
	stop     chan struct{}
}

func (m *misbehaving) seen() []http.Header {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.requests)
}

func (m *misbehaving) ranges() (all []string) {
	for _, h := range m.seen() {
		all = append(all, h.Get("Range"))
	}
	return all
}

func (m *misbehaving) become(how string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.how = how
}

func (m *misbehaving) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.requests = append(m.requests, r.Header.Clone())
	how, n := m.how, len(m.requests)
	m.mu.Unlock()
	switch {
	case how == "forbidden once" && n == 1:
		how = "403"
	case how == "later once" && n == 1:
		how = "429"
	case how == "gone later" && n > 1:
		how = "404"
	}
	if m.pace != "" {
		w.Header().Set("Lantern-Pace", m.pace)
	}
	if status, err := strconv.Atoi(how); err == nil {
		if status == 429 {
			w.Header().Set("Retry-After", "5")
		}
		w.WriteHeader(status)
		return
	}
	if how == "redirect" {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
		return
	}
	var start, end int
	if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
		w.WriteHeader(400)
		return
	}
	body, status := bytes.Clone(m.data[start:end+1]), 206
	switch {
	case how == "lies":
		body[0] ^= 1
	case how == "lies late" && start <= 3*piece && 3*piece <= end:
		body[3*piece-start] ^= 1
	case how == "whole":
		body, status = m.data, 200
	}
	if status == 206 {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(m.data)))
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	flush := http.NewResponseController(w)
	switch how {
	case "cut":
		w.Write(body[:2*piece+7])
	case "stalls":
		w.Write(body[:2*piece+7])
		flush.Flush()
		select {
		case <-m.stop:
		case <-r.Context().Done():
		}
	case "drips":
		for i := range body {
			w.Write(body[i : i+1])
			flush.Flush()
			select {
			case <-m.stop:
				return
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	default:
		w.Write(body)
	}
}

// mirrored is a server of one file, the mirrors its grants name, and what a client sees of it.
type mirrored struct {
	t   *testing.T
	url string
	app *lantern.App
	lib *server.MemoryLibrary
	m   *server.Maintenance

	mu     sync.Mutex
	named  []lantern.GrantSource
	grants int
	whole  int  // the requests for the file that the server had
	gone   bool // the server has lost the file
	index  []byte
	pacer  server.Pacer
}

func newMirrored(t *testing.T) *mirrored {
	t.Helper()
	k := &mirrored{t: t, lib: server.NewMemoryLibrary(demo.Base, server.WithFixedChunks(piece))}
	app, err := k.lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Format: "nsp"}, sourced)
	if err != nil {
		t.Fatal(err)
	}
	k.app, k.m = &app, server.NewMaintenance(nil)
	t.Cleanup(k.m.Stop)
	s, err := server.New(k.lib, server.Options{UID: demo.UID, Name: "Demo shelf", GrantKey: demo.GrantKey(), Maintenance: k.m,
		Pace: func(ctx context.Context, q server.PaceQuery) (*lantern.Pace, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.pacer == nil {
				return nil, nil
			}
			return k.pacer(ctx, q)
		},
		Sources: func(context.Context, server.SourceQuery) ([]lantern.GrantSource, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			k.grants++
			return slices.Clone(k.named), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		file, gone, index := strings.Contains(r.URL.Path, "/files/"), k.gone, k.index
		if file {
			k.whole++
		}
		k.mu.Unlock()
		switch {
		case file && gone:
			writeJSON(w, 404, map[string]any{"schema": 1, "status": 404, "code": "not_found", "title": "x"})
		case index != nil && strings.Contains(r.URL.Path, "/chunks/"):
			w.Write(index)
		default:
			s.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	k.url = ts.URL
	return k
}

func (k *mirrored) asked() (grants, whole int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.grants, k.whole
}

// mirror names one more mirror, which behaves as how says.
func (k *mirrored) mirror(how string) *misbehaving { return k.mirrorOver(how, sourced, nil, nil) }

func (k *mirrored) mirrorOver(how string, data []byte, cert *tls.Config, pin *string) *misbehaving {
	k.t.Helper()
	m := &misbehaving{data: data, how: how, stop: make(chan struct{})}
	m.Server = httptest.NewUnstartedServer(m)
	if cert != nil {
		m.TLS = cert
		m.StartTLS()
	} else {
		m.Start()
	}
	k.t.Cleanup(func() { close(m.stop); m.Close() })
	k.mu.Lock()
	defer k.mu.Unlock()
	k.named = append(k.named, lantern.GrantSource{URL: m.URL + "/blobs", SPKI: pin})
	return m
}

func (k *mirrored) client(memory *client.MirrorMemory) *client.Client {
	k.t.Helper()
	c, err := client.New(k.url, client.Options{Platform: "switch", MirrorMemory: memory})
	if err != nil {
		k.t.Fatal(err)
	}
	if _, err := c.Handshake(context.Background()); err != nil {
		k.t.Fatal(err)
	}
	c.HurryForTest(4*piece, piece, 100_000_000, 10*time.Second)
	return c
}

// download reads the file with a new client, and fails when it is not the server's.
func (k *mirrored) download(c *client.Client) string {
	k.t.Helper()
	path := filepath.Join(k.t.TempDir(), "got.nsp")
	from, err := c.DownloadVia(context.Background(), k.app, path, client.Sources{}, nil)
	if err != nil {
		k.t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) {
		k.t.Fatal("the file is not the server's")
	}
	if exists(path + ".part") {
		k.t.Error("a .part is left")
	}
	return from
}

// L-19.7-7, L-19.1-2
func TestSourcesTheFirstServesTheFile(t *testing.T) {
	k := newMirrored(t)
	first, second := k.mirror("good"), k.mirror("good")
	c := k.client(nil)
	var last int64
	from, err := c.DownloadVia(context.Background(), k.app, filepath.Join(t.TempDir(), "f"), client.Sources{}, func(done, total int64) {
		if done <= last || total != int64(len(sourced)) {
			t.Errorf("progress %d of %d after %d", done, total, last)
		}
		last = done
	})
	if err != nil || from != "source" || last != int64(len(sourced)) {
		t.Fatalf("%q %v %d", from, err, last)
	}
	if want := []string{"bytes=0-262143", "bytes=262144-524287", fmt.Sprintf("bytes=524288-%d", len(sourced)-1)}; !slices.Equal(first.ranges(), want) {
		t.Errorf("%q", first.ranges())
	}
	if grants, whole := k.asked(); grants != 1 || whole != 0 || len(second.seen()) != 0 {
		t.Errorf("%d grants, %d reads of the server, %d of the second", grants, whole, len(second.seen()))
	}
	for _, h := range first.seen() {
		if names := slices.Sorted(maps.Keys(h)); !slices.Equal(names, []string{"Accept-Encoding", "Lantern-Grant", "Range", "User-Agent"}) {
			t.Errorf("sent %q", names)
		}
	}
}

// L-19.7-8, L-19.7-9, L-19.7-11
func TestSourcesOneThatFailsIsLeftForTheNext(t *testing.T) {
	starts := map[string]int{"lies late": 3 * piece, "cut": 2 * piece, "gone later": 4 * piece}
	for _, how := range []string{"lies", "lies late", "404", "429", "503", "500", "cut", "redirect", "whole", "gone later"} {
		t.Run(how, func(t *testing.T) {
			k := newMirrored(t)
			bad, good := k.mirror(how), k.mirror("good")
			if from := k.download(k.client(nil)); from != "source" {
				t.Errorf("from %q", from)
			}
			want := 1
			if how == "gone later" {
				want = 2
			}
			if n := len(bad.seen()); n != want {
				t.Errorf("asked %d times", n)
			}
			if r := good.ranges(); len(r) == 0 || !strings.HasPrefix(r[0], fmt.Sprintf("bytes=%d-", starts[how])) {
				t.Errorf("the next one was asked for %q", r)
			}
			if _, whole := k.asked(); whole != 0 {
				t.Error("the server was asked for the file")
			}
		})
	}
}

// L-19.7-3, L-19.7-11
func TestSourcesTheServerIsTheLast(t *testing.T) {
	for _, how := range []string{"lies", "404", "cut", "403"} {
		t.Run(how, func(t *testing.T) {
			k := newMirrored(t)
			bad := []*misbehaving{k.mirror(how), k.mirror(how)}
			if from := k.download(k.client(nil)); from != "server" {
				t.Errorf("from %q", from)
			}
			for _, m := range bad {
				if n := len(m.seen()); n < 1 || n > 2 {
					t.Errorf("asked %d times", n)
				}
			}
		})
	}
}

// L-19.7-10
func TestSourcesALiarIsLeftForAnHour(t *testing.T) {
	k := newMirrored(t)
	liar, gone, good := k.mirror("lies"), k.mirror("404"), k.mirror("good")
	now := time.Unix(1_800_000_000, 0)
	memory := &client.MirrorMemory{}
	memory.SetClockForTest(func() time.Time { return now })
	k.download(k.client(memory))
	k.download(k.client(memory))
	if len(liar.seen()) != 1 || len(gone.seen()) != 2 || len(good.seen()) != 6 {
		t.Errorf("asked %d, %d, %d times", len(liar.seen()), len(gone.seen()), len(good.seen()))
	}
	now = now.Add(time.Hour + time.Second)
	k.download(k.client(memory))
	if len(liar.seen()) != 2 {
		t.Errorf("after an hour: %d", len(liar.seen()))
	}
}

// L-19.7-12
func TestSourcesA403AsksForAnotherGrantOnce(t *testing.T) {
	k := newMirrored(t)
	mirror := k.mirror("forbidden once")
	k.download(k.client(nil))
	if grants, _ := k.asked(); grants != 2 || len(mirror.seen()) != 4 || mirror.ranges()[1] != "bytes=0-262143" {
		t.Errorf("%d grants, %q", grants, mirror.ranges())
	}
}

// L-19.7-12: the sources of the new answer are those followed.
func TestSourcesAGrantAboutToExpireIsRenewed(t *testing.T) {
	k := newMirrored(t)
	first := k.mirror("good")
	var second *misbehaving
	c := k.client(nil)
	path := filepath.Join(t.TempDir(), "got.nsp")
	_, err := c.DownloadVia(context.Background(), k.app, path, client.Sources{}, func(done, _ int64) {
		if done == 4*piece {
			k.mu.Lock()
			k.named = nil
			k.mu.Unlock()
			second = k.mirror("good")
			c.ShiftClockForTest(290 * time.Second) // of the 300 the grant lives
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if grants, _ := k.asked(); grants != 2 || len(first.seen()) != 1 || len(second.seen()) != 2 {
		t.Errorf("%d grants, asked %d and %d times", grants, len(first.seen()), len(second.seen()))
	}
}

// L-19.7-11
func TestSourcesOneThatStallsOrDripsIsLeft(t *testing.T) {
	for how, start := range map[string]int{"stalls": 2 * piece, "drips": 0} {
		t.Run(how, func(t *testing.T) {
			k := newMirrored(t)
			k.mirror(how)
			good := k.mirror("good")
			c := k.client(nil)
			c.HurryForTest(4*piece, piece, 100_000_000, 300*time.Millisecond)
			began := time.Now()
			k.download(c)
			if took := time.Since(began); took > 5*time.Second {
				t.Errorf("left after %s", took)
			}
			if r := good.ranges(); !strings.HasPrefix(r[0], fmt.Sprintf("bytes=%d-", start)) {
				t.Errorf("%q", r)
			}
		})
	}
}

// L-19.7-20
func TestSourcesAreMeasuredWithBytesNeededAnyway(t *testing.T) {
	k := newMirrored(t)
	mirrors := []*misbehaving{k.mirror("good"), k.mirror("good"), k.mirror("good"), k.mirror("good")}
	memory := &client.MirrorMemory{}
	c := k.client(memory)
	c.HurryForTest(4*piece, piece, piece, 10*time.Second)
	k.download(c)
	total, before := 0, 0
	for i, m := range mirrors {
		r := m.ranges()
		if i < 3 && (len(r) == 0 || r[0] != fmt.Sprintf("bytes=%d-%d", i*piece, (i+1)*piece-1)) || i == 3 && len(r) > 0 {
			t.Errorf("mirror %d: %q", i, r)
		}
		for _, v := range r {
			var a, b int
			fmt.Sscanf(v, "bytes=%d-%d", &a, &b)
			total += b - a + 1
		}
		before += len(r)
	}
	if total != len(sourced) {
		t.Errorf("%d bytes read of %d", total, len(sourced))
	}
	k.download(c)
	after := 0
	for _, m := range mirrors {
		after += len(m.seen())
	}
	if after-before != 3 { // no measure again
		t.Errorf("%d requests for the second file", after-before)
	}
}

// L-19.7-9
func TestSourcesAFileWithoutAnIndexIsCheckedAtItsEnd(t *testing.T) {
	k := newMirrored(t)
	k.app.Chunks = nil
	liar, good := k.mirror("lies late"), k.mirror("good")
	memory := &client.MirrorMemory{}
	k.download(k.client(memory))
	if len(liar.seen()) != 3 || !strings.HasPrefix(good.ranges()[0], "bytes=0-") {
		t.Errorf("%q, then %q", liar.ranges(), good.ranges())
	}
	good.become("cut") // the two gave some of it: the server, then, and none is called a liar
	k.download(k.client(nil))
}

func TestSourcesWhatWasCheckedIsNotReadAgain(t *testing.T) {
	k := newMirrored(t)
	good := k.mirror("good")
	path := filepath.Join(t.TempDir(), "got.nsp")
	if err := os.WriteFile(path+".part", sourced[:5*piece+99], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.client(nil).DownloadVia(context.Background(), k.app, path, client.Sources{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) || !strings.HasPrefix(good.ranges()[0], fmt.Sprintf("bytes=%d-", 5*piece)) {
		t.Errorf("%q", good.ranges())
	}
}

// What an interrupted call left without an index is taken, and read again when it was not the file's.
func TestSourcesWhatIsLeftWithoutAnIndexIsTaken(t *testing.T) {
	k := newMirrored(t)
	k.app.Chunks = nil
	good := k.mirror("good")
	changed := bytes.Clone(sourced[:3*piece])
	changed[0] ^= 1
	for name, c := range map[string]struct {
		left   []byte
		starts []int
	}{
		"the file's":     {sourced[:piece+99], []int{piece + 99}},
		"another file's": {changed, []int{3 * piece, 0}},
		"too long":       {slices.Concat(sourced, sourced), []int{0}},
	} {
		t.Run(name, func(t *testing.T) {
			asked := len(good.seen())
			path := filepath.Join(t.TempDir(), "got.nsp")
			if err := os.WriteFile(path+".part", c.left, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := k.client(nil).DownloadVia(t.Context(), k.app, path, client.Sources{}, nil); err != nil {
				t.Fatal(err)
			}
			ranges := good.ranges()[asked:]
			if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) || !strings.HasPrefix(ranges[0], fmt.Sprintf("bytes=%d-", c.starts[0])) {
				t.Errorf("%q", ranges)
			}
			again := slices.ContainsFunc(ranges, func(r string) bool { return strings.HasPrefix(r, "bytes=0-") })
			if _, whole := k.asked(); whole != 0 || again != slices.Contains(c.starts, 0) {
				t.Errorf("%q, the server %d times", ranges, whole)
			}
		})
	}
}

// L-4.4-18: a maintenance of the server leaves its mirrors, and what they gave.
func TestSourcesGoOnInAMaintenance(t *testing.T) {
	k := newMirrored(t)
	good := k.mirror("good")
	c := k.client(nil)
	plan := server.PlannedMaintenance{Open: []string{"peers"}}
	if _, err := k.m.Plan(plan); err != nil {
		t.Fatal(err)
	}
	from := k.download(c) // without the index, which is closed
	if _, whole := k.asked(); from != "source" || whole != 0 || len(good.seen()) < 2 {
		t.Errorf("from %s, the server %d times, %q", from, whole, good.ranges())
	}
	k.mu.Lock()
	k.named = nil
	k.mu.Unlock()
	k.mirror("gone later")
	path := filepath.Join(t.TempDir(), "got.nsp")
	c = k.client(nil)
	if _, err := c.DownloadVia(t.Context(), k.app, path, client.Sources{}, nil); !errors.Is(err, lantern.ErrInMaintenance) {
		t.Fatal(err)
	}
	if part, _ := os.ReadFile(path + ".part"); len(part) == 0 || !bytes.HasPrefix(sourced, part) {
		t.Errorf("%d bytes kept", len(part))
	}
	k.m.Stop()
	if _, err := c.Handshake(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DownloadVia(t.Context(), k.app, path, client.Sources{}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) {
		t.Error("the file is not the server's")
	}
}

// Every source and the server failed: the server's answer, and the checked part kept for the next call.
func TestSourcesTheServerSaysTheLastWord(t *testing.T) {
	k := newMirrored(t)
	cut := k.mirror("cut")
	k.gone = true
	path := filepath.Join(t.TempDir(), "got.nsp")
	_, err := k.client(nil).DownloadVia(context.Background(), k.app, path, client.Sources{}, nil)
	if !errors.Is(err, lantern.ErrNotFound) {
		t.Fatal(err)
	}
	if part, _ := os.ReadFile(path + ".part"); !bytes.Equal(part, sourced[:2*piece]) || len(cut.seen()) != 1 || exists(path) {
		t.Errorf("%d bytes kept, %d requests", len(part), len(cut.seen()))
	}
}

func TestSourcesCanBeLeftOut(t *testing.T) {
	k := newMirrored(t)
	mirror := k.mirror("good")
	path := filepath.Join(t.TempDir(), "got.nsp")
	from, err := k.client(nil).DownloadVia(context.Background(), k.app, path, client.Sources{SkipNamed: true}, nil)
	if grants, _ := k.asked(); err != nil || from != "server" || grants != 0 || len(mirror.seen()) != 0 {
		t.Errorf("%q %v, %d grants", from, err, grants)
	}
}

// L-19.7-6, L-19.7-18
func TestSourcesTheSPKIStandsInForTheCAStore(t *testing.T) {
	probe := httptest.NewTLSServer(http.NotFoundHandler())
	pin := lantern.SHA256Hex(probe.Certificate().RawSubjectPublicKeyInfo)
	probe.Close()
	k := newMirrored(t)
	other := strings.Repeat("4a", 32)
	unvouched := k.mirrorOver("good", sourced, &tls.Config{}, nil)
	impostor := k.mirrorOver("good", sourced, &tls.Config{}, &other)
	right := k.mirrorOver("good", sourced, &tls.Config{}, &pin)
	k.download(k.client(nil))
	if len(unvouched.seen()) != 0 || len(impostor.seen()) != 0 || len(right.seen()) != 3 {
		t.Errorf("asked %d, %d, %d times", len(unvouched.seen()), len(impostor.seen()), len(right.seen()))
	}
}

// L-22.5-1, L-22.5-2, L-22.5-4
func TestReadCheckedGivesCheckedChunks(t *testing.T) {
	k := newMirrored(t)
	k.mirror("lies late")
	k.mirror("cut")
	c := k.client(nil)
	var got []byte
	n := 0
	for chunk, err := range c.ReadChecked(context.Background(), k.app, client.Sources{}) {
		if err != nil {
			t.Fatal(err)
		}
		if n++; n <= 10 && len(chunk) != piece {
			t.Errorf("chunk %d: %d bytes", n, len(chunk))
		}
		got = append(got, chunk...)
	}
	if n != 11 || !bytes.Equal(got, sourced) {
		t.Errorf("%d chunks", n)
	}
	for range c.ReadChecked(context.Background(), k.app, client.Sources{}) {
		break // a caller may stop
	}
	k.app.Chunks = nil
	for chunk, err := range c.ReadChecked(context.Background(), k.app, client.Sources{}) {
		if chunk != nil || !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("without an index: %v", err)
		}
	}
}

// L-22.5-3
func TestReadCheckedFindsAWrongIndexAtTheEnd(t *testing.T) {
	k := newMirrored(t)
	other := bytes.Clone(sourced)
	other[len(other)-1] ^= 1
	_, raw, err := lantern.BuildFixedIndex(bytes.NewReader(other), piece)
	if err != nil {
		t.Fatal(err)
	}
	k.index = bytes.Replace(raw, []byte(lantern.SHA256Hex(other)), []byte(k.app.SHA256), 1)
	ref := lantern.ChunksRefFor(k.app.Chunks.URL, k.index)
	k.app.Chunks = &ref
	k.mirrorOver("good", other, nil, nil)
	c := k.client(nil)
	size, last := 0, error(nil)
	for chunk, err := range c.ReadChecked(context.Background(), k.app, client.Sources{}) {
		size, last = size+len(chunk), err
	}
	if size != len(other) || !errors.Is(last, lantern.ErrIntegrity) {
		t.Errorf("%d bytes, then %v", size, last)
	}
	if from := k.download(c); from != "server" { // the whole file, read from the server
		t.Errorf("from %q", from)
	}
}

// L-22.3-3: an update reads what it lacks from the mirrors too, and goes on from the last chunk checked.
func TestDownloadWithSeedsReadsFromTheSources(t *testing.T) {
	k := newMirrored(t)
	cut, good := k.mirror("cut"), k.mirror("good")
	older := bytes.Clone(sourced)
	for _, at := range []int{4, 5, 6, 7} {
		older[at*piece] ^= 1
	}
	path := filepath.Join(t.TempDir(), "got.nsp")
	report, err := k.client(nil).DownloadWithSeedsVia(context.Background(), k.app, path, [][]byte{older}, client.Sources{}, nil)
	if err != nil || report == nil || report.Read != 4*piece {
		t.Fatalf("%+v %v", report, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) {
		t.Error("the file is not the server's")
	}
	if want := fmt.Sprintf("bytes=%d-%d", 6*piece, 8*piece-1); len(cut.seen()) != 1 || !slices.Equal(good.ranges(), []string{want}) {
		t.Errorf("%q, then %q", cut.ranges(), good.ranges())
	}
}

func TestDownloadPackageViaTheSources(t *testing.T) {
	k := newMirrored(t)
	mirror := k.mirror("good")
	c := k.client(nil)
	entry := &lantern.Homebrew{Platform: "switch", ID: "org.example.paperlamp"}
	nro := "/switch/org.example.paperlamp/org.example.paperlamp.nro"
	pkg := lantern.Package{File: k.app.File, Size: k.app.Size, SHA256: k.app.SHA256, Chunks: k.app.Chunks, Format: "nro", Path: &nro,
		ManifestSHA256: lantern.ManifestSHA256([]lantern.ManifestEntry{{Path: nro, Size: k.app.Size, SHA256: k.app.SHA256}})}
	path := filepath.Join(t.TempDir(), "lamp.nro")
	_, from, err := c.DownloadPackageVia(context.Background(), entry, pkg, path, client.Sources{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if from != "source" || len(mirror.seen()) != 3 {
		t.Errorf("%q, %d requests", from, len(mirror.seen()))
	}
}
