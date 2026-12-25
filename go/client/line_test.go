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

// A client whose file waits (SPEC.md § 25.5): it waits however long, one asks for all, and the file begins by itself.

func inLine(*lantern.QueuePlace) bool { return true }

// busyBench is a bench whose server has one turn, which somebody else holds.
func busyBench(t *testing.T, opts client.Options, library ...server.MemoryOption) *bench {
	t.Helper()
	b := newBenchOf(t, opts, true, library...)
	b.line.Hold()
	return b
}

type getter struct {
	name string
	get  func(c *client.Client, ctx context.Context, app *lantern.App, path string) error
}

var getters = []getter{
	{"Download", func(c *client.Client, ctx context.Context, app *lantern.App, path string) error {
		return c.Download(ctx, app, path, nil)
	}},
	{"DownloadVia", func(c *client.Client, ctx context.Context, app *lantern.App, path string) error {
		_, err := c.DownloadVia(ctx, app, path, client.Sources{}, nil)
		return err
	}},
}

// begun is a path where the first bytes of the file are already.
func begun(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "game.nsp")
	if err := os.WriteFile(path+".part", sourced[:100_000], 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// L-25.5-1, L-25.5-2, L-25.5-4
func TestQueueItWaitsAndGoesOnByItself(t *testing.T) {
	for _, way := range getters {
		t.Run(way.name, func(t *testing.T) {
			var told []*lantern.QueuePlace
			var heard int
			b := busyBench(t, client.Options{LongestWait: 10 * time.Second, OnPace: func(h client.Heard) {
				if h.Wait > 0 {
					heard++
				}
			}, OnQueue: func(p *lantern.QueuePlace) bool { told = append(told, p); return true }})
			app := b.app()
			var looked []time.Time
			b.before = func(path string) {
				if path == "/queue" {
					looked = append(looked, b.now())
				}
			}
			path := begun(t)
			b.ok(way.get(b.c, context.Background(), app, path))
			b.got(path, sourced)
			if waited := b.waited(); waited < 20*time.Minute || heard < 1200 {
				t.Errorf("waited %s, heard %d times", waited, heard)
			}
			if len(told) < 2 || slices.ContainsFunc(told, func(p *lantern.QueuePlace) bool { return p.State != "waiting" || *p.Position != 1 || *p.Priority }) {
				t.Errorf("%v", told)
			}
			if len(b.ranges) != 2 || !strings.HasPrefix(b.ranges[1], "bytes=100000-") {
				t.Errorf("%v", b.ranges)
			}
			for i := 1; i < len(looked); i++ {
				if looked[i].Sub(looked[i-1]) < 10*time.Second {
					t.Fatalf("asked again after %s", looked[i].Sub(looked[i-1]))
				}
			}
			if b.c.Place() != nil {
				t.Errorf("%+v", b.c.Place())
			}
		})
	}
}

// L-25.5-6
func TestQueueOneThatIsGivenUpGivesItsPlaceBack(t *testing.T) {
	for _, way := range getters {
		t.Run(way.name, func(t *testing.T) {
			b := busyBench(t, client.Options{OnQueue: func(*lantern.QueuePlace) bool { return false }})
			path := begun(t)
			err := way.get(b.c, context.Background(), b.app(), path)
			var said *lantern.ProblemError
			if !errors.As(err, &said) || !errors.Is(err, lantern.ErrQueued) || errors.Is(err, lantern.ErrUnavailable) || *said.Queue.Position != 1 {
				t.Fatal(err)
			}
			if asked := b.paths(); asked[len(asked)-1] != "/queue" || b.line.Places() != 0 {
				t.Errorf("%v, %d places", asked, b.line.Places())
			}
			b.got(path+".part", sourced[:100_000])
		})
	}
}

func TestQueueAWaitThatIsCancelled(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine})
	ctx, cancel := context.WithCancel(context.Background())
	app := b.app()
	b.onSleep = cancel
	path := begun(t)
	if err := b.c.Download(ctx, app, path, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	b.got(path+".part", sourced[:100_000])
	b.ok(b.c.LeaveQueue(context.Background()))
	if b.line.Places() != 0 || b.c.Place() != nil {
		t.Error("it keeps its place")
	}
}

func TestQueueWithoutOnQueueTheServerSendsTheBytes(t *testing.T) {
	b := busyBench(t, client.Options{})
	path := filepath.Join(t.TempDir(), "game.nsp")
	b.ok(b.c.Download(context.Background(), b.app(), path, nil))
	b.got(path, sourced)
	if b.waited() != 0 || !slices.Equal(b.said, []string{""}) || b.line.Asked()[0].File.CanWait {
		t.Errorf("%s, %q", b.waited(), b.said)
	}
}

// OpenFile asks once, and does not say that it can wait.
func TestQueueAFileOpenedDoesNotWait(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine})
	f, err := b.c.OpenFile(context.Background(), b.app(), 0, nil)
	b.ok(err)
	b.ok(f.Close())
	if !slices.Equal(b.said, []string{""}) {
		t.Errorf("%q", b.said)
	}
}

func TestQueueAFileReadByChunksAndADeltaWait(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine}, server.WithFixedChunks(piece))
	app := b.app()
	var all bytes.Buffer
	for chunk, err := range b.c.ReadChecked(context.Background(), app, client.Sources{}) {
		b.ok(err)
		all.Write(chunk)
	}
	if !bytes.Equal(all.Bytes(), sourced) || b.waited() < 20*time.Minute {
		t.Errorf("%d bytes, waited %s", all.Len(), b.waited())
	}

	b = busyBench(t, client.Options{OnQueue: inLine}, server.WithFixedChunks(piece))
	path := filepath.Join(t.TempDir(), "game.nsp")
	report, err := b.c.DownloadWithSeeds(context.Background(), b.app(), path, [][]byte{older()}, nil)
	b.ok(err)
	b.got(path, sourced)
	if report == nil || b.waited() < 20*time.Minute {
		t.Errorf("%+v, waited %s", report, b.waited())
	}
}

func TestQueueADeltaThatIsGivenUpIsNotReadWhole(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: func(*lantern.QueuePlace) bool { return false }}, server.WithFixedChunks(piece))
	path := filepath.Join(t.TempDir(), "game.nsp")
	if _, err := b.c.DownloadWithSeeds(context.Background(), b.app(), path, [][]byte{older()}, nil); !errors.Is(err, lantern.ErrQueued) {
		t.Fatal(err)
	}
	if n := b.count("/files/"); n != 1 {
		t.Errorf("asked %d times for the file", n)
	}
	if _, err := os.Stat(path + ".part"); err != nil {
		t.Error(err)
	}
}

// The event ends the wait: the file is asked for at once, and nothing before it. L-25.5-2
func TestQueueTheEventEndsTheWait(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine}, server.WithJournal(0))
	app := b.app()
	start, err := b.c.Changes(context.Background(), "", "")
	b.ok(err)
	slept := 0
	b.onSleep = func() {
		if slept++; slept == 3 {
			b.line.Free()
			_, err := b.c.PollEvents(context.Background(), start.Since, 0)
			b.ok(err)
		}
	}
	b.ok(b.c.Download(context.Background(), app, filepath.Join(t.TempDir(), "game.nsp"), nil))
	if slept != 3 || b.count("/files/") != 2 || b.count("/queue") != 0 {
		t.Errorf("slept %d times: %v", slept, b.paths())
	}
}

// One asks for all. L-25.5-3
func TestQueueOneAsksForAll(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine})
	app, began := b.app(), b.now()
	var wg sync.WaitGroup
	for range 6 {
		path := filepath.Join(t.TempDir(), "game.nsp")
		wg.Go(func() {
			if err := b.c.Download(context.Background(), app, path, nil); err != nil {
				t.Error(err)
			} else if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) {
				t.Error("other bytes")
			}
		})
	}
	wg.Wait()
	if n, most := b.count("/queue"), int(b.now().Sub(began)/(10*time.Second))+1; n > most {
		t.Errorf("asked %d times in %s", n, b.now().Sub(began))
	}
	if n := b.count("/files/"); n > 12 { // each may have been on its way when the first was told; none twice since
		t.Errorf("asked %d times for the file", n)
	}
}

// L-25.5-8
func TestQueueAPassIsUsedWhenTheAppAsks(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine})
	ctx := context.Background()
	take := func(token string) {
		r, _ := http.NewRequest(http.MethodGet, b.url+demo.Base+"/v1"+strings.TrimPrefix(b.app().File, demo.Base+"/v1"), nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set(lantern.QueueHeader, lantern.QueueCanWait)
		resp, err := http.DefaultClient.Do(r)
		b.ok(err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatal(resp.Status)
		}
	}
	take(ownerToken)
	if _, err := b.c.UseQueuePass(ctx); !errors.Is(err, lantern.ErrConflict) {
		t.Fatal(err)
	}
	if place, err := b.c.QueuePlace(ctx); err != nil || place.State != lantern.QueueFull {
		t.Fatal(place, err)
	}
	take(readerToken)
	place, err := b.c.UseQueuePass(ctx)
	b.ok(err)
	if !*place.Priority || *place.Position != 1 || *place.Passes != 1 || b.c.Place() != place {
		t.Errorf("%+v", place)
	}
	b.ok(b.c.LeaveQueue(ctx))
	if place, err := b.c.QueuePlace(ctx); err != nil || *place.Position != 2 {
		t.Fatal(place, err)
	}
}

// A server that is off, or in maintenance, meanwhile is waited for too.
func TestQueueAServerThatIsOffMeanwhile(t *testing.T) {
	b := busyBench(t, client.Options{OnQueue: inLine, OnMaintenance: wait})
	app := b.app()
	planned := false
	b.before = func(string) {
		switch waited := b.waited(); {
		case waited > 100*time.Second && waited < 400*time.Second:
			panic(http.ErrAbortHandler)
		case waited > 500*time.Second && !planned:
			planned = true
			b.plan(server.PlannedMaintenance{End: b.now().Add(10 * time.Minute)})
		}
	}
	path := filepath.Join(t.TempDir(), "game.nsp")
	b.ok(b.c.Download(context.Background(), app, path, nil))
	b.got(path, sourced)
	if !planned || b.waited() < 1100*time.Second {
		t.Errorf("waited %s", b.waited())
	}
}

// A 503 without a place to read is a wait of its Retry-After. L-25.5-5
func TestQueueWithoutAPlaceToRead(t *testing.T) {
	b := busyBench(t, client.Options{})
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/files/") && b.waited() < 40*time.Second {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", "40")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"schema":1,"type":"about:blank","title":"Wait","status":503,"code":"queued","queue":"4th"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/queue") {
			b.s.SetQueue(nil)
		}
		b.s.ServeHTTP(w, r)
	}))
	defer front.Close()
	app := b.app()
	b.url = front.URL
	c := b.client(client.Options{Token: readerToken, OnQueue: inLine})
	b.ok(c.Download(context.Background(), app, filepath.Join(t.TempDir(), "game.nsp"), nil))
	if b.waited() != 40*time.Second {
		t.Errorf("waited %s", b.waited())
	}
}
