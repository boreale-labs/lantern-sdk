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
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// What slows a file (SPEC.md § 6.7), and the waits a 429 or a 503 asks for (Annex B.2).

// ears is what an application heard, and how long it waited: no time passes.
type ears struct {
	heard  []client.Heard
	waited time.Duration
}

func (e *ears) hear(h client.Heard) { e.heard = append(e.heard, h) }

func (e *ears) sleep(ctx context.Context, d time.Duration) error {
	if ctx.Err() == nil {
		e.waited += d
	}
	return ctx.Err()
}

type said struct {
	status  int
	seconds int // of Retry-After, none below 0
	pace    string
}

var servedNow = said{status: 200, seconds: -1}

// answering is a server that gives its answers one after the other for the file, then a client of it.
func answering(t *testing.T, opts client.Options, e *ears, answers ...said) (*client.Client, *lantern.App) {
	t.Helper()
	data := sourced[:4096]
	digest, err := lantern.FormatDigest(lantern.NewSha256(data).Hex())
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(asked.Add(1))
		if n > len(answers) {
			t.Errorf("asked %d times", n)
			n = len(answers)
		}
		a := answers[n-1]
		if a.seconds >= 0 {
			w.Header().Set("Retry-After", strconv.Itoa(a.seconds))
		}
		if a.pace != "" {
			w.Header().Set("Lantern-Pace", a.pace)
		}
		w.Header().Set("Repr-Digest", digest)
		w.WriteHeader(a.status)
		if a.status == 200 {
			w.Write(data)
		}
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		if n := int(asked.Load()); n != len(answers) && !t.Failed() {
			t.Errorf("asked %d times, not %d", n, len(answers))
		}
	})
	opts.OnPace = e.hear
	c, err := client.New(ts.URL, opts)
	if err != nil {
		t.Fatal(err)
	}
	c.SleepForTest(e.sleep)
	return c, &lantern.App{File: "/f", Size: int64(len(data)), SHA256: lantern.NewSha256(data).Hex()}
}

func fetch(t *testing.T, opts client.Options, answers ...said) (*ears, error) {
	t.Helper()
	e := &ears{}
	c, app := answering(t, opts, e, answers...)
	path := filepath.Join(t.TempDir(), "f")
	err := c.Download(context.Background(), app, path, nil)
	if exists(path) != (err == nil) {
		t.Errorf("%v, and the file is there: %v", err, exists(path))
	}
	return e, err
}

// Annex B.2: not a failure, however many times; never sooner than Retry-After.
func TestAServerThatSaysLaterIsWaitedFor(t *testing.T) {
	for _, status := range []int{429, 503} {
		a := said{status: status, seconds: 7}
		if e, err := fetch(t, client.Options{}, a, a, a, a, a, servedNow); err != nil || e.waited < 35*time.Second {
			t.Errorf("%d: %v after %s", status, err, e.waited)
		}
	}
	// without a time, it backs off
	a := said{status: 429, seconds: -1}
	if e, err := fetch(t, client.Options{}, a, a, servedNow); err != nil || e.waited < 3*time.Second || e.waited > 4*time.Second {
		t.Errorf("%v after %s", err, e.waited)
	}
	if e, err := fetch(t, client.Options{}, said{status: 503, seconds: -1}); !errors.Is(err, lantern.ErrUnavailable) || e.waited != 0 {
		t.Errorf("%v after %s", err, e.waited)
	}
}

func TestAWaitTooLongIsTheAppsToDecide(t *testing.T) {
	var p *lantern.ProblemError
	e, err := fetch(t, client.Options{}, said{429, 7200, "busy"})
	if !errors.As(err, &p) || p.RetryAfter != 7200 || p.Pace == nil || p.Pace.Word != "busy" || e.waited != 0 {
		t.Errorf("%v after %s: %+v", err, e.waited, p)
	}
	a := said{status: 429, seconds: 250}
	if e, err = fetch(t, client.Options{}, a, a, a); !errors.Is(err, lantern.ErrSlowDown) || e.waited != 500*time.Second {
		t.Errorf("%v after %s", err, e.waited)
	}
	if e, err = fetch(t, client.Options{LongestWait: -1}, said{status: 429, seconds: 1}); !errors.Is(err, lantern.ErrSlowDown) || e.waited != 0 {
		t.Errorf("%v after %s", err, e.waited)
	}
}

// L-6.7-8: each answer says it again, and one without the header says that nothing slows it.
func TestAnAppHearsWhatSlowsAFile(t *testing.T) {
	e, err := fetch(t, client.Options{}, said{429, 2, "limited;on=account;for=60"}, servedNow)
	if err != nil || len(e.heard) != 3 {
		t.Fatalf("%v, %+v", err, e.heard)
	}
	for i, left := range []time.Duration{2 * time.Second, time.Second} { // told as it goes, so that a screen counts down
		h := e.heard[i]
		if h.Source != "server" || h.Pace == nil || *h.Pace != (lantern.Pace{Word: "limited", On: "account", EndsIn: 60}) || h.Wait != left {
			t.Errorf("%+v", h)
		}
	}
	if last := e.heard[2]; last != (client.Heard{SHA256: last.SHA256, Source: "server"}) || last.SHA256 == "" {
		t.Errorf("%+v", last)
	}
}

func TestAContextStopsAWait(t *testing.T) {
	c, app := answering(t, client.Options{}, &ears{}, said{status: 429, seconds: 60})
	ctx, cancel := context.WithCancel(context.Background())
	c.SleepForTest(func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() })
	if err := c.Download(ctx, app, filepath.Join(t.TempDir(), "f"), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	// and the clock it uses otherwise
	c, app = answering(t, client.Options{}, &ears{}, said{status: 429, seconds: 60})
	c.SleepForTest(client.RealSleepForTest)
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := c.Download(ctx, app, filepath.Join(t.TempDir(), "f"), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
}

// saysLater has the server ask to come back 2 seconds later, times times, then serve from a slower place.
func (k *mirrored) saysLater(times int) {
	asked := 0
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pacer = func(context.Context, server.PaceQuery) (*lantern.Pace, error) {
		if asked++; asked > times {
			return &lantern.Pace{Word: lantern.PaceCold}, nil
		}
		p := server.NewProblem(429, "slow_down", "Later.")
		p.Header = http.Header{"Retry-After": {"2"}, "Lantern-Pace": {"busy"}}
		return nil, p
	}
}

func (k *mirrored) clientHeard(e *ears, opts client.Options) *client.Client {
	k.t.Helper()
	opts.Platform, opts.OnPace = "switch", e.hear
	c, err := client.New(k.url, opts)
	if err != nil {
		k.t.Fatal(err)
	}
	if _, err := c.Handshake(context.Background()); err != nil {
		k.t.Fatal(err)
	}
	c.HurryForTest(4*piece, piece, 100_000_000, 10*time.Second)
	c.SleepForTest(e.sleep)
	return c
}

// L-6.7-8, Annex B.2: from the last chunk checked, its pace told meanwhile.
func TestSourcesTheServerIsWaitedFor(t *testing.T) {
	for _, hows := range [][]string{{"404", "cut"}, nil} {
		k, e := newMirrored(t), &ears{}
		for _, how := range hows {
			k.mirror(how)
		}
		k.saysLater(3)
		if from := k.download(k.clientHeard(e, client.Options{})); from != "server" {
			t.Errorf("from %q", from)
		}
		if _, whole := k.asked(); whole != 4 || e.waited < 5*time.Second {
			t.Errorf("asked %d times, waited %s", whole, e.waited)
		}
		waits := 0
		for _, h := range e.heard {
			if h.Wait > 0 {
				waits++
				if h.Source != "server" || h.Pace == nil || h.Pace.Word != "busy" {
					t.Errorf("%+v", h)
				}
			}
		}
		if last := e.heard[len(e.heard)-1]; waits < 6 || last.Source != "server" || last.Pace == nil || last.Pace.Word != "cold" || last.Wait != 0 {
			t.Errorf("%d waits, then %+v", waits, last)
		}
	}
}

// What was checked stays, for the next call.
func TestSourcesAServerThatSaysLaterForTooLong(t *testing.T) {
	k, e := newMirrored(t), &ears{}
	k.mirror("cut")
	k.saysLater(1)
	path := filepath.Join(t.TempDir(), "f")
	_, err := k.clientHeard(e, client.Options{LongestWait: -1}).DownloadVia(context.Background(), k.app, path, client.Sources{}, nil)
	var p *lantern.ProblemError
	if !errors.As(err, &p) || p.RetryAfter != 2 || p.Pace == nil || e.waited != 0 {
		t.Errorf("%v after %s", err, e.waited)
	}
	if got, _ := os.ReadFile(path + ".part"); !bytes.Equal(got, sourced[:2*piece]) {
		t.Errorf("%d bytes are kept", len(got))
	}
}

// Annex B.2: passed by for the time it says, the server serving meanwhile a range at a time, then asked again.
func TestSourcesAMirrorThatSaysLaterIsAskedAgain(t *testing.T) {
	k, e := newMirrored(t), &ears{}
	mirror := k.mirror("later once")
	now, memory := time.Unix(1_800_000_000, 0), &client.MirrorMemory{}
	memory.SetClockForTest(func() time.Time { return now })
	c := k.clientHeard(e, client.Options{MirrorMemory: memory})
	from, err := c.DownloadVia(context.Background(), k.app, filepath.Join(t.TempDir(), "f"), client.Sources{}, func(done, _ int64) {
		if done == 4*piece {
			now = now.Add(6 * time.Second)
		}
	})
	if err != nil || from != "source" || e.waited != 0 {
		t.Errorf("%q %v after %s", from, err, e.waited)
	}
	if _, whole := k.asked(); whole != 1 {
		t.Errorf("the server was asked %d times", whole)
	}
	if want := []string{"bytes=0-262143", "bytes=262144-524287", "bytes=524288-655482"}; !slices.Equal(mirror.ranges(), want) {
		t.Errorf("%q", mirror.ranges())
	}
}

// L-6.7-6: a mirror knows no account.
func TestSourcesAMirrorSaysItsOwnPace(t *testing.T) {
	k, e := newMirrored(t), &ears{}
	k.mirror("good").pace = "limited;on=account;for=60"
	k.download(k.clientHeard(e, client.Options{}))
	if len(e.heard) != 3 {
		t.Fatalf("%+v", e.heard)
	}
	for _, h := range e.heard {
		if h.Source != "source" || h.SHA256 != k.app.SHA256 || h.Pace == nil || *h.Pace != (lantern.Pace{Word: "limited", EndsIn: 60}) || h.Wait != 0 {
			t.Errorf("%+v", h)
		}
	}
}

// Annex B.2: nobody asks for the whole of a file whose part is refused for now.
func TestAnUpdateWaitsAsADownloadDoes(t *testing.T) {
	k := newMirrored(t)
	old := bytes.Clone(sourced)
	for _, chunk := range []int{2, 3, 7} {
		old[chunk*piece] ^= 1
	}
	path := filepath.Join(t.TempDir(), "f")
	k.saysLater(1)
	e := &ears{}
	_, err := k.clientHeard(e, client.Options{LongestWait: -1}).DownloadWithSeeds(context.Background(), k.app, path, [][]byte{old}, nil)
	if _, whole := k.asked(); !errors.Is(err, lantern.ErrSlowDown) || whole != 1 || exists(path+".part") {
		t.Errorf("%v, asked %d times", err, whole)
	}
	k.saysLater(1)
	report, err := k.clientHeard(e, client.Options{}).DownloadWithSeeds(context.Background(), k.app, path, [][]byte{old}, nil)
	if err != nil || report == nil || report.Read != 3*piece || e.waited < time.Second || e.waited > 2*time.Second { // the real clock runs meanwhile
		t.Fatalf("%v, %+v after %s", err, report, e.waited)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, sourced) {
		t.Error("the file is not the server's")
	}
}
