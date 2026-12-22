// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The system version an app asks of the device (SPEC.md § 6.1, L-6.1-8, L-6.1-9; vectors/min-system.json).

func TestMinSystemVectors(t *testing.T) {
	var v struct {
		Packing []struct {
			Value   int64   `json:"value"`
			Version *string `json:"version"`
		} `json:"packing"`
		Cases []struct {
			Name string `json:"name"`
			App  struct {
				MinSystem *struct {
					Version any `json:"version"`
					Exact   any `json:"exact"`
				} `json:"min_system"`
			} `json:"app"`
			Device   *string `json:"device"`
			Decision string  `json:"decision"`
			Says     string  `json:"says"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "min-system", &v)
	if len(v.Packing) == 0 || len(v.Cases) == 0 {
		t.Fatal("no vectors")
	}
	for _, p := range v.Packing {
		want := ""
		if p.Version != nil {
			want = *p.Version
		}
		if got := lantern.SystemVersionFromPacked(p.Value); got != want {
			t.Errorf("SystemVersionFromPacked(%d) = %q, want %q", p.Value, got, want)
		}
	}
	for _, c := range v.Cases {
		device := ""
		if c.Device != nil {
			device = *c.Device
		}
		// the model refuses a min_system that is not of its form; a client that read one anyway says nothing
		var want *lantern.MinSystem
		if m := c.App.MinSystem; m != nil {
			version, okV := m.Version.(string)
			exact, okE := m.Exact.(bool)
			if okV && okE {
				want = &lantern.MinSystem{Version: version, Exact: exact}
			}
		}
		got := lantern.CheckMinSystem(want, device)
		if string(got.Decision) != c.Decision || got.Says != c.Says {
			t.Errorf("%s: %+v, want %s %q", c.Name, got, c.Decision, c.Says)
		}
	}
}

// L-6.1-8, L-6.1-9
func TestDownloadSaysBeforeAnAppThatNeedsANewerSystem(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		system  string
		want    *lantern.MinSystem
		decide  func(*[]lantern.SystemCheck) client.SystemDecider
		refused bool
	}{
		"an exact version, nobody asked: refused": {"17.0.2", &lantern.MinSystem{Version: "18.1.0", Exact: true}, nil, true},
		"a floor, nobody asked: goes on":          {"17.0.2", &lantern.MinSystem{Version: "18.1.0"}, nil, false},
		"the device meets it":                     {"18.1.0", &lantern.MinSystem{Version: "18.1.0", Exact: true}, nil, false},
		"the device's system is unknown":          {"", &lantern.MinSystem{Version: "18.1.0", Exact: true}, nil, false},
		"not a dotted version: nothing to say":    {"17.0.2", &lantern.MinSystem{Version: "latest", Exact: true}, nil, false},
		"a floor, the user stops":                 {"17.0.2", &lantern.MinSystem{Version: "18.1.0"}, func(l *[]lantern.SystemCheck) client.SystemDecider { return deciderSaying(l, false) }, true},
		"an exact version, the user goes on":      {"17.0.2", &lantern.MinSystem{Version: "18.1.0", Exact: true}, func(l *[]lantern.SystemCheck) client.SystemDecider { return deciderSaying(l, true) }, false},
	} {
		var said []lantern.SystemCheck
		opts := client.Options{System: c.system}
		if c.decide != nil {
			opts.SystemDecide = c.decide(&said)
		}
		d, cl := newDepotWith(t, opts)
		d.file = bigFile()
		app := fileApp(d.file, "/api/lantern/v1/files/f_x")
		app.MinSystem = c.want
		path := filepath.Join(t.TempDir(), "g.nsp")
		err := cl.Download(ctx, app, path, nil)
		if c.refused {
			if !errors.Is(err, lantern.ErrSystemTooOld) {
				t.Errorf("%s: %v", name, err)
			}
			if len(d.seen) != 0 {
				t.Errorf("%s: %d requests before the refusal", name, len(d.seen))
			}
			if _, e := os.Stat(path); e == nil {
				t.Errorf("%s: a file was written", name)
			}
		} else if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if c.decide != nil && (len(said) != 1 || said[0].Says != "system 18.1.0 or later; this device has 17.0.2") {
			t.Errorf("%s: said %+v", name, said)
		}
	}
}

func deciderSaying(l *[]lantern.SystemCheck, goOn bool) client.SystemDecider {
	return func(_ context.Context, check lantern.SystemCheck, _ *lantern.App) bool {
		*l = append(*l, check)
		return goOn
	}
}

func TestDownloadViaAndWithSeedsCheckTheSystemOnceBeforeReadingAnything(t *testing.T) {
	ctx := context.Background()
	var said []lantern.SystemCheck
	d, cl := newDepotWith(t, client.Options{System: "17.0.2", SystemDecide: deciderSaying(&said, true)})
	d.file = bigFile()
	app := fileApp(d.file, "/api/lantern/v1/files/f_x")
	app.MinSystem = &lantern.MinSystem{Version: "18.1.0"}
	if _, err := cl.DownloadVia(ctx, app, filepath.Join(t.TempDir(), "a.nsp"), client.Sources{}, nil); err != nil || len(said) != 1 {
		t.Fatalf("DownloadVia: %v, said %d times", err, len(said))
	}
	said = nil
	if _, err := cl.DownloadWithSeeds(ctx, app, filepath.Join(t.TempDir(), "b.nsp"), [][]byte{d.file}, nil); err != nil || len(said) != 1 {
		t.Fatalf("DownloadWithSeeds: %v, said %d times", err, len(said))
	}
	strict, sc := newDepotWith(t, client.Options{System: "17.0.2"})
	strict.file = d.file
	app.MinSystem = &lantern.MinSystem{Version: "18.1.0", Exact: true}
	if _, err := sc.DownloadVia(ctx, app, filepath.Join(t.TempDir(), "c.nsp"), client.Sources{}, nil); !errors.Is(err, lantern.ErrSystemTooOld) {
		t.Fatalf("DownloadVia: %v", err)
	}
	if _, err := sc.DownloadWithSeeds(ctx, app, filepath.Join(t.TempDir(), "d.nsp"), [][]byte{d.file}, nil); !errors.Is(err, lantern.ErrSystemTooOld) {
		t.Fatalf("DownloadWithSeeds: %v", err)
	}
	if len(strict.seen) != 0 {
		t.Errorf("%d requests before the refusal", len(strict.seen))
	}
}

// A min_system that is not of its form is ignored, never a reason to reject the app (SPEC.md § 6.1,
// vectors/min-system.json): the app is read, says nothing, and keeps the field as it was.
func TestAMalformedMinSystemDoesNotRejectTheApp(t *testing.T) {
	for _, bad := range []string{
		`{"version":"18.1.0","exact":"yes"}`, `{"version":18,"exact":true}`, `{"exact":true}`, `"18.1.0"`, `[]`, `{"version":"latest","exact":true}`,
	} {
		doc := appJSON("a_f", bigFile(), "/api/lantern/v1/files/f_x")
		doc["min_system"] = json.RawMessage(bad)
		raw, _ := json.Marshal(doc)
		var app lantern.App
		if err := json.Unmarshal(raw, &app); err != nil {
			t.Errorf("%s: the app was rejected: %v", bad, err)
			continue
		}
		if got := lantern.CheckMinSystem(app.MinSystem, "17.0.2"); got.Decision != lantern.SystemOK {
			t.Errorf("%s: %+v, want nothing said", bad, got)
		}
		out, err := json.Marshal(app)
		if err != nil || !strings.Contains(string(out), `"min_system":`+bad) {
			t.Errorf("%s: written back as %s (%v)", bad, out, err)
		}
	}
}
