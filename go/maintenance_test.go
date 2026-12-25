// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The vectors of a server's maintenance (SPEC.md § 4.4). L-4.4-14, L-4.4-16
func TestMaintenanceVectors(t *testing.T) {
	var vectors struct {
		Now   time.Time `json:"now"`
		Cases []struct {
			Name        string          `json:"name"`
			Maintenance json.RawMessage `json:"maintenance"`
			Reads       *Maintenance    `json:"reads"`
		} `json:"cases"`
		Ask []struct {
			Name        string          `json:"name"`
			Maintenance json.RawMessage `json:"maintenance"`
			Family      string          `json:"family"`
			Waited      float64         `json:"waited"`
			May         bool            `json:"may"`
		} `json:"ask"`
	}
	testutil.Vectors(t, "maintenance", &vectors)
	read := func(raw json.RawMessage) *Maintenance {
		t.Helper()
		var hello map[string]json.RawMessage
		if err := json.Unmarshal(testutil.Read(t, "examples", "v1", "handshake.json"), &hello); err != nil {
			t.Fatal(err)
		}
		hello["maintenance"] = raw
		doc, _ := json.Marshal(hello)
		var typed Handshake
		if err := typed.UnmarshalJSON(doc); err != nil {
			t.Fatal(err)
		}
		return ReadMaintenance(typed.Maintenance, vectors.Now)
	}
	if len(vectors.Cases) == 0 || len(vectors.Ask) == 0 {
		t.Fatal("no vector")
	}
	for _, c := range vectors.Cases {
		if got := read(c.Maintenance); !reflect.DeepEqual(got, c.Reads) {
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(c.Reads)
			t.Errorf("%s: %s, not %s", c.Name, a, b)
		}
	}
	for _, c := range vectors.Ask {
		if got := read(c.Maintenance).MayAsk(c.Family, time.Duration(c.Waited*float64(time.Second))); got != c.May {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
}

func TestFamilyOfRoute(t *testing.T) {
	for route, family := range map[string]string{
		"apps": "library", "/apps/missing": "library", "files/f_1": "library", "chunks/sha256/00": "deltas",
		"grants/sha256/00": "peers", "media/m_1": "titles", "uploads/u_1": "saves", "app-backups/org.example.app": "app_backups",
		"account/devices/current": "account", "server/icon/a.png": "", "holograms": "", "": "", "changes": "changes",
	} {
		if got := FamilyOfRoute(route, false); got != family {
			t.Errorf("%q: %q, not %q", route, got, family)
		}
	}
	if got := FamilyOfRoute("changes", true); got != "events" {
		t.Errorf("a long poll: %q", got)
	}
}

// L-18.2-4
func TestMaintenanceWaitIsDrawn(t *testing.T) {
	least, most := time.Hour, time.Duration(0)
	for range 200 {
		wait := MaintenanceWait(json.Number("300"))
		least, most = min(least, wait), max(most, wait)
	}
	if least < 0 || most > 300*time.Second || most-least < 150*time.Second {
		t.Errorf("%s to %s", least, most)
	}
	if MaintenanceWait(0) != 0 {
		t.Error("a spread of 0 waits")
	}
	for _, wrong := range []any{nil, true, -1, 3601, 1.5, "60", json.Number("x")} {
		for range 20 {
			if wait := MaintenanceWait(wrong); wait < 0 || wait > time.Minute {
				t.Errorf("%v: %s", wrong, wait)
			}
		}
	}
}

func TestAMaintenanceThatSaysNothingMoreIsUnderWay(t *testing.T) {
	body := `{"schema":1,"type":"about:blank","title":"Maintenance","status":503,"code":"maintenance"`
	for after, retry := range map[string]int{"120": 120, "0": 600, "999999999": 600, "soon": 600} {
		err := NewProblemError(503, []byte(body+"}"), map[string]string{"Retry-After": after})
		if !errors.Is(err, ErrInMaintenance) || errors.Is(err, ErrServer) || errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
		if m := err.Maintenance; !m.Active || m.Open == nil || len(m.Open) != 0 || err.RetryAfter != retry || int(*m.Retry) != retry {
			t.Errorf("%s: %+v, %d", after, m, err.RetryAfter)
		}
	}
	planned := NewProblemError(503, []byte(body+`,"maintenance":{"active":false}}`), nil)
	if !errors.Is(planned, ErrInMaintenance) || planned.RetryAfter != 600 {
		t.Errorf("%v, %d", planned, planned.RetryAfter)
	}
	if err := NewProblemError(503, []byte("<html>"), nil); !errors.Is(err, ErrUnavailable) || err.Maintenance != nil {
		t.Error(err)
	}
}
