// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// What slows a download (SPEC.md § 5.10, § 6.7).

type downloadVector struct {
	Bytes         int64
	Seconds       float64
	Spent         map[string]float64
	Link, Storage string
	Bars          *int64
}

func (v downloadVector) download() lantern.Download {
	seconds := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	d := lantern.Download{Bytes: v.Bytes, Lasted: seconds(v.Seconds), Week: "2026-W52", Link: v.Link, Storage: v.Storage, Bars: v.Bars}
	for cause, spent := range v.Spent {
		d.Spend(cause, seconds(spent))
	}
	return d
}

var christmasEve = time.Date(2026, 12, 24, 21, 0, 0, 0, time.UTC)

// The vectors: L-6.7-7, L-5.10-60, L-5.10-61, L-5.10-62, L-5.10-63
func TestTransfersVectors(t *testing.T) {
	var vectors struct {
		Pace []struct {
			Name  string
			Value string
			Reads *struct {
				Word, On string
				For      int
			}
		}
		Causes []struct {
			Name     string
			Download downloadVector
			Cause    string
		}
		Sections []struct {
			Name      string
			Downloads []downloadVector
			Groups    json.RawMessage
		}
		Received []struct {
			Name            string
			Transfers, Kept json.RawMessage
		}
	}
	testutil.Vectors(t, "transfers", &vectors)
	if len(vectors.Pace) == 0 || len(vectors.Causes) == 0 || len(vectors.Sections) == 0 || len(vectors.Received) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Pace {
		var want *lantern.Pace
		if c.Reads != nil {
			want = &lantern.Pace{Word: c.Reads.Word, On: c.Reads.On, EndsIn: c.Reads.For}
		}
		if got := lantern.ReadPace(c.Value); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, not %+v", c.Name, got, want)
		}
	}
	for _, c := range vectors.Causes {
		if d := c.Download.download(); d.SlowedBy() != c.Cause {
			t.Errorf("%s: %q, not %q", c.Name, d.SlowedBy(), c.Cause)
		}
	}
	for _, c := range vectors.Sections {
		var downloads []lantern.Download
		for _, d := range c.Downloads {
			downloads = append(downloads, d.download())
		}
		if got := lantern.TransfersOf(downloads, christmasEve); !sameJSON(t, got.Groups, c.Groups) {
			t.Errorf("%s: %+v", c.Name, got.Groups)
		}
	}
	for _, c := range vectors.Received {
		document := `{"consent":"` + strings.Repeat("A", 16) + `","uses":["view"],"app":{"name":"Shelf","version":"1.0"},"transfers":` + string(c.Transfers) + `}`
		value, err := lantern.LoadJSON([]byte(document), lantern.LoadOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := lantern.ReadTelemetry(value)
		if c.Kept == nil {
			var de *lantern.DocumentError
			if !errors.As(err, &de) {
				t.Errorf("%s: %v, %v", c.Name, got, err)
			}
			continue
		}
		if err != nil || !sameJSON(t, got["transfers"], c.Kept) {
			t.Errorf("%s: %v, %v", c.Name, got["transfers"], err)
		}
	}
}

func TestPaceIsReadAsItWasWritten(t *testing.T) {
	for _, pace := range []lantern.Pace{{Word: "busy"}, {Word: "cold"}, {Word: "limited"}, {Word: "limited", On: "account", EndsIn: 60}} {
		value, err := pace.Header()
		if got := lantern.ReadPace(value); err != nil || got == nil || *got != pace {
			t.Errorf("%+v: %q %v, then %+v", pace, value, err, got)
		}
	}
	for _, pace := range []lantern.Pace{{}, {Word: "slow"}, {Word: "busy", On: "account"}, {Word: "cold", EndsIn: 1}, {Word: "limited", On: "town"},
		{Word: "limited", EndsIn: -1}, {Word: "limited", EndsIn: 604801}} {
		if value, err := pace.Header(); err == nil {
			t.Errorf("%+v is written %q", pace, value)
		}
	}
	var silent *lantern.Pace
	if silent.SlowCause() != lantern.SlowNetwork || (&lantern.Pace{Word: "cold"}).SlowCause() != lantern.PaceCold {
		t.Error("the cause of a pace")
	}
}

// This week and the three before; older downloads count no more.
func TestTransfersCoverFourWeeks(t *testing.T) {
	var kept []lantern.Download
	for _, week := range []string{"2026-W48", "2026-W49", "2026-W52"} {
		kept = append(kept, lantern.Download{Bytes: 1e9, Lasted: 100 * time.Second, Week: week})
	}
	made := lantern.TransfersOf(kept, christmasEve)
	if made.FirstWeek != "2026-W49" || made.LastWeek != "2026-W52" || len(made.Groups) != 1 || made.Groups[0].Downloads != 2 {
		t.Errorf("%+v", made)
	}
	if none := lantern.TransfersOf(nil, christmasEve); none.Groups == nil || len(none.Groups) != 0 {
		t.Errorf("%+v", none)
	}
}

// It leaves with the rest, for a user who agreed to it alone.
func TestTransfersLeaveOnceAgreedTo(t *testing.T) {
	offer := &lantern.HandshakeTelemetry{Sections: []string{"system", "transfers"}, Uses: []string{"view"}}
	content := lantern.TelemetryContent{Transfers: lantern.TransfersOf([]lantern.Download{{Bytes: 1e9, Lasted: 100 * time.Second, Week: "2026-W52", Link: "wired"}}, christmasEve)}
	for _, sections := range [][]string{{"system", "transfers"}, {"system"}} {
		first := lantern.PlanTelemetry(offer, 0, 0, lantern.TelemetryAgreement{})
		plan := lantern.PlanTelemetry(offer, 0, 0, answered(t, first, sections, []string{"view"}))
		document, err := plan.Document(lantern.ClientApp{Name: "Paper Shelf", Version: "2.7.0"}, content)
		if err != nil {
			t.Fatal(err)
		}
		if agreed := len(sections) == 2; (document.Transfers != nil) != agreed || agreed && document.Transfers.Groups[0].Rate != 10_000_000 {
			t.Errorf("%q: %+v", sections, document.Transfers)
		}
	}
}
