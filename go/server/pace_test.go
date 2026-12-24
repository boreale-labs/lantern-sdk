// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// What a server says of the files it slows (SPEC.md § 6.7).

var anHour = lantern.Pace{Word: lantern.PaceLimited, On: lantern.PaceOnAccount, EndsIn: 3600}

// paced is a server that says pace of its files, and what it was asked; then one of its files.
func paced(t *testing.T, pace server.Pacer) (*desk, *[]server.PaceQuery, string) {
	t.Helper()
	asked := &[]server.PaceQuery{}
	d := newDesk(t, server.Options{Public: true, CORSOrigins: []string{"https://page.example.org"}, Pace: func(ctx context.Context, q server.PaceQuery) (*lantern.Pace, error) {
		*asked = append(*asked, q)
		return pace(ctx, q)
	}})
	return d, asked, d.fileOf(t, "Lumen Drift", 0)
}

func always(pace *lantern.Pace, err error) server.Pacer {
	return func(context.Context, server.PaceQuery) (*lantern.Pace, error) { return pace, err }
}

// L-6.7-1: in a part of the file too, and to a page of a browser.
func TestAServerSaysThatItSlowsAFile(t *testing.T) {
	d, asked, file := paced(t, always(&anHour, nil))
	for asks, status := range map[string]int{"": 200, "bytes=0-9": 206} {
		headers := []string{"Origin", "https://page.example.org", "Authorization", "Bearer et_lea"}
		if asks != "" {
			headers = append(headers, "Range", asks)
		}
		r := d.do("GET", file, nil, headers...)
		if r.StatusCode != status || r.Header.Get("Lantern-Pace") != "limited;on=account;for=3600" {
			t.Fatalf("%q: %d, %q: %s", asks, r.StatusCode, r.Header.Get("Lantern-Pace"), r.body)
		}
		if exposed := r.Header.Get("Access-Control-Expose-Headers"); !strings.Contains(exposed, "Lantern-Pace") {
			t.Errorf("exposed: %q", exposed)
		}
	}
	if q := (*asked)[0]; q.Account != "lea" || q.DeviceID == "" || q.Size <= 0 || !lantern.SHA256Pattern.MatchString(q.SHA256) || q.Address != "127.0.0.1" {
		t.Errorf("%+v", q)
	}
	// none of its bytes go: nothing to say of them
	if r := d.do("GET", file, nil, "Range", "bytes=999999999-"); r.StatusCode != 416 || r.Header.Get("Lantern-Pace") != "" {
		t.Errorf("%d, %q", r.StatusCode, r.Header.Get("Lantern-Pace"))
	}
}

// L-6.7-3: without a token there is no account nor device to name.
func TestALimitOnAnAccountIsSaidToNobodyElse(t *testing.T) {
	d, asked, file := paced(t, always(&anHour, nil))
	if r := d.do("GET", file, nil); r.StatusCode != 200 || r.Header.Get("Lantern-Pace") != "limited;for=3600" || (*asked)[0].Account != "" {
		t.Errorf("%d, %q, %+v", r.StatusCode, r.Header.Get("Lantern-Pace"), *asked)
	}
	if anHour.On != lantern.PaceOnAccount {
		t.Error("the application's own pace was changed")
	}
}

// L-6.7-2: nothing when nothing slows, nor for a HEAD, whose answer slows nobody. A pace that cannot be said costs no
// file.
func TestAPaceIsNotAlwaysSaid(t *testing.T) {
	for name, c := range map[string]server.Pacer{
		"nothing slows": always(nil, nil),
		"it fails":      always(nil, errors.New("no meter")),
		"no such pace":  always(&lantern.Pace{Word: "limited", EndsIn: -1}, nil),
		"it panics":     func(context.Context, server.PaceQuery) (*lantern.Pace, error) { panic("no meter") },
	} {
		t.Run(name, func(t *testing.T) {
			d, asked, file := paced(t, c)
			if r := d.do("GET", file, nil); r.StatusCode != 200 || len(r.Header.Values("Lantern-Pace")) != 0 || len(*asked) != 1 {
				t.Errorf("%d, %q", r.StatusCode, r.Header.Values("Lantern-Pace"))
			}
		})
	}
	d, asked, file := paced(t, always(&lantern.Pace{Word: lantern.PaceBusy}, nil))
	if r := d.do(http.MethodHead, file, nil); r.StatusCode != 200 || r.Header.Get("Lantern-Pace") != "" || len(*asked) != 0 {
		t.Errorf("%d, %q", r.StatusCode, r.Header.Get("Lantern-Pace"))
	}
}

// Annex B.2: a server may have the client come back later instead.
func TestAFileToComeBackFor(t *testing.T) {
	p := server.NewProblem(429, "slow_down", "Later.")
	p.Header = http.Header{"Retry-After": {"30"}}
	d, _, file := paced(t, always(nil, p))
	if r := d.do("GET", file, nil); r.StatusCode != 429 || r.Header.Get("Retry-After") != "30" {
		t.Errorf("%d, %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
}
