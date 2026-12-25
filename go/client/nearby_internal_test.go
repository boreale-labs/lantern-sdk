// SPDX-License-Identifier: MIT

package client

import (
	"fmt"
	"slices"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// A slow holder alone is cut less and less often, so that a chunk ends between two tries of a server that stays away
// (L-27.6-1).
func TestASlowHolderAloneIsCutLessAndLess(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	now := start
	c, err := New("http://127.0.0.1:1", Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.memory.now = func() time.Time { return now }
	r := &route{c: c, app: &lantern.App{Size: 2_000_000, File: "/f"}, memory: c.memory, left: map[string]bool{}, later: map[string]*later{}}
	kept := &lantern.KeptPermit{Mirrors: []lantern.OfflineMirror{{URL: "https://north.example.org/lantern"}}}
	r.near = newNearby(r, kept, nil, nil)
	var cuts []int
	for len(cuts) < 4 {
		o := r.current()
		if o.server() {
			if err := r.failed(t.Context(), o, fmt.Errorf("%w: away", lantern.ErrTransport)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		for !r.near.leaves(20_000) { // one request, for as long as it is not cut
			now = now.Add(time.Second)
		}
		cuts = append(cuts, int(now.Sub(start).Seconds()))
		if err := r.failed(t.Context(), o, &slowError{20_000}); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(cuts, []int{60, 180, 420, 900}) {
		t.Errorf("cut at %v", cuts)
	}
}
