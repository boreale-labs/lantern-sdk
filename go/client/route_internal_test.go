// SPDX-License-Identifier: MIT

package client

import (
	"fmt"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// L-19.7-22: half the rate it had for 10 seconds; not again before a minute.
func TestASlowSourceIsChangedOnceAMinute(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c, err := New("http://127.0.0.1:1", Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.memory.now = func() time.Time { return now }
	r := &route{c: c, app: &lantern.App{Size: 2_000_000}, memory: c.memory, named: true, left: map[string]bool{}, refused: map[string]bool{}, grant: &lantern.Grant{}}
	address := func(i int) string { return fmt.Sprintf("https://m%d.example.org/f", i) }
	for i := range 3 {
		r.grant.Sources = append(r.grant.Sources, lantern.GrantSource{URL: address(i)})
		r.memory.measured(address(i), 200_000)
	}
	slowly := func() bool {
		w := r.watch(r.current())
		for range 3 { // 50 KB/s: above the floor, under half of what it gave
			now = now.Add(6 * time.Second)
			w.count(300_000, 6*time.Second)
			if w.slow != nil {
				return true
			}
		}
		return false
	}
	if !slowly() {
		t.Fatal("not found slow")
	}
	if err := r.failed(t.Context(), r.current(), errSlow); err != nil || r.current().url != address(1) {
		t.Fatalf("%v, then %s", err, r.current().url)
	}
	if slowly() {
		t.Error("changed twice within a minute")
	}
	now = now.Add(time.Minute)
	if !slowly() {
		t.Error("not changed after a minute")
	}
}

func TestMirrorMemoryForgetsTheOldest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := &MirrorMemory{now: func() time.Time { return now }}
	for i := range memoryLimit + 10 {
		now = now.Add(time.Second)
		m.lied(fmt.Sprintf("https://m%d.example.org/", i))
		m.measured(fmt.Sprintf("https://m%d.example.org/", i), 1)
	}
	if len(m.liars) != memoryLimit || len(m.rates) != memoryLimit || m.banned("https://m9.example.org/x") || !m.banned("https://m10.example.org/x") || m.rate("https://m9.example.org/") >= 0 {
		t.Errorf("%d liars, %d rates", len(m.liars), len(m.rates))
	}
}
