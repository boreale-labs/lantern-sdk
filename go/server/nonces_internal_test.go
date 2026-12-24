// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"testing"
	"time"
)

func TestNoncesAreBoundedAndRefuseRatherThanEvict(t *testing.T) {
	n := newNonces(5*time.Second, 10) // kept 10 s
	n.perKey = 10
	now := time.Unix(1000, 0)
	if n.take("k", "n", "", now) != nonceTaken || n.take("k", "n", "", now) != nonceReplayed || n.take("other", "n", "", now) != nonceTaken {
		t.Fatal("first take, replay, other key")
	}
	for i := 0; i < 8; i++ {
		if n.take("k", fmt.Sprintf("n%d", i), "", now) != nonceTaken {
			t.Fatalf("n%d not taken", i)
		}
	}
	if n.take("k", "late", "", now) != nonceFull {
		t.Fatal("a full cache must refuse a new nonce")
	}
	if len(n.seen) != 10 {
		t.Fatalf("kept %d, want 10", len(n.seen))
	}
	// None went before its time: all ten are still replays.
	if n.take("k", "n", "", now.Add(9*time.Second)) != nonceReplayed || n.take("k", "n7", "", now.Add(9*time.Second)) != nonceReplayed {
		t.Fatal("a nonce went before its time")
	}
	// The window is over: they go, and room is made.
	later := now.Add(11 * time.Second)
	if n.take("k", "n", "", later) != nonceTaken {
		t.Fatal("not taken after the window")
	}
	if len(n.seen) != 1 || len(n.order)-n.head != 1 {
		t.Fatalf("kept %d (queue %d), want 1", len(n.seen), len(n.order)-n.head)
	}
}

func TestOneKeyCannotFillTheNoncesForTheOthers(t *testing.T) {
	n := newNonces(5*time.Second, 60) // of which one key holds 6
	now := time.Unix(1000, 0)
	for i := 0; i < 6; i++ {
		if n.take("noisy", fmt.Sprintf("n%d", i), "", now) != nonceTaken {
			t.Fatalf("n%d not taken", i)
		}
	}
	if n.take("noisy", "n6", "", now) != nonceFull {
		t.Fatal("a key past its share must be refused")
	}
	if n.take("quiet", "n6", "", now) != nonceTaken || n.take("noisy", "n0", "", now.Add(time.Second)) != nonceReplayed {
		t.Fatal("the others get in, and the noisy one's own are replays")
	}
	if n.take("noisy", "n7", "", now.Add(11*time.Second)) != nonceTaken || n.held["noisy"] != 1 || n.held["quiet"] != 0 {
		t.Fatalf("its share is given back with the window: %v", n.held)
	}
}

// L-5.4-9: a replay is still told as one, wherever it comes from.
func TestOneNetworkCannotFillTheNoncesForTheOthers(t *testing.T) {
	n := newNonces(5*time.Second, 100) // of which one network holds 25, and one key 10
	n.perNetwork = 3
	now := time.Unix(1000, 0)
	for _, k := range []string{"a", "b", "c"} {
		if n.take(k, "1", "192.0.2.1", now) != nonceTaken {
			t.Fatalf("%s not taken", k)
		}
	}
	if n.take("d", "1", "192.0.2.1", now) != nonceFull {
		t.Error("a network past its share must be refused, whatever its keys")
	}
	if n.take("a", "1", "192.0.2.1", now) != nonceReplayed || n.take("a", "1", "192.0.2.2", now) != nonceReplayed {
		t.Error("a replay must be told as one")
	}
	if n.take("d", "1", "192.0.2.2", now) != nonceTaken || n.take("e", "1", "", now) != nonceTaken {
		t.Error("the others get in, and those of no known network")
	}
	if n.take("d", "2", "192.0.2.1", now.Add(11*time.Second)) != nonceTaken || len(n.heldBy) != 1 || n.heldBy["192.0.2.1"] != 1 {
		t.Errorf("its share is given back with the window: %v", n.heldBy)
	}
	if newNonces(time.Second, 40).perNetwork != 10 || newNonces(time.Second, 1).perNetwork != 1 {
		t.Error("a quarter by default")
	}
}

func TestNoncesQueueGivesTheFrontBack(t *testing.T) {
	n := newNonces(time.Second, defaultNonceLimit)
	now := time.Unix(1000, 0)
	for i := 0; i < 5000; i++ {
		n.take("k", fmt.Sprint(i), "", now)
	}
	n.take("k", "after", "", now.Add(3*time.Second))
	if len(n.seen) != 1 || len(n.order) > 2 {
		t.Fatalf("kept %d, queue %d", len(n.seen), len(n.order))
	}
}
