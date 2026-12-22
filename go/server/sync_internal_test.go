// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// L-20.5-2, L-20.3-1: with no setting, a deletion is still given 30 days later, and a read from before it is
// refused once it is dropped.
func TestADeletionIsKeptThirtyDays(t *testing.T) {
	store := NewMemorySync(0)
	made := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	now := made
	store.now = func() time.Time { return now }
	const key = "switch/0100AB1200010000"
	gen, _, err := store.Overview(t.Context(), "sam")
	if err != nil {
		t.Fatal(err)
	}
	deletion := lantern.SyncDeletion(key, made.UnixMilli())
	if _, _, _, err := store.Merge(t.Context(), "sam", "wishes", gen, []lantern.SyncItem{deletion}, SyncMergeOptions{Now: made, Skew: 300}); err != nil {
		t.Fatal(err)
	}
	since := int64(0)
	now = made.Add(30 * 24 * time.Hour)
	_, _, items, err := store.Read(t.Context(), "sam", "wishes", &since)
	if err != nil || len(items) != 1 || items[0].Key != key || !items[0].IsDeleted() {
		t.Fatalf("after 30 days: %+v %v", items, err)
	}
	now = now.Add(time.Minute)
	_, _, _, err = store.Read(t.Context(), "sam", "wishes", &since)
	var p *Problem
	if !errors.As(err, &p) || p.Status != 410 {
		t.Errorf("once dropped: %v", err)
	}
}
