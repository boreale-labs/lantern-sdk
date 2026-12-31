// SPDX-License-Identifier: MIT

package sqlitestore_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

func openGroups(t *testing.T, path string) *sqlitestore.Groups {
	t.Helper()
	store, err := sqlitestore.OpenGroups(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestGroupsContract(t *testing.T) {
	storetest.Groups(t, func(t *testing.T) server.GroupStore {
		return openGroups(t, filepath.Join(t.TempDir(), "groups.sqlite3"))
	})
}

// keptGroups are the documents of testdata/groups.py.
func keptGroups() []server.StoredGroupDocument {
	return []server.StoredGroupDocument{
		{User: "lea", Homebrew: "org.example.frostline", DeviceID: "d_1", Name: "day", Seq: 100, Sealed: "c2VhbGVkIDE="},
		{User: "lea", Homebrew: "org.example.frostline", DeviceID: "d_2", Name: "presence", Seq: 101, Sealed: "c2VhbGVkIDI="},
	}
}

func fillGroups(t *testing.T, path string) {
	t.Helper()
	store := openGroups(t, path)
	if err := errors.Join(store.Keep(t.Context(), keptGroups()), store.Saw(t.Context(), "d_1", "2026-11-07T11:00:00Z"), store.Close()); err != nil {
		t.Fatal(err)
	}
}

func checkGroups(t *testing.T, path string) {
	t.Helper()
	store := openGroups(t, path)
	documents, err := store.Documents(t.Context(), "lea")
	change, err2 := store.Change(t.Context())
	seen, err3 := store.Seen(t.Context(), "d_1")
	slices.SortFunc(documents, func(a, b server.StoredGroupDocument) int { return strings.Compare(a.DeviceID, b.DeviceID) })
	want := keptGroups()
	want[0].Change, want[1].Change = 1, 2
	if err := errors.Join(err, err2, err3); err != nil || !slices.Equal(documents, want) || change != 2 || seen != "2026-11-07T11:00:00Z" {
		t.Errorf("%+v %d %q %v", documents, change, seen, err)
	}
}
