// SPDX-License-Identifier: MIT

package sqlitestore_test

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

func openOffline(t *testing.T, path string) *sqlitestore.Offline {
	t.Helper()
	store, err := sqlitestore.OpenOffline(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestOfflineStoreContract(t *testing.T) {
	storetest.Offline(t, func(t *testing.T) server.OfflineStore {
		return openOffline(t, filepath.Join(t.TempDir(), "offline.db"))
	})
}

func times(pair string) string { return strings.Repeat(pair, 32) }

// What the Python side writes (typescript/test/fixtures/sqlite_cross.py).
var (
	offlinePermits = []server.StoredPermit{{ID: 1, Device: "t1", Platform: "switch", Key: times("aa"), Iat: 100, Exp: 200, Root: times("bb")},
		{ID: 2, Device: "t2", Key: times("cc"), Iat: 110, Exp: 210, Root: times("dd")}}
	offlineFiles     = []string{times("11"), times("22")}
	offlineWithdrawn = lantern.Withdrawn{Iat: 150, Keys: map[string]int64{times("ee"): 200}, Files: map[string]int64{times("11"): 210}}
	offlineCards     = []server.StoredCard{{Peer: "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", Device: "t1", Exp: 300}}
)

func fillOffline(t *testing.T, path string) {
	t.Helper()
	store := openOffline(t, path)
	err := store.Changing(ctx, func(state server.OfflineState) error {
		state.Add(offlinePermits[0], offlineFiles)
		state.Add(offlinePermits[1], nil)
		state.Withdraw(offlineWithdrawn)
		state.KeepCard(offlineCards[0])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkOffline(t *testing.T, path string) {
	t.Helper()
	err := openOffline(t, path).Changing(ctx, func(state server.OfflineState) error {
		for _, one := range [][2]any{{state.Permits(), offlinePermits}, {state.Files(times("bb")), offlineFiles},
			{state.Withdrawn(), &offlineWithdrawn}, {state.Cards(), offlineCards}} {
			if !reflect.DeepEqual(one[0], one[1]) {
				t.Errorf("%v, not %v", one[0], one[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
