// SPDX-License-Identifier: MIT

package storetest

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// Offline is what every server.OfflineStore does; open gives an empty one.
func Offline(t *testing.T, open func(t *testing.T) server.OfflineStore) {
	one, two := strings.Repeat("11", 32), strings.Repeat("22", 32)
	listed := []string{one, two}
	permit := server.StoredPermit{Device: "d_1", Key: "k1", Iat: 1000, Exp: 2000, Root: strings.Repeat("aa", 32)}
	change := func(t *testing.T, store server.OfflineStore, work func(server.OfflineState)) {
		t.Helper()
		if err := store.Changing(t.Context(), func(state server.OfflineState) error { work(state); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	is := func(t *testing.T, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%v, not %v", got, want)
		}
	}
	t.Run("a permit is followed until it is dropped (L-27.3-2)", func(t *testing.T) {
		store := open(t)
		other := server.StoredPermit{Device: "d_2", Platform: "switch", Key: "k2", Iat: 1000, Exp: 2000, Root: permit.Root}
		change(t, store, func(state server.OfflineState) {
			is(t, len(state.Permits())+len(state.Files(permit.Root)), 0)
			state.Add(permit, listed)
			state.Add(other, listed)
		})
		change(t, store, func(state server.OfflineState) {
			kept := state.Permits()
			if len(kept) != 2 || kept[0].ID < 1 || kept[1].ID <= kept[0].ID {
				t.Fatalf("%+v", kept)
			}
			first, second := permit, other
			first.ID, second.ID = kept[0].ID, kept[1].ID
			is(t, kept, []server.StoredPermit{first, second})
			state.Drop(first)
			is(t, state.Permits(), []server.StoredPermit{second})
			is(t, state.Files(permit.Root), listed)
			state.Drop(second)
			is(t, len(state.Permits())+len(state.Files(permit.Root)), 0)
			state.Add(permit, nil)
			is(t, state.Permits()[0].ID > second.ID, true) // an id is never given twice
		})
	})
	t.Run("what is withdrawn is put later, never earlier (L-27.3-2, L-27.3-4)", func(t *testing.T) {
		change(t, open(t), func(state server.OfflineState) {
			is(t, state.Withdrawn(), &lantern.Withdrawn{Keys: map[string]int64{}, Files: map[string]int64{}})
			state.Withdraw(lantern.Withdrawn{Iat: 10, Keys: map[string]int64{"k1": 10}, Files: map[string]int64{one: 5}})
			state.Withdraw(lantern.Withdrawn{Iat: 12, Keys: map[string]int64{"k1": 9, "k2": 12}})
			is(t, state.Withdrawn().Keys["k1"], int64(10))
			is(t, state.ForgetWithdrawn(13, 5), false)
			is(t, state.WithdrawnAt(), int64(12))
			is(t, state.ForgetWithdrawn(13, 11), true)
			is(t, state.Withdrawn(), &lantern.Withdrawn{Iat: 13, Keys: map[string]int64{"k2": 12}, Files: map[string]int64{}})
		})
	})
	t.Run("a change that fails leaves nothing", func(t *testing.T) {
		store, no := open(t), errors.New("no")
		err := store.Changing(t.Context(), func(state server.OfflineState) error {
			state.Add(permit, listed)
			state.Withdraw(lantern.Withdrawn{Iat: 10, Keys: map[string]int64{"k1": 10}})
			state.KeepCard(server.StoredCard{Peer: "p1", Device: "d_1", Exp: 100})
			return no
		})
		is(t, errors.Is(err, no), true)
		change(t, store, func(state server.OfflineState) {
			is(t, len(state.Permits())+len(state.Cards())+len(state.Files(permit.Root))+int(state.WithdrawnAt()), 0)
		})
	})
	t.Run("cards, and an account's value (L-27.5-2, L-27.1-4)", func(t *testing.T) {
		change(t, open(t), func(state server.OfflineState) {
			state.KeepCard(server.StoredCard{Peer: "p1", Device: "d_1", Exp: 100})
			state.KeepCard(server.StoredCard{Peer: "p2", Device: "d_1", Exp: 100})
			state.KeepCard(server.StoredCard{Peer: "p1", Device: "d_1", Exp: 200})
			is(t, state.Cards(), []server.StoredCard{{Peer: "p1", Device: "d_1", Exp: 200}, {Peer: "p2", Device: "d_1", Exp: 100}})
			state.DropCard("p1")
			is(t, state.Cards(), []server.StoredCard{{Peer: "p2", Device: "d_1", Exp: 100}})
			lea := state.Account("lea")
			is(t, lantern.IsPermitAccount(lea) && !strings.Contains(lea, "lea"), true)
			is(t, state.Account("lea") == lea && state.Account("ada") != lea, true)
			state.ForgetAccount("lea")
			is(t, state.Account("lea") != lea, true)
		})
	})
}
