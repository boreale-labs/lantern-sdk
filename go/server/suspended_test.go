// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// heldStore is what the test does with a store of accounts that keeps holds.
type heldStore interface {
	server.AccountAdmin
	server.HoldKeeper
	server.Accounts
	SetSuspended(ctx context.Context, deviceID string, suspended bool) (bool, error)
	AddToken(token, user, device string, scopes []string, opts server.IssueOptions) (*server.Device, error)
}

// L-5.11-11: a suspended device is recognised when it pairs again, neither by approval nor by invitation, even after it
// signed out.
func TestASuspendedDeviceIsRecognisedWhenItPairsAgain(t *testing.T) {
	ctx := context.Background()
	for name, open := range map[string]func(t *testing.T) heldStore{
		"memory": func(*testing.T) heldStore { return server.NewMemoryAccounts() },
		"sqlite": func(t *testing.T) heldStore {
			store, err := sqlitestore.OpenAccounts(filepath.Join(t.TempDir(), "accounts"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			return store
		},
	} {
		t.Run(name, func(t *testing.T) {
			accounts := open(t)
			for _, u := range []server.User{{Name: "noa", Scopes: []string{"library"}}, {Name: "ada", Scopes: []string{"library", "admin"}}} {
				if err := accounts.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
			}
			f := newFixture(t, server.Options{Accounts: accounts})
			t.Cleanup(f.s.Shutdown)
			key, err := lantern.GenerateSigningKey()
			if err != nil {
				t.Fatal(err)
			}
			token, device, err := accounts.Issue(ctx, "noa", "Noa's console", []string{"library"}, server.IssueOptions{Key: key.Public()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := accounts.AddToken("et_ada", "ada", "desk", []string{"admin"}, server.IssueOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, err := accounts.SetSuspended(ctx, device.ID, true); err != nil {
				t.Fatal(err)
			}

			signedIn, err := client.New(f.ts.URL+"/", client.Options{Platform: "switch", Token: token, Key: key})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := signedIn.Handshake(ctx); err != nil {
				t.Fatal(err)
			}
			store := &lantern.MemoryServerStore{}
			if err := store.Save(&lantern.ServerRecord{UID: signedIn.Hello().UID, URL: f.ts.URL + "/", Token: token, Key: key.SeedBase64()}); err != nil {
				t.Fatal(err)
			}
			if !signedIn.SignOut(ctx) {
				t.Fatal("not signed out")
			}
			if err := store.Forget(signedIn.Hello().UID); err != nil {
				t.Fatal(err)
			}
			holds, err := accounts.Holds(ctx)
			if err != nil || len(holds) != 1 || holds[0].ID != device.ID {
				t.Fatalf("holds: %+v %v", holds, err)
			}

			again, err := client.New(f.ts.URL+"/", client.Options{Platform: "switch"})
			if err != nil {
				t.Fatal(err)
			}
			// a code is still shown, with the key kept: whoever approves is told
			p, err := again.Pair(ctx, "x", []string{"library"}, client.PairOptions{Store: store})
			if err != nil || p.Key.PublicBase64() != key.PublicBase64() {
				t.Fatal("pairing with the kept key: ", err)
			}
			if _, err := f.s.Pairing().Approve(ctx, p.Code(), "noa", server.ApproveOptions{}); !errors.Is(err, server.ErrSuspendedKey) {
				t.Errorf("approved by the desk: %v", err)
			}
			id := f.s.Pairing().Waiting()[0].ID
			body, _ := json.Marshal(map[string]any{"schema": 1, "decision": "approve", "user": "noa"})
			f.do(http.MethodPost, "/api/lantern/v1/admin/pairings/"+id, body, "Authorization", "Bearer et_ada", "Content-Type", "application/json").
				problem(t, 409, "conflict")

			invitation, err := accounts.CreateInvitation(ctx, server.Invitation{User: "noa", Scopes: []string{"library"}, Expires: time.Now().Add(time.Hour), Devices: 1})
			if err != nil {
				t.Fatal(err)
			}
			invited := client.PairOptions{Store: store, Invitation: invitation.Code}
			_, err = again.Pair(ctx, "x", []string{"library"}, invited)
			var refused *lantern.ProblemError
			if !errors.As(err, &refused) || refused.Status != 403 || refused.Problem == nil || refused.Problem.Code != "account_frozen" {
				t.Errorf("by invitation: %v", err)
			}
			if left, err := accounts.Invitations(ctx); err != nil || len(left) != 1 || left[0].Used != 0 {
				t.Errorf("the invitation was spent: %+v %v", left, err)
			}

			if done, err := accounts.ReleaseHold(ctx, device.ID); !done || err != nil {
				t.Fatal("not released: ", err)
			}
			if _, err := again.Pair(ctx, "x", []string{"library"}, invited); err != nil {
				t.Error("once released: ", err)
			}
		})
	}
}

// L-5.11-11: a store without holds still refuses the key of a suspended device that is paired.
func TestAStoreWithoutHoldsRefusesASuspendedDevicesKey(t *testing.T) {
	ctx := context.Background()
	memory := server.NewMemoryAccounts(server.User{Name: "noa", Scopes: []string{"library"}})
	f := newFixture(t, server.Options{Accounts: struct{ server.Accounts }{memory}})
	t.Cleanup(f.s.Shutdown)
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	_, device, err := memory.Issue(ctx, "noa", "console", []string{"library"}, server.IssueOptions{Key: key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memory.SetSuspended(ctx, device.ID, true); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(f.ts.URL+"/", client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Pair(ctx, "x", []string{"library"}, client.PairOptions{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Pairing().Approve(ctx, p.Code(), "noa", server.ApproveOptions{}); !errors.Is(err, server.ErrSuspendedKey) {
		t.Errorf("approved: %v", err)
	}
}
