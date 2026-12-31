// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
)

// pairingServer answers the handshake and a pairing request, and says which key the last one sent.
func pairingServer(t *testing.T) (string, func() string) {
	t.Helper()
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			_ = json.NewEncoder(w).Encode(helloJSON(nil))
			return
		}
		var doc lantern.PairingRequest
		body, _ := io.ReadAll(r.Body)
		if err := doc.UnmarshalJSON(body); err != nil || doc.Key == nil {
			t.Errorf("a pairing request: %s %v", body, err)
			return
		}
		sent = doc.Key.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{"schema": 1, "code": "WXYZ-2345", "verify": "http://" + r.Host + "/pair",
			"verify_complete": "http://" + r.Host + "/pair?code=WXYZ-2345",
			"poll":            "/api/lantern/v1/pairing/p_1", "interval": 5, "expires": 600})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/", func() string { return sent }
}

func pairedWith(t *testing.T, url string, store lantern.ServerStore) {
	t.Helper()
	c, err := client.New(url, client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Pair(context.Background(), "Lea's console", []string{"library"}, client.PairOptions{Store: store}); err != nil {
		t.Fatal(err)
	}
}

func aKey(t *testing.T) *lantern.SigningKey {
	t.Helper()
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// L-5.4-17, L-5.8-8: the key outlives the token, so that a suspension is not lifted by pairing again.
func TestAForgottenServerKeepsItsKeyForTheNextPairing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	for name, open := range map[string]func(lantern.ServerStore) lantern.ServerStore{
		"memory": func(s lantern.ServerStore) lantern.ServerStore {
			if s == nil {
				return &lantern.MemoryServerStore{}
			}
			return s
		},
		"file": func(lantern.ServerStore) lantern.ServerStore { return &lantern.FileServerStore{Path: path} },
	} {
		t.Run(name, func(t *testing.T) {
			url, sent := pairingServer(t)
			key := aKey(t)
			store := open(nil)
			if err := store.Save(&lantern.ServerRecord{UID: demo.UID, URL: url, Token: "et_old", Key: key.SeedBase64()}); err != nil {
				t.Fatal(err)
			}
			pairedWith(t, url, store) // still paired: the same key
			if sent() != key.PublicBase64() {
				t.Error("another key while paired")
			}
			if err := store.Forget(demo.UID); err != nil {
				t.Fatal(err)
			}
			store = open(store)
			if r, err := store.Server(demo.UID); r != nil || err != nil {
				t.Errorf("not forgotten: %v %v", r, err)
			}
			pairedWith(t, url, store)
			if sent() != key.PublicBase64() {
				t.Error("another key once forgotten")
			}
			// a token no key is bound to does not take the place of the key kept
			if err := store.Save(&lantern.ServerRecord{UID: demo.UID, URL: url, Token: "et_bearer"}); err != nil {
				t.Fatal(err)
			}
			pairedWith(t, url, store)
			if sent() != key.PublicBase64() {
				t.Error("another key with a bearer record")
			}
			if err := store.Forget(demo.UID); err != nil {
				t.Fatal(err)
			}
			pairedWith(t, url, open(store))
			if sent() != key.PublicBase64() {
				t.Error("another key once the bearer record was forgotten")
			}
		})
	}
}

// L-5.4-18: the same uid at the same origin or with the pinned key, and nothing else.
func TestAKeyIsNotUsedForAnotherServer(t *testing.T) {
	url, sent := pairingServer(t)
	for name, r := range map[string]lantern.ServerRecord{
		"another origin": {UID: demo.UID, URL: "https://192.0.2.10/"},
		"another uid":    {UID: "0a1b2c3d-0000-4000-8000-000000000000", URL: url},
	} {
		key := aKey(t)
		r.Token, r.Key = "et_old", key.SeedBase64()
		store := &lantern.MemoryServerStore{}
		if err := store.Save(&r); err != nil {
			t.Fatal(err)
		}
		if err := store.Forget(r.UID); err != nil {
			t.Fatal(err)
		}
		pairedWith(t, url, store)
		if sent() == key.PublicBase64() {
			t.Errorf("%s: the key was sent", name)
		}
	}
}

// ownStore is an app's store that is not a lantern.KeyKeeper.
type ownStore struct {
	lantern.ServerStore
}

// L-5.4-17
func TestAStoreOfAnAppsOwnGivesItsRecordsKey(t *testing.T) {
	url, sent := pairingServer(t)
	key := aKey(t)
	inner := &lantern.MemoryServerStore{}
	if err := inner.Save(&lantern.ServerRecord{UID: demo.UID, URL: url, Token: "et_old", Key: key.SeedBase64()}); err != nil {
		t.Fatal(err)
	}
	pairedWith(t, url, ownStore{inner})
	if sent() != key.PublicBase64() {
		t.Error("the record's key was not sent")
	}
}
