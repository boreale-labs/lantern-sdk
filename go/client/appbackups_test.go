// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
)

// An app's own backups (SPEC.md § 9.5): what does not leave, nor is downloaded. The client against a server is in
// server/appbackups_test.go, against the Python ones in appbackups_reference_test.go.

const aFrostline = "org.example.frostline"

// backupServer is a client of a server that offers the family at level with these limits, and answers nothing else.
func backupServer(t *testing.T, platform string, level int, limits map[string]any) (*depot, *client.Client) {
	t.Helper()
	d := &depot{handler: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/lantern" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"schema": 1, "uid": "3f8a5d3e-2c61-4b7a-9f0e-5d1c2b3a4e5f", "name": "Demo", "base": "/api/lantern", "versions": []int{1},
			"platforms": []string{"switch"}, "account": map[string]any{"state": "active", "scopes": []string{"library"}},
			"features": map[string]int{"library": 1, "app_backups": level}, "limits": limits})
	}}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, client.Options{Base: "/api/lantern", Platform: platform})
	if err != nil {
		t.Fatal(err)
	}
	return d, c
}

func sealedFor(t *testing.T, key *lantern.SaveKey, homebrew string, content []byte) []byte {
	t.Helper()
	sealed, err := lantern.EncryptAppBytes(key, homebrew, content)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func newKey(t *testing.T) *lantern.SaveKey {
	t.Helper()
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Where the family is absent or closed, nor bytes in clear, nor too many: L-9.5-2, L-9.5-23
func TestAppBackupsThatDoNotLeave(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	good := sealedFor(t, key, aFrostline, []byte("play history"))
	d, c := backupServer(t, "switch", 1, map[string]any{"app_backup_size": 1 << 20, "app_backups_kept": 2})
	absentDepot, absent := backupServer(t, "switch", 0, nil)
	closedDepot, closed := backupServer(t, "switch", 1, map[string]any{"app_backup_size": 1 << 20, "app_backups_kept": 2, "app_backups_new": false})
	nowhereDepot, nowhere := backupServer(t, "", 1, map[string]any{"app_backup_size": 1 << 20})
	for _, want := range []struct {
		c    *client.Client
		open bool
	}{{c, true}, {absent, false}, {closed, false}, {nowhere, true}} {
		if open, err := want.c.AppBackupsOpen(ctx); err != nil || open != want.open {
			t.Errorf("open: %v, not %v: %v", open, want.open, err)
		}
	}
	if offered, err := closed.Offers(ctx, "app_backups"); err != nil || !offered {
		t.Errorf("closed to new ones, those kept are not offered: %v", err)
	}
	save, err := lantern.EncryptBytes(key, bytes.Repeat([]byte("a game's save"), 20))
	if err != nil {
		t.Fatal(err)
	}
	const notSealed = "not an app's encrypted backup"
	for what, refused := range map[string]struct {
		c                  *client.Client
		homebrew, platform string
		data               []byte
		why                string
	}{
		"absent":            {absent, aFrostline, "", good, "does not offer"},
		"closed":            {closed, aFrostline, "", good, "takes no new backup"},
		"no platform":       {nowhere, aFrostline, "", good, "needs a platform"},
		"a bad platform":    {c, aFrostline, "Switch 1", good, "not a platform"},
		"nothing":           {c, aFrostline, "", nil, notSealed},
		"in clear":          {c, aFrostline, "", bytes.Repeat([]byte("Mira's lists"), 20), notSealed},
		"a game's save":     {c, aFrostline, "", save, notSealed},
		"cut":               {c, aFrostline, "", good[:lantern.AppBackupLeast-1], notSealed},
		"too large":         {c, aFrostline, "", append(good[:len(good):len(good)], make([]byte, 1<<20)...), "1048576 bytes at most"},
		"no homebrew":       {c, "", "", good, "homebrew"},
		"a bad homebrew":    {c, "../saves", "", good, "homebrew"},
		"not a reverse DNS": {c, "frostline", "", good, "homebrew"},
	} {
		if _, err := refused.c.SendAppBackup(ctx, refused.homebrew, refused.platform, refused.data); err == nil || !strings.Contains(err.Error(), refused.why) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, err := range map[string]error{
		"erased without a homebrew": c.DeleteAppBackups(ctx, "", ""),
		"erased without a backup":   c.DeleteAppBackup(ctx, nil),
		"erased without an id":      c.DeleteAppBackup(ctx, &lantern.AppBackup{Homebrew: aFrostline}),
	} {
		if err == nil {
			t.Error(what)
		}
	}
	for _, err := range c.AppBackups(ctx, "frostline", "") {
		if err == nil {
			t.Error("listed for what is not a homebrew's id")
		}
	}
	for what, d := range map[string]*depot{"open": d, "absent": absentDepot, "closed": closedDepot, "nowhere": nowhereDepot} {
		if left := calls(d); len(left) != 0 {
			t.Errorf("%s: left %v", what, left)
		}
	}
}

// Another key's, by its id, nor another homebrew's, nor one of a scheme unknown: L-9.5-15
func TestAppBackupThatCannotOpenIsNotDownloaded(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	id, err := key.KeyID()
	if err != nil {
		t.Fatal(err)
	}
	d, c := backupServer(t, "switch", 1, nil)
	entry := lantern.AppBackup{Platform: "switch", Homebrew: aFrostline, BackupID: "b_1", Created: "2026-12-22T09:00:00Z", Size: 200,
		SHA256: strings.Repeat("0", 64), Device: "Living room Switch", DeviceID: "d_1",
		Encryption: lantern.AppEncryption{Scheme: lantern.AppScheme, KeyID: id}}
	scheme, large := entry, entry
	scheme.Encryption.Scheme, large.Size = "lantern-app-e2e-9", lantern.AppBackupMost+1
	for why, refused := range map[string]struct {
		key      *lantern.SaveKey
		homebrew string
		backup   lantern.AppBackup
	}{
		"a backup of the key " + id:   {newKey(t), aFrostline, entry},
		"another homebrew":            {key, "org.example.lamp", entry},
		"not a backup encrypted with": {key, aFrostline, scheme},
		"at most":                     {key, aFrostline, large},
	} {
		if got, err := c.OpenAppBackup(ctx, refused.key, refused.homebrew, &refused.backup); got != nil || !errors.Is(err, lantern.ErrDecryption) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", why, err)
		}
	}
	if left := calls(d); len(left) != 0 {
		t.Errorf("downloaded: %v", left)
	}
}

// Nothing but the encrypted bytes, their digest, the scheme and the key's id: L-9.4-2, L-9.5-3
func TestAppBackupSaysNothingElse(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	id, _ := key.KeyID()
	content := bytes.Repeat([]byte("Mira's fictional play history"), 9)
	sealed := sealedFor(t, key, aFrostline, content)
	d, c := backupServer(t, "switch", 1, map[string]any{"app_backup_size": 1 << 20, "app_backups_kept": 2})
	inner := d.handler
	rec := &recorder{next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			inner(w, r)
			return
		}
		writeJSON(w, 201, map[string]any{"schema": 1, "platform": "switch", "homebrew": aFrostline, "backup_id": "b_1", "created": "2026-12-22T19:30:00Z",
			"size": len(sealed), "sha256": lantern.SHA256Hex(sealed), "device": "Living room", "device_id": "d_1",
			"encryption": map[string]any{"scheme": lantern.AppScheme, "key_id": id}})
	})}
	d.handler = rec.ServeHTTP
	made, err := c.SendAppBackup(ctx, aFrostline, "", sealed)
	if err != nil || made.BackupID != "b_1" {
		t.Fatalf("%+v %v", made, err)
	}
	var post *http.Request
	for i, r := range d.requests() {
		if r.Method == http.MethodPost {
			post = r
			if !bytes.Equal(d.bodies[i], sealed) {
				t.Error("other bytes were sent")
			}
		}
	}
	if post == nil || post.URL.Path != "/api/lantern/v1/app-backups/"+aFrostline || post.URL.RawQuery != "" {
		t.Fatalf("sent to %v", post)
	}
	for name := range post.Header {
		switch name {
		case "Content-Type", "Content-Digest", "Content-Length", "Lantern-Save-Encryption", "Lantern-Platform", "User-Agent", "Accept", "Accept-Encoding", "Accept-Schema":
		default:
			t.Errorf("sent with %s: %q", name, post.Header[name])
		}
	}
	rec.neverSent(t, "the save key", key.Bytes())
	rec.neverSent(t, "the content", content)
	for _, sent := range rec.sent {
		if strings.Contains(sent, key.Phrase()) || strings.Contains(sent, strings.ReplaceAll(key.Phrase(), "-", "")) {
			t.Error("the recovery phrase was sent")
		}
	}
}
