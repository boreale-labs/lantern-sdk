// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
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

// L-9.5-26, L-9.5-28, L-9.5-30, L-9.5-31: what a backup holds leaves only when asked for and agreed.
func TestAppBackupPartsLeaveOnlyWhenAsked(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	sealed := sealedFor(t, key, aFrostline, []byte("play history"))
	said := client.AppBackupTold{Parts: []string{"activity", "settings"}, Version: "1.5.0"}
	for asked, told := range map[string]bool{"": false, "a_new_value": false, "optional": true, "proposed": true, "required": true} {
		limits := map[string]any{"app_backup_size": 1 << 20, "app_backups_kept": 2}
		if asked != "" {
			limits["app_backup_parts"] = asked
		}
		d, c := backupServer(t, "switch", 1, limits)
		if got, err := c.AppBackupParts(ctx); err != nil || (got != "") != told || (told && got != asked) {
			t.Errorf("%q: asked %q, %v", asked, got, err)
		}
		if _, err := c.SendAppBackup(ctx, aFrostline, "", sealed, said); err == nil {
			t.Errorf("%q: sent to a server that answers 404", asked)
		}
		posts := 0
		for _, r := range d.requests() {
			if r.Method != http.MethodPost {
				continue
			}
			posts++
			parts, version := r.Header.Get("Lantern-App-Backup-Parts"), r.Header.Get("Lantern-App-Version")
			if (told && (parts != "activity, settings" || version != "1.5.0")) || (!told && parts+version != "") {
				t.Errorf("%q: sent with %q %q", asked, parts, version)
			}
		}
		if posts != 1 {
			t.Errorf("%q: %d sent", asked, posts)
		}
	}
	d, c := backupServer(t, "switch", 1, map[string]any{"app_backup_parts": "required"})
	if _, err := c.SendAppBackup(ctx, aFrostline, "", sealed); err == nil || !strings.Contains(err.Error(), "unless told") {
		t.Errorf("sent without: %v", err)
	}
	for what, bad := range map[string]client.AppBackupTold{
		"no version":     {Parts: []string{"activity"}},
		"no parts":       {Version: "1"},
		"empty":          {Parts: []string{}, Version: "1"},
		"a name's form":  {Parts: []string{"Name"}, Version: "1"},
		"twice":          {Parts: []string{"a", "a"}, Version: "1"},
		"a long version": {Parts: []string{"a"}, Version: strings.Repeat("1", 65)},
	} {
		if _, err := c.SendAppBackup(ctx, aFrostline, "", sealed, bad); err == nil || !strings.Contains(err.Error(), "parts are") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if left := calls(d); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

// L-9.5-33: after a 403, the handshake is read again, the server perhaps asking more now.
func TestAppBackupRefusedReadsTheHandshakeAgain(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	d, c := backupServer(t, "switch", 1, map[string]any{"app_backup_size": 1 << 20})
	_, later := backupServer(t, "switch", 1, map[string]any{"app_backup_parts": "required"})
	if _, err := later.AppBackupParts(ctx); err != nil {
		t.Fatal(err)
	}
	inner, hellos := d.handler, 0
	d.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"schema":1,"type":"https://lantern.boreale.dev/problems/forbidden","title":"Forbidden","status":403,"code":"forbidden"}`))
			return
		}
		hellos++
		inner(w, r)
	}
	var problem *lantern.ProblemError
	_, err := c.SendAppBackup(ctx, aFrostline, "", sealedFor(t, key, aFrostline, []byte("a history")))
	if !errors.As(err, &problem) || problem.Status != 403 || hellos != 2 {
		t.Errorf("%d handshakes, %v", hellos, err)
	}
}

// L-9.5-24: a part is read by ranges, each checked, what was opened never asked again.
func TestAppBackupReadByRanges(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	content := make([]byte, 3*lantern.SaveChunk+100)
	for i := range content {
		content[i] = byte(i % 251)
	}
	sealed := sealedFor(t, key, aFrostline, content)
	id, _ := key.KeyID()
	entry := lantern.AppBackup{Platform: "switch", Homebrew: aFrostline, BackupID: "b_1", Created: "2026-12-22T09:00:00Z",
		Size: int64(len(sealed)), SHA256: lantern.SHA256Hex(sealed), Device: "Living room Switch", DeviceID: "d_1",
		Encryption: lantern.AppEncryption{Scheme: lantern.AppScheme, KeyID: id}}
	d, c := backupServer(t, "switch", 1, nil)
	inner, wrong := d.handler, ""
	var ranges []string
	d.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/lantern" {
			inner(w, r)
			return
		}
		ranges = append(ranges, r.Header.Get("Range"))
		var start, end int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			t.Errorf("no range: %v", err)
			return
		}
		status, body := 206, sealed[start:end+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(sealed)))
		switch wrong {
		case "the whole file":
			status, body = 200, sealed
		case "another range":
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", end-start, len(sealed)))
		case "too short":
			body = body[1:]
		case "another digest":
			w.Header().Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(make([]byte, 32))+":")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
	reader, err := c.AppBackupReader(ctx, key, aFrostline, &entry)
	if err != nil {
		t.Fatal(err)
	}
	if reader.Size() != int64(len(content)) || len(ranges) != 2 {
		t.Fatalf("%d bytes, %v", reader.Size(), ranges)
	}
	read := func(offset, length int64, asked int) {
		t.Helper()
		got, err := reader.ReadRange(ctx, offset, length)
		want := content[min(offset, int64(len(content))):]
		want = want[:min(length, int64(len(want)))]
		if err != nil || !bytes.Equal(got, want) || len(ranges) != asked {
			t.Errorf("%d+%d: %d bytes, %v, asked %v", offset, length, len(got), err, ranges)
		}
	}
	read(0, 10, 3)
	read(lantern.SaveChunk-5, 10, 4) // chunk 0 was opened
	read(int64(len(content))-7, 50, 4)
	read(int64(len(content)), 4, 4)
	read(0, 0, 4)
	read(0, math.MaxInt64, 5) // chunk 2 alone is left
	if _, err := reader.ReadRange(ctx, -1, 1); err == nil {
		t.Error("a negative offset")
	}
	for _, how := range []string{"the whole file", "another range", "too short", "another digest"} {
		wrong = how
		if _, err := c.AppBackupReader(ctx, key, aFrostline, &entry); !errors.Is(err, lantern.ErrUnexpectedResponse) && !errors.Is(err, lantern.ErrChunkRefused) {
			t.Errorf("%s: %v", how, err)
		}
	}
	wrong = ""
	before := len(ranges)
	if _, err := c.AppBackupReader(ctx, newKey(t), aFrostline, &entry); !errors.Is(err, lantern.ErrDecryption) || len(ranges) != before {
		t.Errorf("another key's: %v", err)
	}
	// a backup cut short is refused like a whole one
	cut := entry
	cut.Size -= 50
	if _, err := c.AppBackupReader(ctx, key, aFrostline, &cut); err == nil {
		t.Error("a backup cut short opens")
	}
}
