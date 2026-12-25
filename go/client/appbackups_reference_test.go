// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// An app's own backups between Go and Python (testdata/app_backups.py): the Go client on the specification's reference
// server, the Python library's client on the Go server, and the folder that both libraries keep them in. What one side
// encrypts, the other opens.

func backupHarness(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", "app_backups.py"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func python(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(testutil.Python(t, "Python library"), append([]string{backupHarness(t)}, args...)...)
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", args[0], err, said.String())
	}
	return out
}

func referenceBackups(t *testing.T, args ...string) *client.Client {
	t.Helper()
	var ref struct{ URL, Token, Seed string }
	startHarness(t, &ref, backupHarness(t), append([]string{"serve"}, args...)...)
	key, err := lantern.SigningKeyFromBase64(ref.Seed)
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(ref.URL, client.Options{Token: ref.Token, Key: key, Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReferenceAppBackups(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	c := referenceBackups(t)
	if open, err := c.AppBackupsOpen(ctx); err != nil || !open {
		t.Fatalf("not open: %v", err)
	}
	content := bytes.Repeat([]byte("lists and settings"), 5000)
	first := sealedFor(t, key, aFrostline, content)
	kept, err := c.SendAppBackup(ctx, aFrostline, "", first)
	if err != nil {
		t.Fatal(err)
	}
	again, err := c.SendAppBackup(ctx, aFrostline, "", first)
	if err != nil || again.BackupID != kept.BackupID {
		t.Errorf("the same bytes again: %+v %v", again, err)
	}
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, kept); err != nil || !bytes.Equal(got, content) {
		t.Errorf("read back: %d bytes, %v", len(got), err)
	}
	ids := []string{kept.BackupID}
	for _, more := range []string{"one", "two"} { // the server keeps 2
		made, err := c.SendAppBackup(ctx, aFrostline, "", sealedFor(t, key, aFrostline, []byte(more)))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, made.BackupID)
	}
	var listed []string
	for b, err := range c.AppBackups(ctx, aFrostline, "") {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, b.BackupID)
	}
	if !slices.Equal(listed, []string{ids[2], ids[1]}) {
		t.Errorf("listed %v of %v", listed, ids)
	}
	if _, err := c.OpenAppBackup(ctx, key, aFrostline, kept); !errors.Is(err, lantern.ErrNotFound) {
		t.Errorf("the oldest is still there: %v", err)
	}
	page, err := c.AppBackupsPage(ctx, "", "", 1, "")
	if err != nil || len(page.Items) != 1 || page.Next == nil {
		t.Fatalf("a page: %+v %v", page, err)
	}
	if err := c.DeleteAppBackup(ctx, &page.Items[0]); err != nil {
		t.Error(err)
	}
	for range 2 { // none left is no error
		if err := c.DeleteAppBackups(ctx, aFrostline, ""); err != nil {
			t.Error(err)
		}
	}
	if page, err := c.AppBackupsPage(ctx, "", "", 0, ""); err != nil || len(page.Items) != 0 {
		t.Errorf("left: %+v %v", page, err)
	}

	closed := referenceBackups(t, "--closed")
	if open, err := closed.AppBackupsOpen(ctx); err != nil || open {
		t.Errorf("closed to new ones: open %v, %v", open, err)
	}
	if _, err := closed.AppBackupsPage(ctx, "", "", 0, ""); err != nil {
		t.Errorf("closed to new ones, not listed: %v", err)
	}
}

func TestReferenceAppBackupsOfThePythonClient(t *testing.T) {
	ctx, key := context.Background(), newKey(t)
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"library", "app_backups"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: scopes})
	if _, err := accounts.AddToken("et_lea", "lea", "Lea's console", scopes, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(lib, server.Options{UID: demo.UID, Name: "Test shelf", Accounts: accounts,
		AppBackups: server.NewMemoryAppBackups(), AppBackupsMode: server.AppBackupsOpen})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	c, err := client.New(srv.URL, client.Options{Token: "et_lea", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendAppBackup(ctx, aFrostline, "", sealedFor(t, key, aFrostline, []byte("sent by Go"))); err != nil {
		t.Fatal(err)
	}
	var opened []string
	if err := json.Unmarshal(python(t, "client", srv.URL, "et_lea", hex.EncodeToString(key.Bytes()), aFrostline), &opened); err != nil || !slices.Equal(opened, []string{"sent by Go"}) {
		t.Errorf("Python opened %q: %v", opened, err)
	}
	page, err := c.AppBackupsPage(ctx, aFrostline, "", 0, "")
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("%+v %v", page, err)
	}
	if got, err := c.OpenAppBackup(ctx, key, aFrostline, &page.Items[0]); err != nil || string(got) != "sent by Python" {
		t.Errorf("Go opened %q: %v", got, err)
	}
}

func TestReferenceAppBackupsFolder(t *testing.T) {
	ctx, key, folder := context.Background(), newKey(t), filepath.Join(t.TempDir(), "app-backups")
	secret := hex.EncodeToString(key.Bytes())
	python(t, "write", folder, secret, aFrostline)
	store, err := server.OpenFileAppBackups(folder)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := store.Backups(ctx, "lea")
	if err != nil || len(kept) != 2 || kept[0].Seq != 1 || kept[1].Seq != 2 || kept[0].Backup.Device != "Léa's Switch" {
		t.Fatalf("Go reads %+v: %v", kept, err)
	}
	file, ok, err := store.Archive(ctx, "lea", kept[0].Backup.BackupID)
	if err != nil || !ok {
		t.Fatalf("no bytes: %v", err)
	}
	r, err := file.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sealed, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := lantern.DecryptAppBytes(key, aFrostline, sealed); err != nil || string(got) != "lists, by Python" {
		t.Errorf("Go opened %q: %v", got, err)
	}

	ours := sealedFor(t, key, aFrostline, []byte("lists, by Go"))
	made := kept[0].Backup
	made.BackupID, made.Size, made.SHA256 = "b_go", int64(len(ours)), lantern.SHA256Hex(ours)
	if err := errors.Join(store.Keep(ctx, "lea", made, ours), store.Drop(ctx, "lea", []string{kept[0].Backup.BackupID})); err != nil {
		t.Fatal(err)
	}
	var read []struct {
		Seq     int64
		Entry   lantern.AppBackup
		Content string
	}
	if err := json.Unmarshal(python(t, "read", folder, secret), &read); err != nil {
		t.Fatal(err)
	}
	if len(read) != 2 || read[0].Content != "" || read[1].Content != "lists, by Go" || read[1].Seq != 3 ||
		read[1].Entry.BackupID != "b_go" || !strings.HasPrefix(read[1].Entry.Device, "Léa") {
		t.Errorf("Python reads %+v", read)
	}
}
