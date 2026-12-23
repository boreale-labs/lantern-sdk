// SPDX-License-Identifier: MIT

package server_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func TestTheOtherStoresInMemory(t *testing.T) {
	storetest.Accounts(t, server.NewMemoryAccounts())
	storetest.Requests(t, server.NewMemoryRequests())
	storetest.Sync(t, server.NewMemorySync(3))
	storetest.Saves(t, server.NewMemorySaves())
}

func openSaves(t *testing.T, folder string) *server.FileSaves {
	t.Helper()
	store, err := server.OpenFileSaves(folder)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func aSave(id, data string) lantern.Save {
	return lantern.Save{Platform: "switch", TitleID: lumen, SaveID: id, Created: "2026-11-07T11:00:00Z", Size: int64(len(data)),
		SHA256: lantern.SHA256Hex([]byte(data))}
}

func TestSavesInAFolder(t *testing.T) { storetest.Saves(t, openSaves(t, t.TempDir())) }

func TestSavesFolderKeepsWhatItDoesNotKnow(t *testing.T) {
	ctx, folder := t.Context(), filepath.Join(t.TempDir(), "saves")
	store := openSaves(t, folder)
	upload := server.UploadSession{ID: "u_1", User: "lea", Save: aSave("s_u", "part"), Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	_, err := store.Uploads(ctx)
	if err := errors.Join(err, store.Keep(ctx, "lea", aSave("s_1", "one"), []byte("one")), store.OpenUpload(ctx, upload)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(ctx, "u_1", []byte("pa")); err != nil {
		t.Fatal(err)
	}
	doc := readIndex(t, folder)
	entries := doc["saves"].([]any)
	entries[0].(map[string]any)["colour"] = "amber"
	doc["later"], doc["saves"] = map[string]any{"a": 1}, append(entries, "not an entry",
		map[string]any{"user": "lea", "save_id": "../../index.json", "platform": "switch"})
	doc["uploads"].(map[string]any)["../index.json"] = doc["uploads"].(map[string]any)["u_1"]
	doc["uploads"].(map[string]any)["u_odd"] = map[string]any{"user": "ada", "expires": "tomorrow"}
	raw, _ := json.Marshal(doc)
	writeIndex(t, folder, string(raw))

	store = openSaves(t, folder)
	if kept, err := store.Saves(ctx, "lea"); err != nil || !reflect.DeepEqual(kept, []lantern.Save{aSave("s_1", "one")}) {
		t.Fatalf("after a restart: %+v %v", kept, err)
	}
	// the upload goes on from where it was
	if all, err := store.Uploads(ctx); err != nil || len(all) != 1 || all[0].Offset != 2 {
		t.Fatalf("after a restart: %+v %v", all, err)
	}
	if at, err := store.Append(ctx, "u_1", []byte("rt")); err != nil || at != 4 {
		t.Fatal(at, err)
	}
	if err := store.KeepUpload(ctx, "u_1", aSave("s_2", "part")); err != nil {
		t.Fatal(err)
	}
	doc = readIndex(t, folder)
	entries = doc["saves"].([]any)
	if doc["later"] == nil || len(entries) != 4 || entries[0].(map[string]any)["colour"] != "amber" || entries[1] != "not an entry" || len(doc["uploads"].(map[string]any)) != 2 {
		t.Errorf("not kept: %v", doc)
	}
	if raw, err := os.ReadFile(filepath.Join(folder, "archives", "s_2")); err != nil || string(raw) != "part" {
		t.Errorf("%q %v", raw, err)
	}
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"archives", "uploads"} {
		if left, err := os.ReadDir(filepath.Join(folder, name)); err != nil || len(left) != 0 {
			t.Errorf("left in %s: %v %v", name, left, err)
		}
	}
	readIndex(t, folder) // which the odd names did not take
	for _, id := range []string{"../index.json", "s_", "", "s_a/b"} {
		if store.Keep(ctx, "lea", aSave(id, "one"), []byte("one")) == nil {
			t.Errorf("kept as %q", id)
		}
		upload.ID = strings.Replace(id, "s_", "u_", 1)
		if store.OpenUpload(ctx, upload) == nil {
			t.Errorf("opened as %q", upload.ID)
		}
	}
}

func TestSavesIndexOfANewerSchema(t *testing.T) {
	const newer = `{"schema": 2, "saves": {"in": "another form"}}`
	ctx, folder := t.Context(), t.TempDir()
	writeIndex(t, folder, newer)
	store := openSaves(t, folder)
	if kept, err := store.Saves(ctx, "lea"); err != nil || len(kept) != 0 {
		t.Errorf("%+v %v", kept, err)
	}
	_, dropped := store.Drop(ctx, "lea", "s_1")
	_, appended := store.Append(ctx, "u_1", []byte("x"))
	for what, err := range map[string]error{
		"kept": store.Keep(ctx, "lea", aSave("s_1", "one"), []byte("one")), "dropped": dropped, "appended": appended,
		"opened":    store.OpenUpload(ctx, server.UploadSession{ID: "u_1", User: "lea", Save: aSave("s_1", "one")}),
		"abandoned": store.Abandon(ctx, "u_1"), "forgotten": store.Forget(ctx, "lea"),
	} {
		var p *server.Problem
		if !errors.As(err, &p) || p.Status != http.StatusServiceUnavailable || p.Header.Get("Retry-After") == "" {
			t.Errorf("%s: %v", what, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(folder, "index.json"))
	if left, err := os.ReadDir(folder); string(raw) != newer || err != nil || len(left) != 1 {
		t.Errorf("written: %s %v", raw, left)
	}
}

func TestSavesIndexThatIsNone(t *testing.T) {
	for _, text := range []string{"{", "[]", "null", "{}", `{"schema": true}`} {
		folder := t.TempDir()
		writeIndex(t, folder, text)
		if _, err := server.OpenFileSaves(folder); err == nil || !strings.Contains(err.Error(), "index.json") {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// A write that fails leaves what was there: the bytes that nothing names go, and an upload can end later.
func TestSavesWhoseIndexCannotBeWritten(t *testing.T) {
	ctx, folder := t.Context(), t.TempDir()
	store := openSaves(t, folder)
	upload := server.UploadSession{ID: "u_1", User: "lea", Save: aSave("s_u", "part"), Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := store.OpenUpload(ctx, upload); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(ctx, "u_1", []byte("part")); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(folder, "index.json")
	if err := errors.Join(os.Remove(index), os.MkdirAll(filepath.Join(index, "in the way"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if store.Keep(ctx, "lea", aSave("s_1", "one"), []byte("one")) == nil || store.KeepUpload(ctx, "u_1", aSave("s_2", "part")) == nil {
		t.Error("kept without an index")
	}
	if left, err := os.ReadDir(filepath.Join(folder, "archives")); err != nil || len(left) != 0 {
		t.Errorf("bytes that nothing names: %v %v", left, err)
	}
	if err := os.RemoveAll(index); err != nil {
		t.Fatal(err)
	}
	if err := store.KeepUpload(ctx, "u_1", aSave("s_2", "part")); err != nil {
		t.Error(err)
	}
	kept, err := openSaves(t, folder).Saves(ctx, "lea")
	if err != nil || !slices.ContainsFunc(kept, func(s lantern.Save) bool { return s.SaveID == "s_2" }) {
		t.Errorf("%+v %v", kept, err)
	}
}

// Bytes that are gone, or a link in their place, are no backup.
func TestSavesWhoseBytesAreGone(t *testing.T) {
	ctx, folder := t.Context(), t.TempDir()
	store := openSaves(t, folder)
	if err := store.Keep(ctx, "lea", aSave("s_1", "one"), []byte("one")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, "archives", "s_1")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, there, err := store.Archive(ctx, "lea", "s_1"); there || err != nil {
		t.Error(there, err)
	}
	if err := os.Symlink(filepath.Join(folder, "index.json"), path); err == nil { // not on every Windows
		if _, there, err := store.Archive(ctx, "lea", "s_1"); there || err != nil {
			t.Error("through a link", there, err)
		}
	}
	if gone, err := store.Drop(ctx, "lea", "s_1"); err != nil || !gone {
		t.Error(gone, err)
	}
}
