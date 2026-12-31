// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fsx"
)

// The forms of the ids this server gives, safe as file names.
var (
	saveIDForm   = regexp.MustCompile(`^s_[A-Za-z0-9_-]{1,64}$`)
	uploadIDForm = regexp.MustCompile(`^u_[A-Za-z0-9_-]{1,64}$`)
)

// errNoUpload is an upload that is not there, or no longer.
var errNoUpload = errors.New("lantern: no such upload")

// FileSaves is a SaveStore in a folder, for one process: index.json (the backups' documents and the uploads under way,
// with its `schema`), archives/<save id> and uploads/<upload id>, the bytes as they came. The Python library's
// FileSaveStore opens the same folder.
//
// The index follows the rule of versioned formats: one of a newer `schema` than this package's reads as no backup at
// all and is never written over (every write then answers 503); one this package writes again keeps the keys it does
// not know, its own and each entry's.
type FileSaves struct {
	mu       sync.Mutex
	folder   string
	index    map[string]json.RawMessage // but its saves and its uploads
	entries  []json.RawMessage
	sessions map[string]json.RawMessage
	writable bool
}

var _ LineageSaveStore = (*FileSaves)(nil)

// fileSession is an upload as the index has it, under its id.
type fileSession struct {
	User    string       `json:"user"`
	Save    lantern.Save `json:"save"`
	Expires string       `json:"expires"`
	Device  string       `json:"device_id,omitempty"`
}

// OpenFileSaves opens the folder, which is made at the first backup. An error for an index that is not one.
func OpenFileSaves(folder string) (*FileSaves, error) {
	f := &FileSaves{folder: folder, writable: true, index: map[string]json.RawMessage{
		"schema": json.RawMessage(strconv.Itoa(lantern.Schema))}}
	doc, newer, err := readFolderIndex(f.path())
	if err != nil {
		return nil, err
	}
	if doc == nil || newer {
		f.writable = !newer
		return f, nil
	}
	if json.Unmarshal(doc["saves"], &f.entries) != nil {
		f.entries = nil
	}
	if json.Unmarshal(doc["uploads"], &f.sessions) != nil {
		f.sessions = nil
	}
	delete(doc, "saves")
	delete(doc, "uploads")
	f.index = doc
	return f, nil
}

func (f *FileSaves) path() string { return filepath.Join(f.folder, "index.json") }

func (f *FileSaves) archive(saveID string) string { return filepath.Join(f.folder, "archives", saveID) }

func (f *FileSaves) part(uploadID string) string { return filepath.Join(f.folder, "uploads", uploadID) }

// commit writes the index with these entries and sessions, and holds them once they are written.
func (f *FileSaves) commit(entries []json.RawMessage, sessions map[string]json.RawMessage) error {
	doc := make(map[string]any, len(f.index)+2)
	for k, v := range f.index {
		doc[k] = v
	}
	if sessions == nil {
		sessions = map[string]json.RawMessage{}
	}
	doc["saves"], doc["uploads"] = orEmpty(entries), sessions
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := fsx.WriteFile(f.path(), raw, 0o600); err != nil {
		return err
	}
	f.entries, f.sessions = entries, sessions
	return nil
}

func (f *FileSaves) checkWritable() error {
	if f.writable {
		return nil
	}
	return newerIndex("the saves")
}

// publicSave is a backup as clients see it: without what another writer kept beside it.
func publicSave(s lantern.Save) lantern.Save {
	s.Schema, s.Extra = nil, nil
	if s.Encryption != nil {
		s.Encryption = &lantern.Encryption{Scheme: s.Encryption.Scheme, KeyID: s.Encryption.KeyID}
	}
	return s
}

// mine are the account's backups, with where each is in the index; what is no entry is passed over.
func (f *FileSaves) mine(user string) (at []int, found []lantern.Save) {
	for i, raw := range f.entries {
		var line map[string]json.RawMessage
		var save lantern.Save
		if json.Unmarshal(raw, &line) != nil || !ofUser(line, user) || json.Unmarshal(raw, &save) != nil ||
			!saveIDForm.MatchString(save.SaveID) {
			continue
		}
		at, found = append(at, i), append(found, publicSave(save))
	}
	return at, found
}

// with is the entries and one more, of user.
func (f *FileSaves) with(user string, save lantern.Save) ([]json.RawMessage, error) {
	raw, err := json.Marshal(publicSave(save))
	if err != nil {
		return nil, err
	}
	var line map[string]json.RawMessage
	if err := json.Unmarshal(raw, &line); err != nil {
		return nil, err
	}
	if line["user"], err = json.Marshal(user); err != nil {
		return nil, err
	}
	if raw, err = json.Marshal(line); err != nil {
		return nil, err
	}
	return append(slices.Clone(f.entries), raw), nil
}

// Saves implements SaveStore.
func (f *FileSaves) Saves(_ context.Context, user string) ([]lantern.Save, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.mine(user)
	return found, nil
}

// Archive implements SaveStore.
func (f *FileSaves) Archive(_ context.Context, user, saveID string) (File, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.mine(user)
	i := slices.IndexFunc(found, func(s lantern.Save) bool { return s.SaveID == saveID })
	if i < 0 {
		return File{}, false, nil
	}
	path := f.archive(saveID)
	if info, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return File{}, false, nil
	} else if err != nil {
		return File{}, false, err
	}
	return File{Size: found[i].Size, SHA256: found[i].SHA256, ContentType: saveType(found[i]),
		Open: func() (io.ReadSeekCloser, error) { return os.Open(path) }}, true, nil
}

// Keep implements SaveStore.
func (f *FileSaves) Keep(_ context.Context, user string, save lantern.Save, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, err := f.adding(user, save)
	if err != nil {
		return err
	}
	if err := fsx.WriteFile(f.archive(save.SaveID), data, 0o600); err != nil {
		return err
	}
	if err := f.commit(entries, f.sessions); err != nil {
		_ = os.Remove(f.archive(save.SaveID)) // named by nothing
		return err
	}
	return nil
}

// adding is the entries with a new backup, once it is known that it can be kept.
func (f *FileSaves) adding(user string, save lantern.Save) ([]json.RawMessage, error) {
	if err := f.checkWritable(); err != nil {
		return nil, err
	}
	if !saveIDForm.MatchString(save.SaveID) {
		return nil, fmt.Errorf("lantern: %q is not a save id", lantern.Clip(save.SaveID, 40))
	}
	return f.with(user, save)
}

// KeepSender implements LineageSaveStore: the entry's `device_id`, as Python's store has it.
func (f *FileSaves) KeepSender(_ context.Context, user, saveID, device string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	at, found := f.mine(user)
	i := slices.IndexFunc(found, func(s lantern.Save) bool { return s.SaveID == saveID })
	if i < 0 {
		return nil
	}
	var line map[string]json.RawMessage
	if err := json.Unmarshal(f.entries[at[i]], &line); err != nil {
		return err
	}
	raw, err := json.Marshal(device)
	if err != nil {
		return err
	}
	line["device_id"] = raw
	if raw, err = json.Marshal(line); err != nil {
		return err
	}
	entries := slices.Clone(f.entries)
	entries[at[i]] = raw
	return f.commit(entries, f.sessions)
}

// Senders implements LineageSaveStore.
func (f *FileSaves) Senders(_ context.Context, user string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	at, found := f.mine(user)
	for i, save := range found {
		var line struct {
			Device string `json:"device_id"`
		}
		if json.Unmarshal(f.entries[at[i]], &line) == nil && line.Device != "" {
			out[save.SaveID] = line.Device
		}
	}
	return out, nil
}

// Drop implements SaveStore.
func (f *FileSaves) Drop(_ context.Context, user, saveID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return false, err
	}
	left, err := f.erase(user, func(id string) bool { return id == saveID })
	if err != nil || len(left) == len(f.entries) {
		return false, err
	}
	return true, f.commit(left, f.sessions)
}

// erase removes the bytes of the account's backups that are chosen, and gives the entries left. The bytes first: a crash
// before the index is written leaves an entry to erase again, never bytes.
func (f *FileSaves) erase(user string, chosen func(saveID string) bool) ([]json.RawMessage, error) {
	gone := map[int]bool{}
	at, found := f.mine(user)
	for i, save := range found {
		if !chosen(save.SaveID) {
			continue
		}
		if err := remove(f.archive(save.SaveID)); err != nil {
			return nil, err
		}
		gone[at[i]] = true
	}
	left := make([]json.RawMessage, 0, len(f.entries))
	for i, raw := range f.entries {
		if !gone[i] {
			left = append(left, raw)
		}
	}
	return left, nil
}

// remove removes a file, which may be gone already.
func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// session is the upload id, with the bytes held now; nil when there is none that can be read.
func (f *FileSaves) session(id string) (*UploadSession, error) {
	var kept fileSession
	raw, there := f.sessions[id]
	if !there || !uploadIDForm.MatchString(id) || json.Unmarshal(raw, &kept) != nil || kept.User == "" || kept.Save.Platform == "" {
		return nil, nil
	}
	expires, err := time.Parse(time.RFC3339, kept.Expires)
	if err != nil {
		return nil, nil
	}
	session := &UploadSession{ID: id, User: kept.User, Save: publicSave(kept.Save), Expires: expires.UTC(), Device: kept.Device}
	switch info, err := os.Lstat(f.part(id)); {
	case err == nil:
		session.Offset = info.Size()
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return session, nil
}

// OpenUpload implements SaveStore.
func (f *FileSaves) OpenUpload(_ context.Context, session UploadSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	if !uploadIDForm.MatchString(session.ID) {
		return fmt.Errorf("lantern: %q is not an upload id", lantern.Clip(session.ID, 40))
	}
	raw, err := json.Marshal(fileSession{session.User, publicSave(session.Save), utc(session.Expires), session.Device})
	if err != nil {
		return err
	}
	if err := fsx.WriteFile(f.part(session.ID), nil, 0o600); err != nil {
		return err
	}
	sessions := maps.Clone(f.sessions)
	if sessions == nil {
		sessions = map[string]json.RawMessage{}
	}
	sessions[session.ID] = raw
	if err := f.commit(f.entries, sessions); err != nil {
		_ = os.Remove(f.part(session.ID)) // named by nothing
		return err
	}
	return nil
}

// Upload implements SaveStore.
func (f *FileSaves) Upload(_ context.Context, id string) (*UploadSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.session(id)
}

// Uploads implements SaveStore.
func (f *FileSaves) Uploads(context.Context) ([]UploadSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []UploadSession
	for id := range f.sessions {
		session, err := f.session(id)
		if err != nil {
			return nil, err
		}
		if session != nil {
			out = append(out, *session)
		}
	}
	return out, nil
}

// openPart opens the bytes of an upload under way, to add to them or to keep them.
func (f *FileSaves) openPart(id string) (part *os.File, session *UploadSession, err error) {
	if err := f.checkWritable(); err != nil {
		return nil, nil, err
	}
	if session, err = f.session(id); err != nil {
		return nil, nil, err
	}
	if session == nil {
		return nil, nil, errNoUpload
	}
	part, err = fsx.OpenPart(f.part(id), 0o600, false)
	return part, session, err
}

// Append implements SaveStore.
func (f *FileSaves) Append(_ context.Context, id string, data []byte) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	part, session, err := f.openPart(id)
	if err != nil {
		return 0, err
	}
	if _, err := part.WriteAt(data, session.Offset); err != nil {
		// what was written of the chunk goes: the client sends it again, whole
		return 0, errors.Join(err, part.Truncate(session.Offset), part.Close())
	}
	return session.Offset + int64(len(data)), part.Close()
}

// UploadDigest implements SaveStore. The bytes are read without holding up the store.
func (f *FileSaves) UploadDigest(_ context.Context, id string) (string, []byte, error) {
	f.mu.Lock()
	session, err := f.session(id)
	var part *os.File
	if err == nil && session == nil {
		err = errNoUpload
	}
	if err == nil {
		part, err = os.Open(f.part(id))
	}
	f.mu.Unlock()
	if err != nil {
		return "", nil, err
	}
	defer part.Close()
	head := make([]byte, 16)
	n, err := io.ReadFull(part, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", nil, err
	}
	digest := sha256.New()
	digest.Write(head[:n])
	if _, err := io.Copy(digest, part); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(digest.Sum(nil)), head[:n], nil
}

// KeepUpload implements SaveStore.
func (f *FileSaves) KeepUpload(_ context.Context, id string, save lantern.Save) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	part, session, err := f.openPart(id)
	if err != nil {
		return err
	}
	entries, err := f.adding(session.User, save)
	if err == nil {
		err = os.MkdirAll(filepath.Join(f.folder, "archives"), 0o755)
	}
	if err != nil {
		return errors.Join(err, part.Close())
	}
	kept := f.archive(save.SaveID)
	if err := fsx.Commit(part, f.part(id), kept); err != nil {
		return err
	}
	sessions := maps.Clone(f.sessions)
	delete(sessions, id)
	if err := f.commit(entries, sessions); err != nil {
		_ = os.Rename(kept, f.part(id)) // the upload stands as it was
		return err
	}
	return nil
}

// Abandon implements SaveStore.
func (f *FileSaves) Abandon(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	if _, there := f.sessions[id]; !there {
		return nil
	}
	if uploadIDForm.MatchString(id) {
		if err := remove(f.part(id)); err != nil {
			return err
		}
	}
	sessions := maps.Clone(f.sessions)
	delete(sessions, id)
	return f.commit(f.entries, sessions)
}

// Forget implements SaveStore.
func (f *FileSaves) Forget(_ context.Context, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	left, err := f.erase(user, func(string) bool { return true })
	if err != nil {
		return err
	}
	sessions := maps.Clone(f.sessions)
	for id, raw := range f.sessions {
		var line map[string]json.RawMessage
		if json.Unmarshal(raw, &line) != nil || !ofUser(line, user) {
			continue
		}
		if uploadIDForm.MatchString(id) {
			if err := remove(f.part(id)); err != nil {
				return err
			}
		}
		delete(sessions, id)
	}
	if len(left) == len(f.entries) && len(sessions) == len(f.sessions) {
		return nil
	}
	return f.commit(left, sessions)
}
