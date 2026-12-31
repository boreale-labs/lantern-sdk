// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fsx"
)

// The apps' own backups (SPEC.md § 9.5): what a homebrew holds of its user, encrypted on the device under a key this
// server never has. The server keeps the bytes as they come, once they say that they are encrypted and begin so.

// What a server's owner says of the family (Options.AppBackupsMode).
const (
	AppBackupsOff    = "off"    // at 0: its routes answer 404, and what was kept is neither given nor erased
	AppBackupsOpen   = "open"   // offered
	AppBackupsClosed = "closed" // no new one is taken; those kept are still listed, given and erased
)

// How a server may ask what a backup holds (Options.AppBackupParts, `limits.app_backup_parts`).
const (
	AppBackupPartsNone     = ""         // takes none of it, and erases what was kept
	AppBackupPartsOptional = "optional" // a client offers it
	AppBackupPartsProposed = "proposed" // a client may show it ticked
	AppBackupPartsRequired = "required" // no backup without it
)

var (
	appPartID  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	appVersion = regexp.MustCompile(`^[!-~]([ -~]{0,62}[!-~])?$`)
)

const appMagic = "LTNAPP01"

// appBackupID is the form of the ids this server gives, safe as file names.
var appBackupID = regexp.MustCompile(`^b_[A-Za-z0-9_-]{1,64}$`)

// AppBackupLimits are the limits of the apps' own backups: Size is the largest one (`limits.app_backup_size`, 1 to 64
// MiB), Kept how many are kept per homebrew, platform and device (`limits.app_backups_kept`), and Total the bytes one
// account keeps in all: 413 beyond, and nothing is dropped to make room. The zero value is 8 MiB, 10 and 256 MiB.
type AppBackupLimits struct {
	Size  int64
	Kept  int
	Total int64
}

func (l AppBackupLimits) withDefaults() (AppBackupLimits, error) {
	if l.Size == 0 {
		l.Size = 8 << 20
	}
	if l.Kept == 0 {
		l.Kept = 10
	}
	if l.Total == 0 {
		l.Total = 256 << 20
	}
	if l.Size < 1<<20 || l.Size > lantern.AppBackupMost || l.Kept < 1 || l.Total < l.Size {
		return l, errors.New("lantern: AppBackupLimits: Size 1 to 64 MiB, Kept 1 or more, Total Size or more (SPEC.md § 9.5)")
	}
	return l, nil
}

// StoredAppBackup is a backup as kept: its document, and Seq, its order, which the store gives and never gives again.
type StoredAppBackup struct {
	Seq    int64
	Backup lantern.AppBackup
}

// AppBackupStore is where a server keeps the apps' own backups. It keeps bytes and documents, and has nothing to open
// them with: the server does the protocol's work (what a backup begins with, the digests, the limits, the same bytes
// sent again, the oldest dropped), under its own lock. MemoryAppBackups holds them in memory, FileAppBackups in a folder.
type AppBackupStore interface {
	// Backups are the account's, of every homebrew, the oldest kept first.
	Backups(ctx context.Context, user string) ([]StoredAppBackup, error)
	// Archive is a backup's bytes, as sent; false when the account has none of that id.
	Archive(ctx context.Context, user, backupID string) (File, bool, error)
	// Keep keeps a new backup.
	Keep(ctx context.Context, user string, backup lantern.AppBackup, data []byte) error
	// Drop erases backups of the account, their bytes with them; an id it has not is nothing.
	Drop(ctx context.Context, user string, backupIDs []string) error
	// Forget erases every backup of an account (SPEC.md § 5.7).
	Forget(ctx context.Context, user string) error
	// ForgetParts erases the parts and versions kept of every backup, of every account; the backups stay
	// (SPEC.md § 9.5). A store that may not write what it holds (a newer schema) leaves it and returns nil.
	ForgetParts(ctx context.Context) error
}

// publicAppBackup is a backup as clients see it: without what another writer kept beside it.
func publicAppBackup(b lantern.AppBackup) lantern.AppBackup {
	b.Schema, b.Extra, b.Encryption.Extra = nil, nil, nil
	return b
}

// MemoryAppBackups is an AppBackupStore in memory.
type MemoryAppBackups struct {
	mu   sync.Mutex
	kept map[string][]memoryAppBackup
	seq  int64
}

type memoryAppBackup struct {
	stored StoredAppBackup
	data   []byte
}

// NewMemoryAppBackups is an empty store.
func NewMemoryAppBackups() *MemoryAppBackups {
	return &MemoryAppBackups{kept: map[string][]memoryAppBackup{}}
}

// Backups implements AppBackupStore.
func (m *MemoryAppBackups) Backups(_ context.Context, user string) ([]StoredAppBackup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]StoredAppBackup, 0, len(m.kept[user]))
	for _, b := range m.kept[user] {
		out = append(out, b.stored)
	}
	return out, nil
}

// Archive implements AppBackupStore.
func (m *MemoryAppBackups) Archive(_ context.Context, user, backupID string) (File, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.kept[user] {
		if b.stored.Backup.BackupID == backupID {
			return FileOfBytes(b.data), true, nil
		}
	}
	return File{}, false, nil
}

// Keep implements AppBackupStore.
func (m *MemoryAppBackups) Keep(_ context.Context, user string, backup lantern.AppBackup, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	m.kept[user] = append(m.kept[user], memoryAppBackup{StoredAppBackup{m.seq, publicAppBackup(backup)}, slices.Clone(data)})
	return nil
}

// Drop implements AppBackupStore.
func (m *MemoryAppBackups) Drop(_ context.Context, user string, backupIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kept[user] = slices.DeleteFunc(m.kept[user], func(b memoryAppBackup) bool {
		return slices.Contains(backupIDs, b.stored.Backup.BackupID)
	})
	return nil
}

// Forget implements AppBackupStore.
func (m *MemoryAppBackups) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kept, user)
	return nil
}

// ForgetParts implements AppBackupStore.
func (m *MemoryAppBackups) ForgetParts(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, kept := range m.kept {
		for i := range kept {
			kept[i].stored.Backup.Parts, kept[i].stored.Backup.AppVersion = nil, nil
		}
	}
	return nil
}

// FileAppBackups is an AppBackupStore in a folder, for one process: index.json (the backups' documents, with its
// `schema`) and data/<backup id>, the bytes as sent. The Python library's FileAppBackups opens the same folder.
//
// The index follows the rule of versioned formats: one of a newer `schema` than this package's reads as no backup at
// all and is never written over (every write then answers 503); one this package writes again keeps the keys it does
// not know, its own and each entry's.
type FileAppBackups struct {
	mu       sync.Mutex
	folder   string
	index    map[string]json.RawMessage // but its backups
	entries  []json.RawMessage
	writable bool
}

// OpenFileAppBackups opens the folder, which is made at the first backup. An error for an index that is not one.
func OpenFileAppBackups(folder string) (*FileAppBackups, error) {
	f := &FileAppBackups{folder: folder, writable: true, index: map[string]json.RawMessage{
		"schema": json.RawMessage(strconv.Itoa(lantern.Schema)), "count": json.RawMessage("0")}}
	doc, newer, err := readFolderIndex(f.path())
	if err != nil {
		return nil, err
	}
	if doc == nil || newer {
		f.writable = !newer
		return f, nil
	}
	if json.Unmarshal(doc["backups"], &f.entries) != nil {
		f.entries = nil
	}
	delete(doc, "backups")
	f.index = doc
	return f, nil
}

func (f *FileAppBackups) path() string { return filepath.Join(f.folder, "index.json") }

func (f *FileAppBackups) data(backupID string) string {
	return filepath.Join(f.folder, "data", backupID)
}

// commit writes the index with these entries, and holds them once they are written.
func (f *FileAppBackups) commit(entries []json.RawMessage, count json.RawMessage) error {
	doc := make(map[string]any, len(f.index)+1)
	for k, v := range f.index {
		doc[k] = v
	}
	doc["backups"], doc["count"] = orEmpty(entries), count
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := fsx.WriteFile(f.path(), raw, 0o600); err != nil {
		return err
	}
	f.entries, f.index["count"] = entries, count
	return nil
}

func (f *FileAppBackups) checkWritable() error {
	if f.writable {
		return nil
	}
	return newerIndex("the apps' backups")
}

// mine are the account's backups, with where each is in the index; what is no entry is passed over.
func (f *FileAppBackups) mine(user string) (at []int, found []StoredAppBackup) {
	for i, raw := range f.entries {
		var line map[string]json.RawMessage
		if json.Unmarshal(raw, &line) != nil || !ofUser(line, user) {
			continue
		}
		seq := integer(line["seq"])
		var backup lantern.AppBackup
		if seq == nil || json.Unmarshal(raw, &backup) != nil || !appBackupID.MatchString(backup.BackupID) {
			continue
		}
		at, found = append(at, i), append(found, StoredAppBackup{*seq, publicAppBackup(backup)})
	}
	return at, found
}

// Backups implements AppBackupStore.
func (f *FileAppBackups) Backups(_ context.Context, user string) ([]StoredAppBackup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.mine(user)
	return found, nil
}

// Archive implements AppBackupStore.
func (f *FileAppBackups) Archive(_ context.Context, user, backupID string) (File, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.mine(user)
	i := slices.IndexFunc(found, func(b StoredAppBackup) bool { return b.Backup.BackupID == backupID })
	if i < 0 {
		return File{}, false, nil
	}
	path := f.data(backupID)
	if info, err := os.Stat(path); errors.Is(err, os.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return File{}, false, nil
	} else if err != nil {
		return File{}, false, err
	}
	return File{Size: found[i].Backup.Size, SHA256: found[i].Backup.SHA256,
		Open: func() (io.ReadSeekCloser, error) { return os.Open(path) }}, true, nil
}

// Keep implements AppBackupStore.
func (f *FileAppBackups) Keep(_ context.Context, user string, backup lantern.AppBackup, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	if !appBackupID.MatchString(backup.BackupID) {
		return fmt.Errorf("lantern: %q is not a backup id", lantern.Clip(backup.BackupID, 40))
	}
	seq := int64(1)
	if last := integer(f.index["count"]); last != nil {
		seq = *last + 1
	}
	raw, err := json.Marshal(publicAppBackup(backup))
	if err != nil {
		return err
	}
	var line map[string]json.RawMessage
	if err := json.Unmarshal(raw, &line); err != nil {
		return err
	}
	owner, err := json.Marshal(user)
	if err != nil {
		return err
	}
	count := json.RawMessage(strconv.FormatInt(seq, 10))
	line["user"], line["seq"] = owner, count
	if raw, err = json.Marshal(line); err != nil {
		return err
	}
	if err := fsx.WriteFile(f.data(backup.BackupID), data, 0o600); err != nil {
		return err
	}
	if err := f.commit(append(slices.Clone(f.entries), raw), count); err != nil {
		_ = os.Remove(f.data(backup.BackupID)) // named by nothing
		return err
	}
	return nil
}

// Drop implements AppBackupStore.
func (f *FileAppBackups) Drop(_ context.Context, user string, backupIDs []string) error {
	return f.erase(user, func(id string) bool { return slices.Contains(backupIDs, id) })
}

// Forget implements AppBackupStore.
func (f *FileAppBackups) Forget(_ context.Context, user string) error {
	return f.erase(user, func(string) bool { return true })
}

// ForgetParts implements AppBackupStore.
func (f *FileAppBackups) ForgetParts(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.writable { // a newer writer's index is never written over
		return nil
	}
	entries, told := slices.Clone(f.entries), false
	for i, raw := range entries {
		var line map[string]json.RawMessage
		if json.Unmarshal(raw, &line) != nil {
			continue
		}
		_, parts := line["parts"]
		_, version := line["app_version"]
		if !parts && !version {
			continue
		}
		delete(line, "parts")
		delete(line, "app_version")
		left, err := json.Marshal(line)
		if err != nil {
			return err
		}
		entries[i], told = left, true
	}
	if !told {
		return nil
	}
	count := f.index["count"]
	if count == nil {
		count = json.RawMessage("0")
	}
	return f.commit(entries, count)
}

func (f *FileAppBackups) erase(user string, chosen func(backupID string) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkWritable(); err != nil {
		return err
	}
	gone := map[int]bool{}
	at, found := f.mine(user)
	for i, b := range found {
		if !chosen(b.Backup.BackupID) {
			continue
		}
		// the bytes first: a crash here leaves an entry to erase again, never bytes
		if err := os.Remove(f.data(b.Backup.BackupID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		gone[at[i]] = true
	}
	if len(gone) == 0 {
		return nil
	}
	left := make([]json.RawMessage, 0, len(f.entries))
	for i, raw := range f.entries {
		if !gone[i] {
			left = append(left, raw)
		}
	}
	count := f.index["count"]
	if count == nil {
		count = json.RawMessage("0")
	}
	return f.commit(left, count)
}

// setupAppBackups reads the options of the apps' own backups.
func (s *Server) setupAppBackups(opts Options) error {
	mode := opts.AppBackupsMode
	if mode == "" {
		mode = AppBackupsOff
	}
	if opts.AppBackups != nil {
		if opts.Accounts == nil {
			return errors.New("lantern: the apps' own backups belong to an account: they need Options.Accounts")
		}
		limits, err := opts.AppBackupLimits.withDefaults()
		if err != nil {
			return err
		}
		s.appBackups, s.appBackupLimits = opts.AppBackups, limits
	} else if opts.AppBackupLimits != (AppBackupLimits{}) {
		return errors.New("lantern: AppBackupLimits needs Options.AppBackups")
	}
	if err := s.SetAppBackupsMode(mode); err != nil {
		return err
	}
	return s.SetAppBackupParts(opts.AppBackupParts)
}

// AppBackupParts is how the server asks what an app's backup holds now: AppBackupPartsNone, AppBackupPartsOptional,
// AppBackupPartsProposed or AppBackupPartsRequired.
func (s *Server) AppBackupParts() string {
	asked, _ := s.appBackupParts.Load().(string)
	return asked
}

// SetAppBackupParts changes how the server asks what a backup holds, from the next request. AppBackupPartsNone takes
// none of it and erases the parts and versions the store kept, the backups staying (SPEC.md § 9.5); an error there
// means that some may be left: call it again.
func (s *Server) SetAppBackupParts(asked string) error {
	switch asked {
	case AppBackupPartsNone:
	case AppBackupPartsOptional, AppBackupPartsProposed, AppBackupPartsRequired:
		if s.appBackups == nil {
			return errors.New("lantern: AppBackupParts needs Options.AppBackups")
		}
	default:
		return fmt.Errorf("lantern: what a server asks of an app's backups is optional, proposed, required or nothing, not %q", asked)
	}
	s.appBackupsMu.Lock() // no backup is kept between the change and the erasure
	defer s.appBackupsMu.Unlock()
	s.appBackupParts.Store(asked)
	if asked == AppBackupPartsNone && s.appBackups != nil {
		return s.appBackups.ForgetParts(context.Background())
	}
	return nil
}

// appBackupTold reads Lantern-App-Backup-Parts and Lantern-App-Version, both or neither; 400 otherwise (L-9.5-37).
func appBackupTold(h http.Header) ([]string, *string, *Problem) {
	parts, version := h.Values("Lantern-App-Backup-Parts"), h.Values("Lantern-App-Version")
	if len(parts) == 0 && len(version) == 0 {
		return nil, nil, nil
	}
	ids := strings.Split(strings.Join(parts, ","), ",")
	ok := len(version) == 1 && appVersion.MatchString(version[0]) && len(ids) <= 32
	for i := range ids {
		ids[i] = strings.Trim(ids[i], " \t")
		ok = ok && appPartID.MatchString(ids[i]) && !slices.Contains(ids[:i], ids[i])
	}
	if !ok {
		return nil, nil, badRequest("Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with " +
			"Lantern-App-Version, 1 to 64 printable characters (SPEC.md § 9.5).")
	}
	return ids, &version[0], nil
}

// AppBackupsMode is what the owner says of the apps' own backups now: AppBackupsOff, AppBackupsOpen or AppBackupsClosed.
func (s *Server) AppBackupsMode() string { return s.appBackupsMode.Load().(string) }

// SetAppBackupsMode turns the family on, closes it to new backups or turns it off, from the next request. Turned off, it
// gives nothing of what it keeps, and erases nothing of it: that is the owner's choice (SPEC.md § 9.5).
func (s *Server) SetAppBackupsMode(mode string) error {
	switch mode {
	case AppBackupsOff:
	case AppBackupsOpen, AppBackupsClosed:
		if s.appBackups == nil {
			return errors.New("lantern: the apps' own backups need Options.AppBackups")
		}
	default:
		return fmt.Errorf("lantern: the mode of the apps' own backups is off, open or closed, not %q", mode)
	}
	s.appBackupsMode.Store(mode)
	return nil
}

// announceAppBackups gives the limits of a family offered to the caller (L-9.5-7).
func (s *Server) announceAppBackups(limits *lantern.Limits) {
	limits.AppBackupSize, limits.AppBackupsKept = ptr(s.appBackupLimits.Size), ptr(int64(s.appBackupLimits.Kept))
	if s.AppBackupsMode() == AppBackupsClosed {
		limits.AppBackupsNew = ptr(false)
	}
	if asked := s.AppBackupParts(); asked != AppBackupPartsNone {
		limits.AppBackupParts = &asked
	}
}

func homebrewArg(id string) *Problem {
	if !lantern.IsHomebrewID(id) {
		return badRequest("Not a homebrew's id (SPEC.md § 8.1).")
	}
	return nil
}

// appBackupsOf are the caller's account's, the oldest first, of a homebrew and a platform or of every one (""). Called
// under the lock of the apps' backups.
func (s *Server) appBackupsOf(r *http.Request, homebrew, platform string) ([]StoredAppBackup, error) {
	all, err := s.appBackups.Backups(r.Context(), callerOf(r).name)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(b StoredAppBackup) bool {
		return (homebrew != "" && b.Backup.Homebrew != homebrew) || (platform != "" && b.Backup.Platform != platform)
	}), nil
}

// handleAppBackups is GET <base>/v1/app-backups?homebrew=&platform= (SPEC.md § 9.5): the account's, newest first.
func (s *Server) handleAppBackups(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	homebrew := q["homebrew"]
	if homebrew != "" {
		if p := homebrewArg(homebrew); p != nil {
			return p
		}
	}
	s.appBackupsMu.Lock()
	found, err := s.appBackupsOf(r, homebrew, platform)
	s.appBackupsMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	pg, p := adminPage(s, r, found, func(b StoredAppBackup) sortKey { return sortKey{-b.Seq} },
		scope("app-backups", callerOf(r).name, homebrew, platform))
	if p != nil {
		return p
	}
	items := make([]lantern.AppBackup, 0, len(pg.items))
	for _, b := range pg.items {
		items = append(items, b.Backup)
	}
	out := lantern.AppBackups{Schema: lantern.Schema, Items: items, Total: ptr(int64(pg.total))}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleAppBackupPost is POST <base>/v1/app-backups/{homebrew}: keeps a backup as sent (L-9.5-8), once it says that it is
// encrypted and begins so. What an app sends in clear by mistake is not kept, nor said back (L-9.5-5).
func (s *Server) handleAppBackupPost(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	homebrew := argsOf(r)[0]
	if p := homebrewArg(homebrew); p != nil {
		return p
	}
	if s.AppBackupsMode() != AppBackupsOpen {
		return closedToAppBackups()
	}
	platform, p := platformOf(r, q, true)
	if p != nil {
		return p
	}
	announced, p := announcedDigest(r, "§ 9.5")
	if p != nil {
		return p
	}
	scheme, keyID := encryptionField(r.Header.Get("Lantern-Save-Encryption"))
	if scheme != lantern.AppScheme || !keyIDForm.MatchString(keyID) {
		return badRequest("An app's backup is encrypted, and says so: Lantern-Save-Encryption: " + lantern.AppScheme +
			"; key_id=<16 hex digits> (SPEC.md § 9.5).")
	}
	var parts []string
	var version *string
	if asked := s.AppBackupParts(); asked != AppBackupPartsNone { // otherwise ignored (L-9.5-35)
		if parts, version, p = appBackupTold(r.Header); p != nil {
			return p
		}
		if parts == nil && asked == AppBackupPartsRequired { // L-9.5-33
			return NewProblem(403, "forbidden", "This server keeps a backup of an app only when it is told what kinds "+
				"of data it holds: allow it in the app, or update the app.")
		}
	}
	size := s.appBackupLimits.Size
	data, p := readBytes(r, size, "An app's backup is "+strconv.FormatInt(size, 10)+" bytes at most here.")
	if p != nil {
		return p
	}
	if lantern.SHA256Hex(data) != announced {
		return digestMismatch("The body does not match its Content-Digest.")
	}
	if len(data) < lantern.AppBackupLeast || !bytes.Equal(data[:16], append([]byte(appMagic), keyIDBytes(keyID)...)) {
		return badRequest("An app's backup begins with " + appMagic + " and its key id; this one was not kept.")
	}
	c := callerOf(r)
	device := c.device
	if device == "" {
		device = c.deviceID
	}
	return s.keepAppBackup(w, r, lantern.AppBackup{Platform: platform, Homebrew: homebrew, BackupID: randomID("b_", 9),
		Size: int64(len(data)), SHA256: announced, Device: device, DeviceID: c.deviceID,
		Encryption: lantern.AppEncryption{Scheme: lantern.AppScheme, KeyID: keyID},
		Parts:      parts, AppVersion: version}, data)
}

func closedToAppBackups() *Problem {
	return NewProblem(403, "forbidden", "This server takes no new backup of an app; those it has can be read and erased.")
}

func (s *Server) keepAppBackup(w http.ResponseWriter, r *http.Request, backup lantern.AppBackup, data []byte) *Problem {
	ctx, owner := r.Context(), callerOf(r).name
	s.appBackupsMu.Lock()
	defer s.appBackupsMu.Unlock()
	// The body took its time: the account may have been deleted since, what it kept with it, or the family closed.
	switch user, err := s.accounts.User(ctx, owner); {
	case err != nil:
		return s.fail(r, err)
	case user == nil:
		return unauthorized("This account is gone.", true)
	case s.AppBackupsMode() != AppBackupsOpen:
		return closedToAppBackups()
	}
	if s.AppBackupParts() == AppBackupPartsNone { // asked no more while the body came (L-9.5-36)
		backup.Parts, backup.AppVersion = nil, nil
	}
	all, err := s.appBackups.Backups(ctx, owner)
	if err != nil {
		return s.fail(r, err)
	}
	var same []lantern.AppBackup // of that homebrew, platform and device, the oldest first
	held := backup.Size
	for _, b := range all {
		held += b.Backup.Size
		if b.Backup.Homebrew == backup.Homebrew && b.Backup.Platform == backup.Platform && b.Backup.DeviceID == backup.DeviceID {
			same = append(same, b.Backup)
		}
	}
	for _, b := range same {
		if b.SHA256 == backup.SHA256 { // the client did not get the answer (L-9.5-9)
			b.Schema = ptr(int64(lantern.Schema))
			s.writeJSON(w, r, http.StatusOK, b)
			return nil
		}
	}
	var going []string // L-9.5-10
	for _, b := range same[:max(0, len(same)+1-s.appBackupLimits.Kept)] {
		going, held = append(going, b.BackupID), held-b.Size
	}
	if held > s.appBackupLimits.Total {
		return NewProblem(413, "too_large", "An account keeps "+strconv.FormatInt(s.appBackupLimits.Total, 10)+
			" bytes of apps' backups here: erase some.")
	}
	backup.Created = utc(s.now())
	if err := s.appBackups.Keep(ctx, owner, backup, data); err != nil {
		return s.fail(r, err)
	}
	if len(going) > 0 {
		if err := s.appBackups.Drop(ctx, owner, going); err != nil {
			return s.fail(r, err)
		}
	}
	backup.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, backup)
	return nil
}

// handleAppBackupsErase is DELETE <base>/v1/app-backups/{homebrew}: every one of a homebrew's, from every device, 204
// even when there was none.
func (s *Server) handleAppBackupsErase(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	homebrew := argsOf(r)[0]
	if p := homebrewArg(homebrew); p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	s.appBackupsMu.Lock()
	defer s.appBackupsMu.Unlock()
	found, err := s.appBackupsOf(r, homebrew, platform)
	if err != nil {
		return s.fail(r, err)
	}
	if len(found) > 0 {
		gone := make([]string, 0, len(found))
		for _, b := range found {
			gone = append(gone, b.Backup.BackupID)
		}
		if err := s.appBackups.Drop(r.Context(), callerOf(r).name, gone); err != nil {
			return s.fail(r, err)
		}
	}
	return noContent(w, r)
}

// handleAppBackupOne is GET, HEAD and DELETE <base>/v1/app-backups/{homebrew}/{backup_id}.
func (s *Server) handleAppBackupOne(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	args := argsOf(r)
	homebrew, backupID, owner := args[0], args[1], callerOf(r).name
	if p := homebrewArg(homebrew); p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	s.appBackupsMu.Lock()
	found, err := s.appBackupsOf(r, homebrew, platform)
	var file File
	ok := err == nil && slices.ContainsFunc(found, func(b StoredAppBackup) bool { return b.Backup.BackupID == backupID })
	switch {
	case !ok:
	case r.Method == http.MethodDelete:
		err = s.appBackups.Drop(r.Context(), owner, []string{backupID})
	default:
		file, ok, err = s.appBackups.Archive(r.Context(), owner, backupID)
	}
	s.appBackupsMu.Unlock()
	switch {
	case err != nil:
		return s.fail(r, err)
	case !ok: // erased, it is not there at once (L-9.5-11)
		return NotFound("No such backup.")
	case r.Method == http.MethodDelete:
		return noContent(w, r)
	}
	return s.serveFile(w, r, file)
}
