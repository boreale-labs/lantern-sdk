// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// An app's own backups (SPEC.md § 9.5): what a homebrew holds of its user, encrypted on the device with the save key of
// § 9.4. The server gets bytes it cannot read, the scheme and the key's id, and nothing else about them (L-9.5-3). Ask
// the user before the first one, naming the server (L-9.5-12), and before a restored one replaces anything (L-9.5-18).

func appBackupPath(homebrew, backupID string) (string, error) {
	if !lantern.IsHomebrewID(homebrew) {
		return "", fmt.Errorf("lantern: %q is not a homebrew's id", lantern.Clip(homebrew, 40))
	}
	path := "/app-backups/" + url.PathEscape(homebrew)
	if backupID == "" {
		return path, nil
	}
	return path + "/" + url.PathEscape(backupID), nil
}

func appBackupOne(backup *lantern.AppBackup) (string, error) {
	switch {
	case backup == nil:
		return "", errors.New("lantern: no backup named")
	case !lantern.CoreIDPattern.MatchString(backup.BackupID):
		return "", &lantern.DocumentError{Where: "app backup", Reason: "a backup id that is not of the form"}
	}
	return appBackupPath(backup.Homebrew, backup.BackupID)
}

func platformQuery(platform string) (url.Values, error) {
	q := url.Values{}
	if platform != "" {
		if !lantern.IsPlatform(platform) {
			return nil, fmt.Errorf("lantern: %q is not a platform", lantern.Clip(platform, 40))
		}
		q.Set("platform", platform)
	}
	return q, nil
}

func appBackupsQuery(homebrew, platform string) (url.Values, error) {
	q, err := platformQuery(platform)
	if err != nil {
		return nil, err
	}
	if homebrew != "" {
		if _, err := appBackupPath(homebrew, ""); err != nil {
			return nil, err
		}
		q.Set("homebrew", homebrew)
	}
	return q, nil
}

// AppBackups lists the account's own, newest first, page after page: those of one homebrew, or of every one when it is
// "", on platform ("" for the client's, or every one when it has none).
func (c *Client) AppBackups(ctx context.Context, homebrew, platform string) iter.Seq2[*lantern.AppBackup, error] {
	q, err := appBackupsQuery(homebrew, platform)
	if err != nil {
		return func(yield func(*lantern.AppBackup, error) bool) { yield(nil, err) }
	}
	return adminList(c, ctx, "app backups", "/app-backups", q, func(p *lantern.AppBackups) ([]lantern.AppBackup, *string) { return p.Items, p.Next })
}

// AppBackupsPage is one page of AppBackups: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) AppBackupsPage(ctx context.Context, homebrew, platform string, pageSize int, cursor string) (*lantern.AppBackups, error) {
	q, err := appBackupsQuery(homebrew, platform)
	if err != nil {
		return nil, err
	}
	return onePage[lantern.AppBackups](c, ctx, "app backups", "/app-backups", q, pageSize, cursor)
}

// AppBackupsOpen is whether the server takes new backups of an app from this account: false where the family is absent
// (offer nothing, L-9.5-2), and where it is closed to new ones, which Offers(ctx, "app_backups") tells apart: those kept
// can then still be restored and erased (L-9.5-23).
func (c *Client) AppBackupsOpen(ctx context.Context) (bool, error) {
	offered, err := c.Offers(ctx, "app_backups")
	if err != nil || !offered {
		return false, err
	}
	limits := c.Hello().Limits
	return limits == nil || limits.AppBackupsNew == nil || *limits.AppBackupsNew, nil
}

var (
	appPartID  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	appVersion = regexp.MustCompile(`^[!-~]([ -~]{0,62}[!-~])?$`)
)

// AppBackupTold is what a backup holds, which its user agreed to say to this server (SPEC.md § 9.5): Parts, 1 to 32 ids
// of kinds of data ([a-z][a-z0-9_]{0,31}), each once, never a name, a count or a size (L-9.5-30), and Version, the app's,
// 1 to 64 bytes of printable ASCII. Both, or neither (L-9.5-31).
type AppBackupTold struct {
	Parts   []string
	Version string
}

func (t AppBackupTold) empty() bool { return t.Parts == nil && t.Version == "" }

func (t AppBackupTold) valid() bool {
	if len(t.Parts) < 1 || len(t.Parts) > 32 || !appVersion.MatchString(t.Version) {
		return false
	}
	for i, p := range t.Parts {
		if !appPartID.MatchString(p) || slices.Contains(t.Parts[:i], p) {
			return false
		}
	}
	return true
}

// AppBackupParts is how the server asks what an app's backup holds: "optional" (offer it, nothing ticked), "proposed"
// (it may be ticked, saying that the server proposes it), "required" (no backup without it here), or "" (offer nothing,
// an unknown value included). Where it asks, say that the server will read the kinds of data and the app's version, and
// name the kinds (L-9.5-27); ask again before the next backup once it asks more than when the user answered (L-9.5-29).
func (c *Client) AppBackupParts(ctx context.Context) (string, error) {
	if c.Hello() == nil {
		if _, err := c.Handshake(ctx); err != nil {
			return "", err
		}
	}
	return appBackupAsked(c.Hello()), nil
}

func appBackupAsked(hello *lantern.Handshake) string {
	if hello.Limits != nil && hello.Limits.AppBackupParts != nil {
		switch asked := *hello.Limits.AppBackupParts; asked {
		case "optional", "proposed", "required":
			return asked
		}
	}
	return ""
}

// SendAppBackup sends a backup of the homebrew, already encrypted (lantern.EncryptAppBytes): bytes in clear are refused
// before anything leaves, as is one the server would not take. platform is the client's when "". The same bytes sent
// again give the entry the server has: after an answer that was lost, send them again, not a new encryption (L-9.5-9).
//
// told, one at most, is given only once the user agreed for this server (L-9.5-26); it leaves only when AppBackupParts
// is not "". At "required", nothing is sent without it. After a 403 the handshake is read again, the server perhaps
// asking more now.
func (c *Client) SendAppBackup(ctx context.Context, homebrew, platform string, sealed []byte, told ...AppBackupTold) (*lantern.AppBackup, error) {
	path, err := appBackupPath(homebrew, "")
	if err != nil {
		return nil, err
	}
	q, err := platformQuery(platform)
	if err != nil {
		return nil, err
	}
	if platform == "" && c.platform == "" {
		return nil, errors.New("lantern: an app's backup needs a platform")
	}
	keyID := lantern.AppKeyIDOf(sealed)
	if keyID == "" || len(sealed) < lantern.AppBackupLeast {
		return nil, errors.New("lantern: not an app's encrypted backup: see lantern.EncryptAppBytes")
	}
	var said AppBackupTold
	if len(told) > 1 {
		return nil, errors.New("lantern: one AppBackupTold at most")
	} else if len(told) == 1 {
		said = told[0]
	}
	if !said.empty() && !said.valid() { // L-9.5-30, L-9.5-31
		return nil, errors.New("lantern: parts are 1 to 32 ids, each once, with a version of 1 to 64 printable characters")
	}
	open, err := c.AppBackupsOpen(ctx)
	if err != nil {
		return nil, err
	}
	if !open {
		if offered, err := c.Offers(ctx, "app_backups"); err != nil {
			return nil, err
		} else if offered {
			return nil, errors.New("lantern: the server takes no new backup of an app: those it has can be read and erased")
		}
		return nil, errors.New("lantern: the server does not offer this account the apps' own backups")
	}
	asked := appBackupAsked(c.Hello())
	if said.empty() && asked == "required" { // L-9.5-28
		return nil, errors.New("lantern: the server keeps no backup of an app unless told what kinds of data it holds")
	}
	most := int64(lantern.AppBackupMost)
	if limits := c.Hello().Limits; limits != nil && limits.AppBackupSize != nil {
		most = min(most, *limits.AppBackupSize)
	}
	if int64(len(sealed)) > most {
		return nil, fmt.Errorf("lantern: an app's backup is %d bytes at most on this server, not %d", most, len(sealed))
	}
	headers := http.Header{
		"Content-Type":            {"application/octet-stream"},
		"Content-Digest":          {contentDigest(sealed)},
		"Lantern-Save-Encryption": {lantern.EncryptionHeader(&lantern.Encryption{Scheme: lantern.AppScheme, KeyID: keyID})},
	}
	if !said.empty() && asked != "" {
		headers.Set("Lantern-App-Backup-Parts", strings.Join(said.Parts, ", "))
		headers.Set("Lantern-App-Version", said.Version)
	}
	resp, err := c.send(ctx, &call{method: http.MethodPost, path: path, query: q, raw: sealed, headers: headers, what: "app backup"}, lantern.MaxJSONDocument)
	if err != nil {
		var problem *lantern.ProblemError
		if errors.As(err, &problem) && problem.Status == http.StatusForbidden && problem.Code == "forbidden" {
			_, _ = c.Handshake(ctx) // best effort: the refusal is what the caller gets
		}
		return nil, err
	}
	if err := c.expect(resp, "app backup", http.StatusOK, http.StatusCreated); err != nil {
		return nil, err
	}
	return read[lantern.AppBackup](c, "app backup", resp)
}

// OpenAppBackup reads a backup of the homebrew and gives what the app wrote, whole: nothing of one that does not open
// (L-9.4-1). lantern.ErrDecryption, before anything is downloaded, for another homebrew's, or another key's by its id
// (L-9.5-15): ask for the recovery phrase of the key the entry names.
func (c *Client) OpenAppBackup(ctx context.Context, key *lantern.SaveKey, homebrew string, backup *lantern.AppBackup) ([]byte, error) {
	address, err := c.appBackupFile(key, homebrew, backup)
	if err != nil {
		return nil, err
	}
	f, err := c.OpenFile(ctx, &lantern.App{File: address, Size: backup.Size, SHA256: backup.SHA256}, 0, nil)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sealed, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return lantern.DecryptAppBytes(key, homebrew, sealed)
}

// appBackupFile is the address of a backup's bytes, once it is known that key may open them: the checks made before
// anything is downloaded (L-9.5-15).
func (c *Client) appBackupFile(key *lantern.SaveKey, homebrew string, backup *lantern.AppBackup) (string, error) {
	path, err := appBackupOne(backup)
	if err != nil {
		return "", err
	}
	id, err := key.KeyID()
	if err != nil {
		return "", err
	}
	switch e := backup.Encryption; {
	case backup.Homebrew != homebrew:
		return "", fmt.Errorf("%w: a backup of another homebrew", lantern.ErrDecryption)
	case e.Scheme != lantern.AppScheme:
		return "", fmt.Errorf("%w: not a backup encrypted with %s", lantern.ErrDecryption, lantern.AppScheme)
	case e.KeyID != id:
		return "", fmt.Errorf("%w: a backup of the key %s, not of %s", lantern.ErrDecryption, lantern.Clip(e.KeyID, 20), id)
	case backup.Size > lantern.AppBackupMost:
		return "", fmt.Errorf("%w: an app's backup is %d bytes at most", lantern.ErrDecryption, lantern.AppBackupMost)
	}
	q, err := platformQuery(backup.Platform) // the entry's: the client's own may be another
	if err != nil {
		return "", err
	}
	address, err := c.v1(path)
	if err != nil {
		return "", err
	}
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	return address, nil
}

// AppBackupReader is random access to what a backup holds, fetched and opened chunk by chunk, to restore one kind of
// data without the rest (SPEC.md § 9.5). Restore a part only once its digest, read from inside the backup, matches what
// was read (L-9.5-25). It may be used from several goroutines.
type AppBackupReader struct {
	c       *Client
	address string
	sha     string
	chunks  *lantern.AppBackupChunks

	mu     sync.Mutex
	opened map[int64][]byte
}

// AppBackupReader reads the header and the last chunk of a backup by ranges and opens them: lantern.ErrDecryption
// otherwise, and before anything is downloaded as OpenAppBackup says. ReadRange then gives any bytes of what it holds.
func (c *Client) AppBackupReader(ctx context.Context, key *lantern.SaveKey, homebrew string, backup *lantern.AppBackup) (*AppBackupReader, error) {
	if c.Hello() == nil {
		if _, err := c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	address, err := c.appBackupFile(key, homebrew, backup)
	if err != nil {
		return nil, err
	}
	if address, err = c.onOrigin(address, "an app's backup"); err != nil {
		return nil, err
	}
	count, err := lantern.AppChunkCount(backup.Size)
	if err != nil {
		return nil, err
	}
	first, end, err := lantern.AppChunkRange(backup.Size, count-1)
	if err != nil {
		return nil, err
	}
	r := &AppBackupReader{c: c, address: address, sha: backup.SHA256}
	var head, last []byte
	if count == 1 {
		whole, err := r.fetch(ctx, 0, end, backup.Size)
		if err != nil {
			return nil, err
		}
		head, last = whole[:lantern.SaveHeader], whole[lantern.SaveHeader:]
	} else {
		if head, err = r.fetch(ctx, 0, lantern.SaveHeader-1, backup.Size); err != nil {
			return nil, err
		}
		if last, err = r.fetch(ctx, first, end, backup.Size); err != nil {
			return nil, err
		}
	}
	if r.chunks, err = lantern.NewAppBackupChunks(key, homebrew, head, backup.Size, last); err != nil {
		return nil, err
	}
	r.opened = map[int64][]byte{count - 1: r.chunks.Last()}
	return r, nil
}

// Size is the number of bytes the backup holds.
func (r *AppBackupReader) Size() int64 { return r.chunks.ContentSize() }

// ReadRange gives length bytes from offset of what the backup holds, fewer at its end. Only the chunks not yet read are
// fetched, contiguous ones in one request. lantern.ErrDecryption when a chunk does not open: restore nothing of the
// backup then.
func (r *AppBackupReader) ReadRange(ctx context.Context, offset, length int64) ([]byte, error) {
	if offset < 0 || length < 0 {
		return nil, errors.New("lantern: a negative offset or length")
	}
	if err := r.chunks.StillOpens(); err != nil {
		return nil, err
	}
	end := r.Size()
	if offset >= end || length == 0 {
		return []byte{}, nil
	}
	if length < end-offset {
		end = offset + length
	}
	size := r.chunks.Size()
	first, last := offset/lantern.SaveChunk, (end-1)/lantern.SaveChunk
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := first; i <= last; i++ {
		if _, ok := r.opened[i]; ok {
			continue
		}
		stop := i
		for stop < last {
			if _, ok := r.opened[stop+1]; ok {
				break
			}
			stop++
		}
		begin, _, err := lantern.AppChunkRange(size, i)
		if err != nil {
			return nil, err
		}
		_, finish, err := lantern.AppChunkRange(size, stop)
		if err != nil {
			return nil, err
		}
		sealed, err := r.fetch(ctx, begin, finish, size)
		if err != nil {
			return nil, err
		}
		for ; i <= stop; i++ {
			a, z, err := lantern.AppChunkRange(size, i)
			if err != nil {
				return nil, err
			}
			if r.opened[i], err = r.chunks.Chunk(i, sealed[a-begin:z-begin+1]); err != nil {
				delete(r.opened, i)
				return nil, err
			}
		}
		i = stop
	}
	out := make([]byte, 0, end-offset)
	for i := first; i <= last; i++ {
		from := i * lantern.SaveChunk
		piece := r.opened[i]
		out = append(out, piece[max(offset-from, 0):min(end-from, int64(len(piece)))]...)
	}
	return out, nil
}

// fetch gives the bytes start to end of the backup's file of size bytes, checked as any range of a file is.
func (r *AppBackupReader) fetch(ctx context.Context, start, end, size int64) ([]byte, error) {
	c := r.c
	if err := c.enter(ctx, c.fileFamily(r.address), notWaited); err != nil {
		return nil, err
	}
	h := http.Header{"Accept-Encoding": {"identity"}, "Range": {byteRange(start, end)}}
	resp, err := c.stream(ctx, &call{method: http.MethodGet, rawURL: r.address, headers: h, what: "app backup"})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkRange(resp, start, end, size, r.sha); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, end-start+2))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	if int64(len(data)) != end-start+1 {
		return nil, fmt.Errorf("%w: %d bytes for the %d asked for", lantern.ErrUnexpectedResponse, len(data), end-start+1)
	}
	return data, nil
}

// DeleteAppBackup erases a backup: it then gives 404, and its bytes are not kept.
func (c *Client) DeleteAppBackup(ctx context.Context, backup *lantern.AppBackup) error {
	path, err := appBackupOne(backup)
	if err != nil {
		return err
	}
	return c.eraseAppBackups(ctx, path, backup.Platform)
}

// DeleteAppBackups erases all the account has of a homebrew, from every device, on platform ("" for the client's, or
// every one when it has none): what a client that stops offers its user (L-9.5-12). None there is no error.
func (c *Client) DeleteAppBackups(ctx context.Context, homebrew, platform string) error {
	path, err := appBackupPath(homebrew, "")
	if err != nil {
		return err
	}
	return c.eraseAppBackups(ctx, path, platform)
}

func (c *Client) eraseAppBackups(ctx context.Context, path, platform string) error {
	q, err := platformQuery(platform)
	if err != nil {
		return err
	}
	return c.noContent(ctx, &call{method: http.MethodDelete, path: path, query: q, what: "app backups"})
}
