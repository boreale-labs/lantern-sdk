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

// SendAppBackup sends a backup of the homebrew, already encrypted (lantern.EncryptAppBytes): bytes in clear are refused
// before anything leaves, as is one the server would not take. platform is the client's when "". The same bytes sent
// again give the entry the server has: after an answer that was lost, send them again, not a new encryption (L-9.5-9).
func (c *Client) SendAppBackup(ctx context.Context, homebrew, platform string, sealed []byte) (*lantern.AppBackup, error) {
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
	resp, err := c.send(ctx, &call{method: http.MethodPost, path: path, query: q, raw: sealed, headers: headers, what: "app backup"}, lantern.MaxJSONDocument)
	if err != nil {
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
	path, err := appBackupOne(backup)
	if err != nil {
		return nil, err
	}
	id, err := key.KeyID()
	if err != nil {
		return nil, err
	}
	switch e := backup.Encryption; {
	case backup.Homebrew != homebrew:
		return nil, fmt.Errorf("%w: a backup of another homebrew", lantern.ErrDecryption)
	case e.Scheme != lantern.AppScheme:
		return nil, fmt.Errorf("%w: not a backup encrypted with %s", lantern.ErrDecryption, lantern.AppScheme)
	case e.KeyID != id:
		return nil, fmt.Errorf("%w: a backup of the key %s, not of %s", lantern.ErrDecryption, lantern.Clip(e.KeyID, 20), id)
	case backup.Size > lantern.AppBackupMost:
		return nil, fmt.Errorf("%w: an app's backup is %d bytes at most", lantern.ErrDecryption, lantern.AppBackupMost)
	}
	q, err := platformQuery(backup.Platform) // the entry's: the client's own may be another
	if err != nil {
		return nil, err
	}
	address, err := c.v1(path)
	if err != nil {
		return nil, err
	}
	if len(q) > 0 {
		address += "?" + q.Encode()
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
