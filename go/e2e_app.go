// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"crypto/rand"
	"io"
)

// An app's own backups, scheme lantern-app-e2e-1 (SPEC.md § 9.5): what a homebrew holds of its user and no game's save
// does. It is the scheme of the saves byte for byte, with the same SaveKey, key id and recovery phrase, but for its first
// bytes and for the key that wraps its file keys, which the homebrew's id is part of: a backup opens for the homebrew it
// was made for, and for no other, nor as a game's save.
//
// What L-9.4-2 says holds: neither the save key nor its phrase is ever sent, nor put in a backup (L-9.5-13).

const (
	// AppScheme is the scheme of an app's own backups.
	AppScheme = "lantern-app-e2e-1"
	// AppBackupLeast is the least an encrypted backup may be: a header, and the tag of an empty chunk.
	AppBackupLeast = SaveHeader + SaveTag
	// AppBackupMost is the most `limits.app_backup_size` may be (SPEC.md § 9.5): 64 MiB.
	AppBackupMost = 64 << 20

	appMagic = "LTNAPP01"
)

func forApp(homebrew string) usage {
	return usage{scheme: AppScheme, magic: appMagic, homebrew: homebrew,
		unopened: "the header does not open: another homebrew's, or changed"}
}

// NewAppBackup makes a backup of the homebrew of that id (org.example.frostline), with a new file key and wrap nonce from
// the secure random source (L-9.4-3). An error for what is not a homebrew's id.
func NewAppBackup(key *SaveKey, homebrew string) (*SaveBackup, error) {
	return newBackup(key, forApp(homebrew), rand.Reader)
}

// NewAppBackupFrom is NewAppBackup with the file key (32 bytes) and the wrap nonce (24 bytes) read from random, for tests
// with fixed values: never for a real backup.
func NewAppBackupFrom(key *SaveKey, homebrew string, random io.Reader) (*SaveBackup, error) {
	return newBackup(key, forApp(homebrew), random)
}

// EncryptAppBytes is the encrypted backup of what an app writes, in one slice. Keep it until the server answered: a
// client whose answer was lost sends the same bytes again, not a new encryption of them (L-9.5-9).
func EncryptAppBytes(key *SaveKey, homebrew string, content []byte) ([]byte, error) {
	b, err := NewAppBackup(key, homebrew)
	if err != nil {
		return nil, err
	}
	defer b.Wipe()
	return io.ReadAll(b.Encrypt(bytes.NewReader(content)))
}

// DecryptApp opens a backup of that homebrew, as Decrypt opens a save's: restore nothing of what did not end with io.EOF
// (L-9.4-1).
func DecryptApp(key *SaveKey, homebrew string, r io.Reader) io.Reader {
	return newOpener(key, forApp(homebrew), r)
}

// DecryptAppBytes opens a backup of that homebrew held in a slice: all of it, or nothing and an error.
func DecryptAppBytes(key *SaveKey, homebrew string, backup []byte) ([]byte, error) {
	content, err := io.ReadAll(DecryptApp(key, homebrew, bytes.NewReader(backup)))
	if err != nil {
		return nil, err
	}
	return content, nil
}

// AppKeyIDOf is the key id the header of an app's encrypted backup names, or "" when the bytes do not begin with one.
func AppKeyIDOf(header []byte) string { return forApp("").keyIDOf(header) }
