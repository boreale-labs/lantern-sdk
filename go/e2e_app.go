// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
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

// Reading part of a backup (SPEC.md § 9.5): the header and some chunks, read by ranges, the last one among them.

// AppChunkCount is the number of chunks of an app's encrypted backup of size bytes; ErrDecryption when no backup has
// that size.
func AppChunkCount(size int64) (int64, error) {
	body := size - SaveHeader
	if body >= SaveTag {
		count := (body-1)/(SaveChunk+SaveTag) + 1
		if body-(count-1)*(SaveChunk+SaveTag) >= SaveTag {
			return count, nil
		}
	}
	return 0, fmt.Errorf("%w: no backup is %d bytes long", ErrDecryption, size)
}

// AppChunkRange is the first and last byte of chunk index, from 0, of an app's encrypted backup of size bytes, as a
// Range asks for them.
func AppChunkRange(size, index int64) (first, last int64, err error) {
	count, err := AppChunkCount(size)
	if err != nil {
		return 0, 0, err
	}
	if index < 0 || index >= count {
		return 0, 0, fmt.Errorf("lantern: no chunk %d in a backup of %d bytes", index, size)
	}
	first = SaveHeader + index*(SaveChunk+SaveTag)
	return first, first + min(size-first, SaveChunk+SaveTag) - 1, nil
}

// AppBackupChunks opens an app's backup read in part. It is made of the header, the entry's size and the last chunk,
// which opens as the one marked last, so that a backup cut short, or longer than it was, is refused like a whole one
// (L-9.5-24). Once a chunk did not open, nothing more is given. Restore a part only once it is known to be whole, by a
// digest read from inside the backup (L-9.5-25): that is the app's format. It may be used from several goroutines.
type AppBackupChunks struct {
	size, count int64
	header      []byte
	aead        cipher.AEAD
	last        []byte

	mu      sync.Mutex
	refused bool
}

// NewAppBackupChunks opens the header and the last chunk of a backup of the homebrew, of size bytes; header is the 88
// bytes that begin it (more are passed over). ErrDecryption for another key's, another homebrew's, a size no backup has,
// or a header or last chunk that does not open.
func NewAppBackupChunks(key *SaveKey, homebrew string, header []byte, size int64, last []byte) (*AppBackupChunks, error) {
	count, err := AppChunkCount(size)
	if err != nil {
		return nil, err
	}
	if err := key.derive(); err != nil {
		return nil, err
	}
	use := forApp(homebrew)
	wrapping, err := use.wrappingKey(key)
	if err != nil {
		return nil, err
	}
	if len(header) < SaveHeader || string(header[:8]) != use.magic {
		return nil, fmt.Errorf("%w: not an encrypted backup of %s", ErrDecryption, use.scheme)
	}
	head := append([]byte(nil), header[:SaveHeader]...)
	if use.keyIDOf(head) != key.keyID {
		return nil, fmt.Errorf("%w: a backup of another key", ErrDecryption)
	}
	wrap, err := chacha20poly1305.NewX(wrapping)
	if err != nil {
		return nil, err
	}
	fileKey, err := wrap.Open(nil, head[16:40], head[40:], head[:16])
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrDecryption, use.unopened)
	}
	aead, err := chacha20poly1305.NewX(fileKey)
	clear(fileKey)
	if err != nil {
		return nil, err
	}
	c := &AppBackupChunks{size: size, count: count, header: head, aead: aead}
	if c.last, err = c.Chunk(count-1, last); err != nil {
		return nil, err
	}
	return c, nil
}

// Size is the length of the encrypted backup, the entry's.
func (c *AppBackupChunks) Size() int64 { return c.size }

// Count is the number of its chunks.
func (c *AppBackupChunks) Count() int64 { return c.count }

// ContentSize is the number of bytes the backup holds, decrypted.
func (c *AppBackupChunks) ContentSize() int64 { return c.size - SaveHeader - c.count*SaveTag }

// Last is the last chunk, opened.
func (c *AppBackupChunks) Last() []byte { return append([]byte(nil), c.last...) }

// StillOpens is ErrDecryption once a chunk did not open: nothing of the backup is restored from then on.
func (c *AppBackupChunks) StillOpens() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stillOpens()
}

func (c *AppBackupChunks) stillOpens() error {
	if c.refused {
		return fmt.Errorf("%w: a chunk of this backup did not open: nothing of it is restored", ErrDecryption)
	}
	return nil
}

// Chunk opens chunk index, from 0, of the bytes read at AppChunkRange. ErrDecryption when it is not of its size or does
// not open, and for every chunk from then on.
func (c *AppBackupChunks) Chunk(index int64, sealed []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.stillOpens(); err != nil {
		return nil, err
	}
	first, end, err := AppChunkRange(c.size, index)
	if err != nil {
		return nil, err
	}
	if int64(len(sealed)) == end-first+1 {
		if plain, err := c.aead.Open(nil, chunkNonce(index, index == c.count-1), sealed, c.header); err == nil {
			return plain, nil
		}
	}
	c.refused = true
	return nil, fmt.Errorf("%w: chunk %d does not open (cut, changed, moved, or of another backup)", ErrDecryption, index)
}
