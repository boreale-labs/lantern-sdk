// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const offlineSchema = 1

const offlineTables = `
CREATE TABLE permits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT NOT NULL,
    platform TEXT,
    key TEXT NOT NULL,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    root TEXT NOT NULL
);
CREATE INDEX permits_by_root ON permits(root);
CREATE TABLE lists (
    root TEXT NOT NULL PRIMARY KEY,
    files BLOB NOT NULL
);
CREATE TABLE withdrawn (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE TABLE changed (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    at INTEGER NOT NULL
);
CREATE TABLE cards (
    peer TEXT NOT NULL PRIMARY KEY,
    device TEXT NOT NULL,
    exp INTEGER NOT NULL
);
CREATE TABLE accounts (
    user TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
)`

// Offline is a server.OfflineStore in a SQLite file, safe from several goroutines and processes: give it to
// server.Options.Offline. Each of its changes reaches the disk: a permit that a power cut made the server forget would
// never be withdrawn.
type Offline struct{ file *file }

var _ server.OfflineStore = (*Offline)(nil)

// OpenOffline opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenOffline(path string) (*Offline, error) {
	f, err := open(path, "offline", offlineSchema, offlineTables, synced)
	if err != nil {
		return nil, err
	}
	return &Offline{f}, nil
}

// Close closes the file, once the server no longer uses it.
func (o *Offline) Close() error { return o.file.db.Close() }

// Changing implements server.OfflineStore.
func (o *Offline) Changing(_ context.Context, work func(server.OfflineState) error) error {
	return o.file.write(func(tx *sql.Tx) error {
		state := &offlineState{tx: tx}
		err := work(state)
		return errors.Join(state.err, err)
	})
}

// offlineState is what the file holds, inside a transaction; err is the first of its failures, after which it does nothing.
type offlineState struct {
	tx  *sql.Tx
	err error
}

func (s *offlineState) exec(query string, args ...any) (changed int64) {
	if s.err != nil {
		return 0
	}
	var done sql.Result
	if done, s.err = s.tx.Exec(query, args...); s.err == nil {
		changed, s.err = done.RowsAffected()
	}
	return changed
}

// one reads a row into to; what to holds stays when there is none.
func (s *offlineState) one(to any, query string, args ...any) {
	if s.err != nil {
		return
	}
	if err := s.tx.QueryRow(query, args...).Scan(to); !errors.Is(err, sql.ErrNoRows) {
		s.err = err
	}
}

func every[T any](s *offlineState, read func(*sql.Rows) (T, error), query string) (out []T) {
	if s.err == nil {
		out, s.err = all(s.tx, read, query)
	}
	return out
}

func (s *offlineState) Permits() []server.StoredPermit {
	return every(s, func(rows *sql.Rows) (p server.StoredPermit, err error) {
		var platform sql.NullString
		err = rows.Scan(&p.ID, &p.Device, &platform, &p.Key, &p.Iat, &p.Exp, &p.Root)
		p.Platform = platform.String
		return p, err
	}, "SELECT id, device, platform, key, iat, exp, root FROM permits ORDER BY id")
}

func (s *offlineState) Files(root string) []string {
	var raw []byte
	s.one(&raw, "SELECT files FROM lists WHERE root = ?", root)
	out := make([]string, 0, len(raw)/32)
	for ; len(raw) >= 32; raw = raw[32:] {
		out = append(out, hex.EncodeToString(raw[:32]))
	}
	return out
}

func (s *offlineState) Add(p server.StoredPermit, files []string) {
	raw, err := hex.DecodeString(strings.Join(files, ""))
	if s.err == nil {
		s.err = err
	}
	s.exec("INSERT OR IGNORE INTO lists (root, files) VALUES (?, ?)", p.Root, raw)
	s.exec("INSERT INTO permits (device, platform, key, iat, exp, root) VALUES (?, ?, ?, ?, ?, ?)",
		p.Device, text(p.Platform), p.Key, p.Iat, p.Exp, p.Root)
}

func (s *offlineState) Drop(p server.StoredPermit) {
	s.exec("DELETE FROM permits WHERE id = ?", p.ID)
	s.exec("DELETE FROM lists WHERE root = ?1 AND NOT EXISTS (SELECT 1 FROM permits WHERE root = ?1)", p.Root)
}

func (s *offlineState) WithdrawnAt() (at int64) {
	s.one(&at, "SELECT at FROM changed")
	return at
}

func (s *offlineState) Withdrawn() *lantern.Withdrawn {
	w := &lantern.Withdrawn{Iat: s.WithdrawnAt(), Keys: map[string]int64{}, Files: map[string]int64{}}
	every(s, func(rows *sql.Rows) (none struct{}, err error) {
		var kind, name string
		var at int64
		if err = rows.Scan(&kind, &name, &at); err == nil {
			if kind == "key" {
				w.Keys[name] = at
			} else {
				w.Files[name] = at
			}
		}
		return none, err
	}, "SELECT kind, name, at FROM withdrawn")
	return w
}

func (s *offlineState) changed(at int64) {
	s.exec("INSERT OR REPLACE INTO changed (one, at) VALUES (1, ?)", at)
}

func (s *offlineState) Withdraw(w lantern.Withdrawn) {
	for kind, entries := range map[string]map[string]int64{"key": w.Keys, "file": w.Files} {
		for name, at := range entries {
			s.exec("INSERT INTO withdrawn (kind, name, at) VALUES (?, ?, ?) "+
				"ON CONFLICT(kind, name) DO UPDATE SET at = max(at, excluded.at)", kind, name, at)
		}
	}
	s.changed(w.Iat)
}

func (s *offlineState) ForgetWithdrawn(iat, before int64) bool {
	if s.exec("DELETE FROM withdrawn WHERE at < ?", before) == 0 {
		return false
	}
	s.changed(iat)
	return true
}

func (s *offlineState) Cards() []server.StoredCard {
	return every(s, func(rows *sql.Rows) (c server.StoredCard, err error) {
		return c, rows.Scan(&c.Peer, &c.Device, &c.Exp)
	}, "SELECT peer, device, exp FROM cards ORDER BY peer")
}

func (s *offlineState) KeepCard(c server.StoredCard) {
	s.exec("INSERT OR REPLACE INTO cards (peer, device, exp) VALUES (?, ?, ?)", c.Peer, c.Device, c.Exp)
}

func (s *offlineState) DropCard(peer string) { s.exec("DELETE FROM cards WHERE peer = ?", peer) }

func (s *offlineState) Account(user string) (value string) {
	s.exec("INSERT OR IGNORE INTO accounts (user, value) VALUES (?, ?)", user, server.NewPermitAccount())
	s.one(&value, "SELECT value FROM accounts WHERE user = ?", user)
	return value
}

func (s *offlineState) ForgetAccount(user string) {
	s.exec("DELETE FROM accounts WHERE user = ?", user)
}
