// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

const groupsSchema = 1

const groupsTables = `
CREATE TABLE group_documents (
    user TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sealed TEXT NOT NULL,
    change INTEGER NOT NULL,
    PRIMARY KEY (user, homebrew, device, name)
);
CREATE TABLE group_seen (
    device TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE group_change (
    last INTEGER NOT NULL
);
INSERT INTO group_change (last) VALUES (0)
`

// Groups is a server.GroupStore in a SQLite file, safe from several goroutines and processes: give it to
// server.Options.Groups. What it erases is erased from the file too.
type Groups struct{ file *file }

var _ server.GroupStore = (*Groups)(nil)

// OpenGroups opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenGroups(path string) (*Groups, error) {
	f, err := open(path, "groups", groupsSchema, groupsTables, overwritten)
	if err != nil {
		return nil, err
	}
	return &Groups{f}, nil
}

// Close closes the file, once the server no longer uses it.
func (g *Groups) Close() error { return g.file.db.Close() }

func readGroupDocument(rows *sql.Rows) (d server.StoredGroupDocument, err error) {
	err = rows.Scan(&d.User, &d.Homebrew, &d.DeviceID, &d.Name, &d.Seq, &d.Sealed, &d.Change)
	return d, err
}

func readText(rows *sql.Rows) (s string, err error) {
	err = rows.Scan(&s)
	return s, err
}

// Documents implements server.GroupStore.
func (g *Groups) Documents(_ context.Context, user string) ([]server.StoredGroupDocument, error) {
	return all(g.file.db, readGroupDocument,
		"SELECT user, homebrew, device, name, seq, sealed, change FROM group_documents WHERE user = ?", user)
}

// Keep implements server.GroupStore.
func (g *Groups) Keep(_ context.Context, documents []server.StoredGroupDocument) error {
	return g.file.write(func(tx *sql.Tx) error {
		var last int64
		if err := tx.QueryRow("SELECT last FROM group_change").Scan(&last); err != nil {
			return err
		}
		for _, d := range documents {
			last++
			if _, err := tx.Exec("INSERT OR REPLACE INTO group_documents (user, homebrew, device, name, seq, sealed, change) "+
				"VALUES (?, ?, ?, ?, ?, ?, ?)", d.User, d.Homebrew, d.DeviceID, d.Name, d.Seq, d.Sealed, last); err != nil {
				return err
			}
		}
		_, err := tx.Exec("UPDATE group_change SET last = ?", last)
		return err
	})
}

// Change implements server.GroupStore.
func (g *Groups) Change(context.Context) (last int64, err error) {
	err = g.file.db.QueryRow("SELECT last FROM group_change").Scan(&last)
	return last, err
}

// Saw implements server.GroupStore.
func (g *Groups) Saw(_ context.Context, deviceID, at string) error {
	return g.file.exec("INSERT OR REPLACE INTO group_seen (device, at) VALUES (?, ?)", deviceID, at)
}

// Seen implements server.GroupStore.
func (g *Groups) Seen(_ context.Context, deviceID string) (at string, err error) {
	err = g.file.db.QueryRow("SELECT at FROM group_seen WHERE device = ?", deviceID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return at, err
}

// Users implements server.GroupStore.
func (g *Groups) Users(context.Context) ([]string, error) {
	return all(g.file.db, readText, "SELECT DISTINCT user FROM group_documents ORDER BY user")
}

// Erase implements server.GroupStore.
func (g *Groups) Erase(_ context.Context, user, homebrew, deviceID string) error {
	return g.file.erase(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM group_documents WHERE user = ? AND (? = '' OR homebrew = ?) AND (? = '' OR device = ?)",
			user, homebrew, homebrew, deviceID, deviceID); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM group_seen WHERE device NOT IN (SELECT device FROM group_documents)")
		return err
	})
}

// Clear implements server.GroupStore.
func (g *Groups) Clear(context.Context) error {
	return g.file.erase(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM group_documents"); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM group_seen")
		return err
	})
}
