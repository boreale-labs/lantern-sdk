// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

const journalSchema = 1

const journalTables = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    platform TEXT NOT NULL
)
`

// Journal is a server.ChangeLog in a SQLite file, safe from several goroutines and processes: give it to
// server.WithChangeLog.
type Journal struct {
	rows *numbered
	keep int
}

var _ server.ChangeLog = (*Journal)(nil)

// OpenJournal opens the file at path, made when it is not there, for the last keep changes (10,000 when 0). It fails for
// a link, and for a file of a newer version (a *SchemaError).
func OpenJournal(path string, keep int) (*Journal, error) {
	if keep == 0 {
		keep = 10000
	}
	if keep < 0 {
		return nil, fmt.Errorf("lantern: a journal keeps 1 change or more, not %d", keep)
	}
	rows, err := openNumbered(path, "journal", journalSchema, journalTables)
	if err != nil {
		return nil, err
	}
	return &Journal{rows, keep}, nil
}

// Close closes the file, once the server no longer uses it.
func (j *Journal) Close() error { return j.rows.file.db.Close() }

// Epoch implements server.ChangeLog: it stays the same for the life of the file.
func (j *Journal) Epoch() string { return j.rows.epoch }

// State implements server.ChangeLog.
func (j *Journal) State(context.Context) (last, floor int64, err error) {
	return j.rows.standing(j.rows.file.db)
}

// Record implements server.ChangeLog.
func (j *Journal) Record(_ context.Context, c server.Change) (int64, error) {
	return j.rows.add(j.keep, func(tx *sql.Tx, position int64) error {
		_, err := tx.Exec("INSERT INTO events (position, kind, key, platform) VALUES (?, ?, ?, ?)", position, c.Kind, c.Key, c.Platform)
		return err
	})
}

// Since implements server.ChangeLog.
func (j *Journal) Since(_ context.Context, after int64, kinds []string, platform string) ([]server.Change, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	args := []any{after}
	for _, kind := range kinds {
		args = append(args, kind)
	}
	query := "SELECT kind, key, platform FROM events WHERE position > ? AND kind IN (?" + strings.Repeat(", ?", len(kinds)-1) + ")"
	if platform != "" {
		query, args = query+" AND platform = ?", append(args, platform)
	}
	changes, err := all(j.rows.file.db, func(rows *sql.Rows) (c server.Change, err error) {
		return c, rows.Scan(&c.Kind, &c.Key, &c.Platform)
	}, query+" ORDER BY position", args...)
	if err != nil {
		return nil, err
	}
	// Read after them: what was dropped meanwhile is not left out unsaid.
	if _, floor, err := j.State(context.Background()); err != nil {
		return nil, err
	} else if after < floor {
		return nil, server.Gone("Token too old for this server: read them all again.")
	}
	return changes, nil
}
