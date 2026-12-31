// SPDX-License-Identifier: MIT

// Package sqlitestore keeps what a server holds in SQLite files that survive a restart: Accounts is the server.Accounts
// (its devices and its invitations with it), Requests the server.RequestStore, Sync the server.SyncStore, Activity the
// server.ActivityStore, Messages the server.MessageStore, Telemetry the server.TelemetryStore, Offline the
// server.OfflineStore, Groups the
// server.GroupStore, Events the server.EventStore, and Journal the server.ChangeLog of a server.MemoryLibrary. The files are those of the Python
// library, and of the others that have such a store (but the TypeScript library's events, which have a layout of their
// own): a server may be written again in another language and keep its own. Save backups are files of their own:
// server.FileSaves keeps them in a folder.
//
// A file is made readable by its owner alone (on Unix), and carries the schema it was written with (`user_version`):
// one of a newer version is refused (SchemaError) and left as it is.
//
// SQLite is modernc.org/sqlite, in Go: no C compiler is needed. A program that does not import this package neither
// downloads it nor contains it. It registers the database/sql driver `sqlite`, and builds on the systems it supports
// (Linux, macOS, Windows, the BSDs, on their usual processors).
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// SchemaError is a file written by a newer version, whose schema this one does not know: it is left as it is.
type SchemaError struct {
	// What is what the file keeps: `accounts`, `activity`, `events`, `journal`, `messages`, `offline`, `requests`, `sync` or `telemetry`.
	What string
	// Found is the file's schema, Known the newest this version knows.
	Found, Known int
}

func (e *SchemaError) Error() string {
	return fmt.Sprintf("lantern: this %s file is of schema %d, newer than the %d this version knows: it is left as it is",
		e.What, e.Found, e.Known)
}

// patience is how long an opening or a write waits for another one.
const patience = 5 * time.Second

// file is one SQLite file of a store, over one connection: what this process does to it is done in turn.
//
// A request that ends does not cut short what it writes or reads here: each call takes a moment, and what a device did
// is kept even when it hung up. Hence no context.
type file struct{ db *sql.DB }

// open opens path, and makes the tables in a file that has none. pragmas are what its connections are set to besides
// every store's own, and write nothing.
func open(path, what string, schema int, tables string, pragmas ...string) (*file, error) {
	dsn, err := address(path, pragmas...)
	if err != nil {
		return nil, err
	}
	if err := createPrivate(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	f := &file{db}
	if err := f.prepare(what, schema, tables); err != nil {
		db.Close()
		return nil, err
	}
	return f, nil
}

// synced is the pragma of a store whose commits each reach the disk.
const synced = "synchronous(FULL)"

// overwritten is the pragma of a store whose file keeps nothing of what is erased.
const overwritten = "secure_delete(ON)"

// address is the file as the driver opens it, with what each of its connections is set to. None of it writes: a file
// of a newer version is still as it was when it is refused.
func address(path string, pragmas ...string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.ToSlash(abs)
	if !strings.HasPrefix(abs, "/") {
		abs = "/" + abs // C:/…
	}
	// One of each: the driver runs them in the order of their names, whatever the one here.
	if !slices.Contains(pragmas, synced) {
		// In WAL, NORMAL syncs at checkpoints, not at each commit: a crash may lose the last commits but never
		// corrupts the file.
		pragmas = append(pragmas, "synchronous(NORMAL)")
	}
	return (&url.URL{Scheme: "file", Path: abs, RawQuery: url.Values{
		"_txlock": {"immediate"},
		"_pragma": append([]string{
			fmt.Sprintf("busy_timeout(%d)", patience.Milliseconds()),
			"foreign_keys(ON)", // an announcement's accounts go with it, an account's devices with it
		}, pragmas...),
	}.Encode()}).String(), nil
}

// creating is held while a file is made: on Unix, closing it would drop the locks that another opening of it in this
// process has just taken.
var creating sync.Mutex

// createPrivate makes the file when it is not there, readable by its owner alone. A link in its place is refused:
// SQLite would open, or make, what it points to.
func createPrivate(path string) error {
	creating.Lock()
	defer creating.Unlock()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // which follows no link
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("lantern: %s is a link or not a file: a store is not opened there", path)
	}
	return nil
}

func (f *file) prepare(what string, schema int, tables string) error {
	version := func(row *sql.Row) (int, error) {
		var found int
		if err := row.Scan(&found); err != nil {
			return 0, err
		}
		if found > schema {
			return 0, &SchemaError{What: what, Found: found, Known: schema}
		}
		return found, nil
	}
	if _, err := version(f.db.QueryRow("PRAGMA user_version")); err != nil {
		return err
	}
	if err := f.writeAhead(); err != nil {
		return err
	}
	return f.write(func(tx *sql.Tx) error {
		// Read again under the lock: another process may just have made the tables.
		found, err := version(tx.QueryRow("PRAGMA user_version"))
		if err != nil || found != 0 {
			return err
		}
		_, err = tx.Exec(tables + fmt.Sprintf(";\nPRAGMA user_version = %d", schema))
		return err
	})
}

// writeAhead turns the write-ahead log on. SQLite refuses at once, whatever the busy timeout, when another connection
// turns it on or makes its tables at the same moment: it is tried again.
func (f *file) writeAhead() error {
	for end := time.Now().Add(patience); ; time.Sleep(10 * time.Millisecond) {
		_, err := f.db.Exec("PRAGMA journal_mode = WAL")
		var refused *sqlite.Error
		if !errors.As(err, &refused) || refused.Code()&0xff != sqlite3.SQLITE_BUSY || time.Now().After(end) {
			return err
		}
	}
}

// write is everything change does, or nothing: a write transaction taken at once (`_txlock`).
func (f *file) write(change func(tx *sql.Tx) error) error {
	tx, err := f.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	if err := change(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// erase is write, once what it erased has left the write-ahead log too: another connection that reads puts that off, no
// more. The file is opened with overwritten.
func (f *file) erase(change func(tx *sql.Tx) error) error {
	if err := f.write(change); err != nil {
		return err
	}
	var busy, logged, moved int
	return f.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved)
}

// exec is one change, in a transaction of its own.
func (f *file) exec(query string, args ...any) error {
	_, err := f.db.Exec(query, args...)
	return err
}

// querier is the file, or a transaction on it.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// all is every row of a query, as read reads it.
func all[T any](q querier, read func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		item, err := read(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// text is an optional text as the files keep it: NULL when there is none.
func text(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// stamp is a time as the files keep it, which sorts as text.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// moment reads a time of a file; NULL is the zero time.
func moment(s sql.NullString) (time.Time, error) {
	if !s.Valid {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s.String)
	return t.UTC(), err
}
