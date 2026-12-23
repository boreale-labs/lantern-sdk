// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const telemetrySchema = 1

const telemetryTables = `
CREATE TABLE telemetry (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    platform TEXT NOT NULL,
    consent TEXT NOT NULL,
    received TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    uses TEXT NOT NULL,
    sections TEXT NOT NULL,
    refused TEXT NOT NULL,
    stopped TEXT NOT NULL,
    size INTEGER NOT NULL,
    since TEXT,
    history_days INTEGER,
    history_size INTEGER NOT NULL,
    document TEXT NOT NULL,
    history TEXT,
    UNIQUE (user, console, homebrew)
);
CREATE TABLE telemetry_ended (
    user TEXT NOT NULL,
    console TEXT NOT NULL,
    homebrew TEXT NOT NULL,
    consent TEXT NOT NULL,
    PRIMARY KEY (user, console, homebrew)
)
`

// telemetryRankings came after the tables above, with the rankings. They are made when they are not there, and the schema
// stays: who does not know them reads the file all the same.
const telemetryRankings = `
ALTER TABLE telemetry ADD COLUMN rankings_accounts INTEGER;
CREATE TABLE telemetry_rankings (one INTEGER PRIMARY KEY CHECK (one = 1), rankings TEXT NOT NULL)
`

const ofKey = " WHERE user = ? AND console = ? AND homebrew = ?"

// Telemetry is a server.TelemetryStore in a SQLite file, safe from several goroutines of one process: give it to
// server.Options.Telemetry.
//
// What is erased is erased from the file too: its pages are overwritten, and its log emptied. Keep the file out of
// the server's own backups, which would bring back what a person erased (SPEC.md § 5.10, L-5.10-40).
type Telemetry struct{ file *file }

var _ server.TelemetryStore = (*Telemetry)(nil)

// OpenTelemetry opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenTelemetry(path string) (*Telemetry, error) {
	f, err := open(path, "telemetry", telemetrySchema, telemetryTables, "secure_delete(ON)")
	if err != nil {
		return nil, err
	}
	if err := addRankings(f); err != nil {
		return nil, errors.Join(err, f.db.Close())
	}
	return &Telemetry{f}, nil
}

// addRankings makes telemetryRankings in a file that has none.
func addRankings(f *file) error {
	there := func(q querier) (bool, error) {
		var n int
		err := q.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'telemetry_rankings'").Scan(&n)
		return n > 0, err
	}
	if done, err := there(f.db); done || err != nil {
		return err
	}
	return f.write(func(tx *sql.Tx) error {
		if done, err := there(tx); done || err != nil { // another process may have done it meanwhile
			return err
		}
		_, err := tx.Exec(telemetryRankings)
		return err
	})
}

// Close closes the file, once the server no longer uses it.
func (t *Telemetry) Close() error { return t.file.db.Close() }

// write is change, once what it erased has left the write-ahead log too: another connection that reads puts that off,
// no more.
func (t *Telemetry) write(change func(tx *sql.Tx) error) error {
	if err := t.file.write(change); err != nil {
		return err
	}
	var busy, logged, moved int
	return t.file.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved)
}

// one is the only column of the only row of a query; nil when there is none, or when it is NULL.
func (t *Telemetry) one(query string, key server.TelemetryKey) ([]byte, error) {
	var found []byte
	err := t.file.db.QueryRow(query+ofKey, key.User, key.Console, key.Homebrew).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return found, err
}

// Entries implements server.TelemetryStore.
func (t *Telemetry) Entries(_ context.Context, user string) ([]server.StoredTelemetry, error) {
	return all(t.file.db, func(rows *sql.Rows) (e server.StoredTelemetry, err error) {
		var received, since sql.NullString
		var uses, sections, refused, stopped string
		var days, accounts sql.NullInt64
		if err := rows.Scan(&e.User, &e.Console, &e.Homebrew, &e.Platform, &e.Consent, &received, &e.Device, &e.DeviceID,
			&uses, &sections, &refused, &stopped, &e.Size, &since, &days, &e.HistorySize, &accounts, &e.Seq); err != nil {
			return e, err
		}
		e.Uses, e.Sections, e.Refused, e.Stopped = strings.Fields(uses), strings.Fields(sections), strings.Fields(refused), strings.Fields(stopped)
		e.Since, e.HistoryDays, e.RankingsAccounts = since.String, days.Int64, accounts.Int64
		if since.Valid && !days.Valid {
			e.HistoryDays = lantern.NoLimit
		}
		e.Received, err = moment(received)
		return e, err
	}, "SELECT user, console, homebrew, platform, consent, received, device, device_id, uses, sections, refused, stopped, size, "+
		"since, history_days, history_size, rankings_accounts, seq FROM telemetry WHERE ?1 = '' OR user = ?1 ORDER BY seq", user)
}

// Document implements server.TelemetryStore.
func (t *Telemetry) Document(_ context.Context, key server.TelemetryKey) ([]byte, error) {
	return t.one("SELECT document FROM telemetry", key)
}

// History implements server.TelemetryStore.
func (t *Telemetry) History(_ context.Context, key server.TelemetryKey) ([]byte, error) {
	return t.one("SELECT history FROM telemetry", key)
}

// Save implements server.TelemetryStore.
func (t *Telemetry) Save(_ context.Context, e server.StoredTelemetry, document, history []byte) (server.StoredTelemetry, error) {
	words := func(list []string) string { return strings.Join(list, " ") }
	days := sql.NullInt64{Int64: e.HistoryDays, Valid: e.HistoryDays > 0}
	accounts := sql.NullInt64{Int64: e.RankingsAccounts, Valid: e.RankingsAccounts > 0}
	seq := sql.NullInt64{Int64: e.Seq, Valid: e.Seq != 0}
	err := t.write(func(tx *sql.Tx) error {
		for _, table := range []string{"telemetry", "telemetry_ended"} {
			if _, err := tx.Exec("DELETE FROM "+table+ofKey, e.User, e.Console, e.Homebrew); err != nil {
				return err
			}
		}
		done, err := tx.Exec("INSERT INTO telemetry (user, console, homebrew, platform, consent, received, device, device_id, uses, "+
			"sections, refused, stopped, size, since, history_days, history_size, rankings_accounts, document, history, seq) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", e.User, e.Console, e.Homebrew, e.Platform, e.Consent,
			stamp(e.Received), e.Device, e.DeviceID, words(e.Uses), words(e.Sections), words(e.Refused), words(e.Stopped), e.Size,
			text(e.Since), days, e.HistorySize, accounts, string(document), text(string(history)), seq)
		if err != nil {
			return err
		}
		e.Seq, err = done.LastInsertId()
		return err
	})
	return e, err
}

// Drop implements server.TelemetryStore.
func (t *Telemetry) Drop(_ context.Context, key server.TelemetryKey, ended string) error {
	return t.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM telemetry"+ofKey, key.User, key.Console, key.Homebrew)
		if err != nil || ended == "" {
			return err
		}
		_, err = tx.Exec("INSERT OR REPLACE INTO telemetry_ended VALUES (?, ?, ?, ?)", key.User, key.Console, key.Homebrew, ended)
		return err
	})
}

// Ended implements server.TelemetryStore.
func (t *Telemetry) Ended(_ context.Context, key server.TelemetryKey) (string, error) {
	consent, err := t.one("SELECT consent FROM telemetry_ended", key)
	return string(consent), err
}

// Forget implements server.TelemetryStore.
func (t *Telemetry) Forget(_ context.Context, user string) error {
	return t.write(func(tx *sql.Tx) error {
		for _, table := range []string{"telemetry", "telemetry_ended"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE user = ?", user); err != nil {
				return err
			}
		}
		return nil
	})
}

// Rankings implements server.TelemetryStore.
func (t *Telemetry) Rankings(context.Context) ([]byte, error) {
	var found []byte
	err := t.file.db.QueryRow("SELECT rankings FROM telemetry_rankings").Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return found, err
}

// KeepRankings implements server.TelemetryStore.
func (t *Telemetry) KeepRankings(_ context.Context, rankings []byte) error {
	return t.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM telemetry_rankings")
		if err != nil || rankings == nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO telemetry_rankings VALUES (1, ?)", string(rankings))
		return err
	})
}
