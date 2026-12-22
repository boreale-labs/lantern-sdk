// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

const activitySchema = 1

const activityTables = `
CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    user TEXT NOT NULL,
    kind TEXT NOT NULL,
    time TEXT NOT NULL,
    device TEXT NOT NULL,
    device_id TEXT NOT NULL,
    platform TEXT,
    title_id TEXT,
    homebrew TEXT,
    name TEXT
);
CREATE INDEX activity_by_user ON activity(user, seq);
CREATE INDEX activity_by_time ON activity(time)
`

// Activity is a server.ActivityStore in a SQLite file, safe from several goroutines and processes: give it to
// server.Options.Activity.
type Activity struct{ file *file }

var _ server.ActivityStore = (*Activity)(nil)

// OpenActivity opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenActivity(path string) (*Activity, error) {
	f, err := open(path, "activity", activitySchema, activityTables)
	if err != nil {
		return nil, err
	}
	return &Activity{f}, nil
}

// Close closes the file, once the server no longer uses it.
func (a *Activity) Close() error { return a.file.db.Close() }

// Add implements server.ActivityStore.
func (a *Activity) Add(_ context.Context, item server.StoredActivity, since time.Time) (kept bool, err error) {
	err = a.file.write(func(tx *sql.Tx) error {
		if item.Kind == "download" {
			var same int
			err := tx.QueryRow("SELECT 1 FROM activity WHERE user = ? AND kind = 'download' AND time > ? AND device_id = ? "+
				"AND platform IS ? AND title_id IS ? AND homebrew IS ? LIMIT 1",
				item.User, stamp(since), item.DeviceID, text(item.Platform), text(item.TitleID), text(item.Homebrew)).Scan(&same)
			if !errors.Is(err, sql.ErrNoRows) {
				return err // nil when there is one
			}
		}
		if _, err := tx.Exec("INSERT INTO activity (id, user, kind, time, device, device_id, platform, title_id, homebrew, name) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", item.ID, item.User, item.Kind, stamp(item.Time), item.Device, item.DeviceID,
			text(item.Platform), text(item.TitleID), text(item.Homebrew), text(item.Name)); err != nil {
			return err
		}
		kept = true
		_, err := tx.Exec("DELETE FROM activity WHERE user = ?1 AND seq <= "+
			"(SELECT seq FROM activity WHERE user = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)", item.User, server.ActivityLimit)
		return err
	})
	return kept && err == nil, err
}

// Activity implements server.ActivityStore.
func (a *Activity) Activity(_ context.Context, user string, since time.Time) ([]server.StoredActivity, error) {
	return all(a.file.db, func(rows *sql.Rows) (item server.StoredActivity, err error) {
		var at, platform, titleID, homebrew, name sql.NullString
		if err := rows.Scan(&item.ID, &item.User, &item.Kind, &at, &item.Device, &item.DeviceID, &platform, &titleID,
			&homebrew, &name, &item.Seq); err != nil {
			return item, err
		}
		item.Platform, item.TitleID, item.Homebrew, item.Name = platform.String, titleID.String, homebrew.String, name.String
		item.Time, err = moment(at)
		return item, err
	}, "SELECT id, user, kind, time, device, device_id, platform, title_id, homebrew, name, seq FROM activity "+
		"WHERE user = ? AND time > ? ORDER BY seq DESC", user, stamp(since))
}

// Purge implements server.ActivityStore.
func (a *Activity) Purge(_ context.Context, until time.Time) error {
	return a.file.exec("DELETE FROM activity WHERE time <= ?", stamp(until))
}

// Forget implements server.ActivityStore.
func (a *Activity) Forget(_ context.Context, user string) error {
	return a.file.exec("DELETE FROM activity WHERE user = ?", user)
}
