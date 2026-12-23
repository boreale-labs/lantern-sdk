// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

const requestsSchema = 1

const requestsTables = `
CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    platform TEXT NOT NULL,
    title_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    name TEXT,
    updated TEXT,
    reason TEXT
);
CREATE INDEX requests_by_user ON requests(user)
`

const requestColumns = "id, user, platform, title_id, status, created, name, updated, reason"

// Requests is a server.RequestStore in a SQLite file, safe from several goroutines and processes: give it to
// server.Options.Requests.
type Requests struct{ file *file }

var _ server.RequestStore = (*Requests)(nil)

// OpenRequests opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenRequests(path string) (*Requests, error) {
	f, err := open(path, "requests", requestsSchema, requestsTables)
	if err != nil {
		return nil, err
	}
	return &Requests{f}, nil
}

// Close closes the file, once the server no longer uses it.
func (r *Requests) Close() error { return r.file.db.Close() }

func readRequest(rows *sql.Rows) (q server.StoredRequest, err error) {
	var created, name, updated, reason sql.NullString
	if err := rows.Scan(&q.ID, &q.User, &q.Platform, &q.TitleID, &q.Status, &created, &name, &updated, &reason); err != nil {
		return q, err
	}
	q.Name, q.Reason = name.String, reason.String
	var errs [2]error
	q.Created, errs[0] = moment(created)
	q.Updated, errs[1] = moment(updated)
	return q, errors.Join(errs[:]...)
}

// Requests implements server.RequestStore.
func (r *Requests) Requests(_ context.Context, user string) ([]server.StoredRequest, error) {
	return all(r.file.db, readRequest, "SELECT "+requestColumns+" FROM requests WHERE ?1 = '' OR user = ?1 ORDER BY rowid", user)
}

// Add implements server.RequestStore.
func (r *Requests) Add(_ context.Context, q server.StoredRequest) error {
	return r.file.exec("INSERT INTO requests ("+requestColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", q.ID, q.User, q.Platform, q.TitleID,
		q.Status, stamp(q.Created), text(q.Name), optional(q.Updated), text(q.Reason))
}

// Remove implements server.RequestStore.
func (r *Requests) Remove(_ context.Context, user, id string) (*server.StoredRequest, error) {
	return one(r.file.db, readRequest, "DELETE FROM requests WHERE id = ? AND user = ? RETURNING "+requestColumns, id, user)
}

// SetStatus implements server.RequestStore.
func (r *Requests) SetStatus(_ context.Context, id, status, reason string, updated time.Time) (*server.StoredRequest, error) {
	return one(r.file.db, readRequest, "UPDATE requests SET status = ?, reason = ?, updated = ? WHERE id = ? RETURNING "+requestColumns,
		status, text(reason), optional(updated), id)
}

// Forget implements server.RequestStore.
func (r *Requests) Forget(_ context.Context, user string) error {
	return r.file.exec("DELETE FROM requests WHERE user = ?", user)
}
