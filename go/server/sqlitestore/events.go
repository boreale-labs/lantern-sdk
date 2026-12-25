// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const eventsSchema = 1

const eventsTables = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    id TEXT NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    scope TEXT,
    user TEXT,
    platform TEXT,
    title_id TEXT,
    changes TEXT NOT NULL
)
`

const eventColumns = "position, id, event, data, scope, user, platform, title_id, changes"

// Events is a server.EventStore in a SQLite file, safe from several goroutines and processes: give it to
// server.EventOptions.Store, in each process of a server, with the same server.Options.Secret.
type Events struct{ rows *numbered }

var _ server.EventStore = (*Events)(nil)

// OpenEvents opens the file at path, made when it is not there. It fails for a link, and for a file of a newer version
// (a *SchemaError).
func OpenEvents(path string) (*Events, error) {
	rows, err := openNumbered(path, "events", eventsSchema, eventsTables, overwritten)
	if err != nil {
		return nil, err
	}
	return &Events{rows}, nil
}

// Close closes the file, once the server no longer uses it.
func (e *Events) Close() error { return e.rows.file.db.Close() }

// Epoch implements server.EventStore: it stays the same for the life of the file.
func (e *Events) Epoch() string { return e.rows.epoch }

// State implements server.EventStore.
func (e *Events) State(context.Context) (last, floor int64, err error) {
	return e.rows.standing(e.rows.file.db)
}

// keptChange is a server.LibraryChange as the file has it: null for no title, and for no ratings of its own.
type keptChange struct {
	Family   string        `json:"family"`
	Platform string        `json:"platform"`
	TitleID  *string       `json:"title_id"`
	Ratings  *[]keptRating `json:"ratings"`
}

type keptRating struct {
	System string                     `json:"system"`
	Rating string                     `json:"rating"`
	Extra  map[string]json.RawMessage `json:"extra"`
}

func keepChanges(changes []server.LibraryChange) (string, error) {
	out := make([]keptChange, len(changes))
	for i, c := range changes {
		out[i] = keptChange{Family: c.Family, Platform: c.Platform}
		if c.TitleID != "" {
			out[i].TitleID = &c.TitleID
		}
		if c.Ratings != nil {
			ratings := make([]keptRating, len(c.Ratings))
			for n, r := range c.Ratings {
				ratings[n] = keptRating{r.System, r.Rating, r.Extra}
				if r.Extra == nil {
					ratings[n].Extra = map[string]json.RawMessage{}
				}
			}
			out[i].Ratings = &ratings
		}
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

func readChanges(raw string) ([]server.LibraryChange, error) {
	var kept []keptChange
	if err := json.Unmarshal([]byte(raw), &kept); err != nil || len(kept) == 0 {
		return nil, err
	}
	out := make([]server.LibraryChange, len(kept))
	for i, c := range kept {
		out[i] = server.LibraryChange{Family: c.Family, Platform: c.Platform}
		if c.TitleID != nil {
			out[i].TitleID = *c.TitleID
		}
		if c.Ratings != nil {
			out[i].Ratings = make([]lantern.Rating, len(*c.Ratings))
			for n, r := range *c.Ratings {
				out[i].Ratings[n] = lantern.Rating{System: r.System, Rating: r.Rating}
				if len(r.Extra) > 0 {
					out[i].Ratings[n].Extra = r.Extra
				}
			}
		}
	}
	return out, nil
}

// Add implements server.EventStore.
func (e *Events) Add(_ context.Context, event server.StoredEvent, keep int, id func(seq int64) string) error {
	data, err := json.Marshal(event.Data)
	if err != nil {
		return err
	}
	changes, err := keepChanges(event.Changes)
	if err != nil {
		return err
	}
	_, err = e.rows.add(keep, func(tx *sql.Tx, seq int64) error {
		_, err := tx.Exec("INSERT INTO events ("+eventColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", seq, id(seq), event.Event, string(data),
			text(event.Scope), text(event.User), text(event.Platform), text(event.TitleID), changes)
		return err
	})
	return err
}

func readEvent(rows *sql.Rows) (e server.StoredEvent, err error) {
	var data, changes string
	var scope, user, platform, titleID sql.NullString
	if err := rows.Scan(&e.Seq, &e.ID, &e.Event, &data, &scope, &user, &platform, &titleID, &changes); err != nil {
		return e, err
	}
	e.Scope, e.User, e.Platform, e.TitleID = scope.String, user.String, platform.String, titleID.String
	numbers := json.NewDecoder(strings.NewReader(data))
	numbers.UseNumber() // a large integer stays what it is
	if err := numbers.Decode(&e.Data); err != nil {
		return e, fmt.Errorf("lantern: the data of event %d: %w", e.Seq, err)
	}
	if e.Changes, err = readChanges(changes); err != nil {
		return e, fmt.Errorf("lantern: the changes of event %d: %w", e.Seq, err)
	}
	return e, nil
}

// After implements server.EventStore.
func (e *Events) After(_ context.Context, seq int64) ([]server.StoredEvent, error) {
	events, err := all(e.rows.file.db, readEvent, "SELECT "+eventColumns+" FROM events WHERE position > ? ORDER BY position", seq)
	if err != nil {
		return nil, err
	}
	// Read after them: what was dropped meanwhile is not left out unsaid.
	if _, floor, err := e.State(context.Background()); err != nil {
		return nil, err
	} else if seq < floor {
		return nil, server.Gone("This event id is too old for this server: read again, then connect without one.")
	}
	return events, nil
}

// Forget implements server.EventStore.
func (e *Events) Forget(_ context.Context, user string) error {
	return e.rows.file.erase(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM events WHERE user = ?", user); err != nil {
			return err
		}
		messages, err := all(tx, readEvent, "SELECT "+eventColumns+" FROM events WHERE event = 'message'")
		if err != nil {
			return err
		}
		for _, m := range messages {
			left, held := m.Without(user)
			if !held {
				continue
			}
			data, err := json.Marshal(left.Data)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE events SET data = ? WHERE position = ?", string(data), m.Seq); err != nil {
				return err
			}
		}
		return nil
	})
}
