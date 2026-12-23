// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const syncSchema = 1

const syncTables = `
CREATE TABLE accounts (user TEXT PRIMARY KEY, generation TEXT NOT NULL);
CREATE TABLE collections (
    user TEXT NOT NULL,
    name TEXT NOT NULL,
    rev INTEGER NOT NULL,
    floor INTEGER NOT NULL,
    PRIMARY KEY (user, name)
);
CREATE TABLE items (
    user TEXT NOT NULL,
    collection TEXT NOT NULL,
    key TEXT NOT NULL,
    updated TEXT NOT NULL,
    value TEXT,
    deleted INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    kept TEXT NOT NULL,
    PRIMARY KEY (user, collection, key)
)
`

const (
	itemColumns  = "key, updated, value, deleted, rev"
	ofCollection = " WHERE user = ? AND collection = ?"
	tooOld       = ofCollection + " AND deleted = 1 AND kept < ?"
	// syncMost is the most `limits.sync_items` may be (SPEC.md § 13).
	syncMost = 100000
)

// Sync is a server.SyncStore in a SQLite file, safe from several goroutines and processes: give it to
// server.Options.Sync. A deletion is kept 30 days (SPEC.md § 20.5).
type Sync struct {
	file  *file
	limit int
}

var _ server.SyncStore = (*Sync)(nil)

// OpenSync opens the file at path, made when it is not there, for limit items a collection (server.DefaultSyncItems when
// 0, 100,000 at most). It fails for a link, and for a file of a newer version (a *SchemaError).
func OpenSync(path string, limit int) (*Sync, error) {
	if limit == 0 {
		limit = server.DefaultSyncItems
	}
	if limit < 0 || limit > syncMost {
		return nil, fmt.Errorf("lantern: a collection holds 1 to %d items (SPEC.md § 13), not %d", syncMost, limit)
	}
	f, err := open(path, "sync", syncSchema, syncTables)
	if err != nil {
		return nil, err
	}
	return &Sync{f, limit}, nil
}

// Close closes the file, once the server no longer uses it.
func (s *Sync) Close() error { return s.file.db.Close() }

// Limit implements server.SyncStore.
func (s *Sync) Limit() int { return s.limit }

// keptAt is when an item was kept, as the Python library writes it: it sorts as text.
func keptAt(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000+00:00") }

// cutoff is the time before which a deletion kept is dropped.
func cutoff() string { return keptAt(time.Now().AddDate(0, 0, -int(lantern.SyncTombstoneDays))) }

func newGeneration() string { return "g_" + base64.RawURLEncoding.EncodeToString(rnd.Bytes(9)) }

func readItem(rows *sql.Rows) (i lantern.SyncItem, err error) {
	var value sql.NullString
	var deleted bool
	var rev int64
	if err := rows.Scan(&i.Key, &i.Updated, &value, &deleted, &rev); err != nil {
		return i, err
	}
	i.Rev = &rev
	if deleted {
		i.Deleted = &deleted
	} else if value.Valid {
		numbers := json.NewDecoder(strings.NewReader(value.String))
		numbers.UseNumber() // a large integer stays what it is, as in an item that was sent
		err = numbers.Decode(&i.Value)
	}
	return i, err
}

// state is where a collection stands: its account's generation, its revision, and the one below which deletions were
// dropped.
type state struct {
	generation string
	rev, floor int64
}

// standing is the state of a collection; false when its account or itself is not in the file yet.
func standing(q querier, user, name string) (st state, there bool, err error) {
	err = q.QueryRow("SELECT generation, rev, floor FROM accounts JOIN collections USING (user) WHERE user = ? AND name = ?", user, name).
		Scan(&st.generation, &st.rev, &st.floor)
	if errors.Is(err, sql.ErrNoRows) {
		return st, false, nil
	}
	return st, err == nil, err
}

// settle is the state of a collection, made when it is not there, once the deletions kept too long are gone: they raise
// its floor.
func settle(tx *sql.Tx, user, name string) (state, error) {
	if _, err := tx.Exec("INSERT OR IGNORE INTO accounts VALUES (?, ?)", user, newGeneration()); err != nil {
		return state{}, err
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO collections VALUES (?, ?, 0, 0)", user, name); err != nil {
		return state{}, err
	}
	var gone sql.NullInt64
	before := cutoff()
	if err := tx.QueryRow("SELECT MAX(rev) FROM items"+tooOld, user, name, before).Scan(&gone); err != nil {
		return state{}, err
	}
	if gone.Valid {
		if _, err := tx.Exec("DELETE FROM items"+tooOld, user, name, before); err != nil {
			return state{}, err
		}
		if _, err := tx.Exec("UPDATE collections SET floor = MAX(floor, ?) WHERE user = ? AND name = ?", gone.Int64, user, name); err != nil {
			return state{}, err
		}
	}
	st, _, err := standing(tx, user, name)
	return st, err
}

// Overview implements server.SyncStore.
func (s *Sync) Overview(_ context.Context, user string) (generation string, collections map[string]lantern.SyncSummary, err error) {
	collections = map[string]lantern.SyncSummary{}
	err = s.file.write(func(tx *sql.Tx) error {
		for _, name := range lantern.SyncCollections {
			st, err := settle(tx, user, name)
			if err != nil {
				return err
			}
			var live int64
			if err := tx.QueryRow("SELECT count(*) FROM items"+ofCollection+" AND deleted = 0", user, name).Scan(&live); err != nil {
				return err
			}
			generation, collections[name] = st.generation, lantern.SyncSummary{Rev: st.rev, Items: live}
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return generation, collections, nil
}

// Read implements server.SyncStore.
func (s *Sync) Read(_ context.Context, user, collection string, since *int64) (string, int64, []lantern.SyncItem, error) {
	// The usual read writes nothing, and waits for no writer
	st, items, quiet, err := s.look(user, collection, since)
	if err == nil && !quiet {
		err = s.file.write(func(tx *sql.Tx) error {
			if st, err = settle(tx, user, collection); err != nil {
				return err
			}
			items, err = itemsOf(tx, user, collection, since, st)
			return err
		})
	}
	if err != nil {
		return "", 0, nil, err
	}
	return st.generation, st.rev, items, nil
}

// look reads a collection that a read leaves as it is; quiet is false for one that has something to write first: it is
// not there yet, or has deletions to drop.
func (s *Sync) look(user, collection string, since *int64) (st state, items []lantern.SyncItem, quiet bool, err error) {
	tx, err := s.file.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return st, nil, false, err
	}
	defer func() { err = errors.Join(err, tx.Rollback()) }()
	st, there, err := standing(tx, user, collection)
	if !there || err != nil {
		return st, nil, false, err
	}
	var old bool
	if err := tx.QueryRow("SELECT EXISTS (SELECT 1 FROM items"+tooOld+")", user, collection, cutoff()).Scan(&old); old || err != nil {
		return st, nil, false, err
	}
	items, err = itemsOf(tx, user, collection, since, st)
	return st, items, true, err
}

// itemsOf is what a read of a collection in this state gives.
func itemsOf(q querier, user, collection string, since *int64, st state) ([]lantern.SyncItem, error) {
	const from = "SELECT " + itemColumns + " FROM items" + ofCollection
	switch {
	case since == nil:
		return all(q, readItem, from+" AND deleted = 0 ORDER BY rev", user, collection)
	case *since > st.rev:
		return nil, server.NewProblem(400, "bad_request", "This revision was never given: read the collection whole.")
	case *since < st.floor:
		return nil, server.Gone("Its deletions are gone: read the collection whole.")
	}
	return all(q, readItem, from+" AND rev > ? ORDER BY rev", user, collection, *since)
}

// Merge implements server.SyncStore.
func (s *Sync) Merge(_ context.Context, user, collection, generation string, items []lantern.SyncItem, opts server.SyncMergeOptions) (string, int64, []lantern.SyncItem, error) {
	var st state
	out := make([]lantern.SyncItem, 0, len(items))
	err := s.file.write(func(tx *sql.Tx) (err error) {
		if st, err = settle(tx, user, collection); err != nil {
			return err
		}
		if generation != st.generation {
			return server.NewProblem(409, "conflict", "This sync data was deleted since: ask the user again (SPEC.md § 20.3).")
		}
		if opts.IfMatch != "" && strings.TrimSpace(opts.IfMatch) != lantern.IfMatch(st.generation, st.rev) {
			p := server.NewProblem(412, "precondition_failed", "The collection changed since it was read: read it again.")
			p.Title = "Precondition failed"
			return p
		}
		for _, sent := range items {
			have, err := one(tx, readItem, "SELECT "+itemColumns+" FROM items"+ofCollection+" AND key = ?", user, collection, sent.Key)
			if err != nil {
				return err
			}
			kept, replaced, err := lantern.SyncMerge(have, sent, opts.Now.UnixMilli(), opts.Skew)
			if err != nil {
				return server.NewProblem(400, "bad_request", "updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.")
			}
			if replaced {
				st.rev++
				rev := st.rev
				kept.Rev, kept.Extra = &rev, nil
				if err := keep(tx, user, collection, kept, opts.Now); err != nil {
					return err
				}
			}
			out = append(out, kept)
		}
		var held int
		if err := tx.QueryRow("SELECT count(*) FROM items"+ofCollection, user, collection).Scan(&held); err != nil {
			return err
		}
		if held > s.limit { // nothing of the write is kept
			return server.NewProblem(413, "too_large", "A collection holds "+strconv.Itoa(s.limit)+" items at most here.")
		}
		_, err = tx.Exec("UPDATE collections SET rev = ? WHERE user = ? AND name = ?", st.rev, user, collection)
		return err
	})
	if err != nil {
		return "", 0, nil, err
	}
	return st.generation, st.rev, out, nil
}

// keep writes an item in place of the one of its key.
func keep(tx *sql.Tx, user, collection string, item lantern.SyncItem, now time.Time) error {
	var value sql.NullString
	if !item.IsDeleted() {
		raw, err := json.Marshal(item.Value)
		if err != nil {
			return err
		}
		value = text(string(raw))
	}
	_, err := tx.Exec("INSERT INTO items (user, collection, key, updated, value, deleted, rev, kept) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT (user, collection, key) DO UPDATE SET updated = excluded.updated, value = excluded.value, "+
		"deleted = excluded.deleted, rev = excluded.rev, kept = excluded.kept",
		user, collection, item.Key, item.Updated, value, item.IsDeleted(), *item.Rev, keptAt(now))
	return err
}

// Erase implements server.SyncStore.
func (s *Sync) Erase(_ context.Context, user, collection string) (string, error) {
	generation := newGeneration()
	err := s.file.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM items WHERE user = ?1 AND (?2 = '' OR collection = ?2)", user, collection); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM collections WHERE user = ?1 AND (?2 = '' OR name = ?2)", user, collection); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO accounts VALUES (?, ?) ON CONFLICT (user) DO UPDATE SET generation = excluded.generation", user, generation)
		return err
	})
	if err != nil {
		return "", err
	}
	return generation, nil
}

// Forget implements server.SyncStore.
func (s *Sync) Forget(_ context.Context, user string) error {
	return s.file.write(func(tx *sql.Tx) error {
		for _, table := range []string{"items", "collections", "accounts"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE user = ?", user); err != nil {
				return err
			}
		}
		return nil
	})
}
