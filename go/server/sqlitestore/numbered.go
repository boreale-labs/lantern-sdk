// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"database/sql"
	"encoding/hex"
	"strconv"

	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// numbered is a file of rows with a position each, 1 for the first and one more for each, of which the last ones are
// kept: a table `events`, and a table `meta` that says where it stands (`seq`, `floor`) and names it (`epoch`).
type numbered struct {
	file  *file
	epoch string
}

func openNumbered(path, what string, schema int, tables string, pragmas ...string) (*numbered, error) {
	f, err := open(path, what, schema, tables, pragmas...)
	if err != nil {
		return nil, err
	}
	n := &numbered{file: f}
	err = f.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT OR IGNORE INTO meta VALUES ('epoch', ?), ('seq', '0'), ('floor', '0')", hex.EncodeToString(rnd.Bytes(4))); err != nil {
			return err
		}
		return tx.QueryRow("SELECT value FROM meta WHERE key = 'epoch'").Scan(&n.epoch)
	})
	if err != nil {
		f.db.Close()
		return nil, err
	}
	return n, nil
}

// standing is the position of the last row, and the one up to which they were dropped.
func (n *numbered) standing(q querier) (last, floor int64, err error) {
	err = q.QueryRow("SELECT s.value, f.value FROM meta s, meta f WHERE s.key = 'seq' AND f.key = 'floor'").Scan(&last, &floor)
	return last, floor, err
}

// add inserts a row at the next position, which it gives, and drops all but the last keep ones.
func (n *numbered) add(keep int, insert func(tx *sql.Tx, position int64) error) (position int64, err error) {
	err = n.file.write(func(tx *sql.Tx) error {
		last, floor, err := n.standing(tx)
		if err != nil {
			return err
		}
		position = last + 1
		if err := insert(tx, position); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE meta SET value = ? WHERE key = 'seq'", strconv.FormatInt(position, 10)); err != nil {
			return err
		}
		cut := position - int64(keep)
		if cut <= floor {
			return nil
		}
		if _, err := tx.Exec("DELETE FROM events WHERE position <= ?", cut); err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE meta SET value = ? WHERE key = 'floor'", strconv.FormatInt(cut, 10))
		return err
	})
	if err != nil {
		return 0, err
	}
	return position, nil
}
