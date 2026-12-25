// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const messagesSchema = 1

const messagesTables = `
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    by TEXT NOT NULL,
    user TEXT,
    client_id TEXT NOT NULL,
    created TEXT NOT NULL,
    body TEXT NOT NULL,
    language TEXT,
    reply_to TEXT,
    subject_kind TEXT,
    subject_platform TEXT,
    subject_ident TEXT,
    level TEXT,
    expires TEXT,
    author TEXT,
    device TEXT,
    hidden INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender, by, client_id)
);
CREATE INDEX messages_by_user ON messages(user, seq);
CREATE TABLE message_to (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE INDEX message_to_by_user ON message_to(user);
CREATE TABLE message_read (user TEXT PRIMARY KEY, seq INTEGER NOT NULL)
`

// messagesAdded came after the tables above, with the messages that hold more than a text. They are made when they are not
// there, and the schema stays: a version that does not know them opens the file as before, reads the texts, and what hangs
// on a message goes with it.
const messagesAdded = `
CREATE TABLE IF NOT EXISTS message_parts (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    display TEXT,
    rich TEXT,
    image TEXT,
    actions TEXT
);
CREATE TABLE IF NOT EXISTS message_removed (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_answers (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    choice TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_seen (
    message TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (message, user)
);
CREATE TABLE IF NOT EXISTS message_views (user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS message_images (
    sha256 TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    size INTEGER NOT NULL,
    added TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL
)
`

// messagesTargets came after those, in the same way: the messages chosen by telemetry, with their consoles as a JSON list.
const messagesTargets = `
CREATE TABLE IF NOT EXISTS message_targets (
    message TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    targets TEXT NOT NULL
)
`

// Messages is a server.MessageStore in a SQLite file, safe from several goroutines of one process: give it to
// server.Options.Messages.
type Messages struct{ file *file }

var _ server.MessageStore = (*Messages)(nil)

// OpenMessages opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenMessages(path string) (*Messages, error) {
	f, err := open(path, "messages", messagesSchema, messagesTables)
	if err != nil {
		return nil, err
	}
	if err := addTables(f); err != nil {
		return nil, errors.Join(err, f.db.Close())
	}
	return &Messages{f}, nil
}

// addTables makes messagesAdded and messagesTargets in a file that an earlier version made.
func addTables(f *file) error {
	for _, added := range []struct{ last, tables string }{{"message_images", messagesAdded}, {"message_targets", messagesTargets}} {
		var there int
		err := f.db.QueryRow("SELECT 1 FROM sqlite_master WHERE name = ?", added.last).Scan(&there)
		if errors.Is(err, sql.ErrNoRows) {
			err = f.write(func(tx *sql.Tx) error {
				_, err := tx.Exec(added.tables)
				return err
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Close closes the file, once the server no longer uses it.
func (m *Messages) Close() error { return m.file.db.Close() }

// messagesWhere are the messages m that where keeps, the oldest first.
func messagesWhere(q querier, where string, args ...any) ([]server.StoredMessage, error) {
	return all(q, func(rows *sql.Rows) (o server.StoredMessage, err error) {
		var user, created, language, replyTo, kind, platform, ident, level, expires, author, device, display, rich, image, actions sql.NullString
		if err := rows.Scan(&o.ID, &o.Sender, &o.By, &user, &o.ClientID, &created, &o.Body, &language, &replyTo, &kind,
			&platform, &ident, &level, &expires, &author, &device, &o.Seq, &display, &rich, &image, &actions); err != nil {
			return o, err
		}
		o.User, o.Language, o.ReplyTo, o.Level = user.String, language.String, replyTo.String, level.String
		o.Author, o.Device, o.Display, o.Image = author.String, device.String, display.String, image.String
		if kind.Valid && platform.Valid && ident.Valid {
			o.Subject = &server.Subject{Kind: kind.String, Platform: platform.String, ID: ident.String}
		}
		if o.Created, err = moment(created); err != nil {
			return o, err
		}
		if o.Expires, err = moment(expires); err != nil {
			return o, err
		}
		if o.Rich, err = objects[lantern.MessageBlock](rich); err != nil {
			return o, err
		}
		o.Actions, err = objects[lantern.MessageAction](actions)
		return o, err
	}, "SELECT id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, "+
		"subject_ident, level, expires, author, device, seq, p.display, p.rich, p.image, p.actions "+
		"FROM messages m LEFT JOIN message_parts p ON p.message = m.id WHERE "+where+" ORDER BY seq", args...)
}

// objects reads a list of objects as the files keep it; NULL is none.
func objects[T any](s sql.NullString) (out []T, err error) {
	if s.Valid {
		err = json.Unmarshal([]byte(s.String), &out)
	}
	return out, err
}

// written is a list of objects as the files keep it: compact, NULL for none.
func written[T any](list []T) (sql.NullString, error) {
	if len(list) == 0 {
		return sql.NullString{}, nil
	}
	s, err := compact(list)
	return text(s), err
}

// compact is a value as the files keep its JSON.
func compact(value any) (string, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(value)
	return strings.TrimSuffix(b.String(), "\n"), err
}

// target is a server.Target as the files keep it.
type target struct {
	Console  string `json:"console"`
	Homebrew string `json:"homebrew"`
	Device   string `json:"device"`
}

// targetsText is a list of targets as the files keep it: `[]` for one whose consoles all stopped.
func targetsText(targets []server.Target) (string, error) {
	list := make([]target, len(targets))
	for i, t := range targets {
		list[i] = target(t)
	}
	return compact(list)
}

func keepTargets(tx *sql.Tx, id string, targets []server.Target) error {
	if targets == nil {
		return nil
	}
	list, err := targetsText(targets)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO message_targets VALUES (?, ?)", id, list)
	return err
}

// keepParts keeps what a message holds beyond its text.
func keepParts(tx *sql.Tx, m server.StoredMessage) error {
	rich, err := written(m.Rich)
	if err != nil {
		return err
	}
	actions, err := written(m.Actions)
	if err != nil || m.Display == "" && m.Image == "" && !rich.Valid && !actions.Valid {
		return err
	}
	_, err = tx.Exec("INSERT INTO message_parts VALUES (?, ?, ?, ?, ?)", m.ID, text(m.Display), rich, text(m.Image), actions)
	return err
}

func find(q querier, sender, by, clientID string) (*server.StoredMessage, error) {
	found, err := messagesWhere(q, "sender = ? AND by = ? AND client_id = ?", sender, by, clientID)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func readUpTo(q querier, user string) (seq int64, err error) {
	err = q.QueryRow("SELECT seq FROM message_read WHERE user = ?", user).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// Add implements server.MessageStore.
func (m *Messages) Add(_ context.Context, msg server.StoredMessage, to []string, targets []server.Target) (server.StoredMessage, error) {
	err := m.file.write(func(tx *sql.Tx) error {
		old, err := find(tx, msg.Sender, msg.By, msg.ClientID)
		if err != nil {
			return err
		}
		if old != nil {
			msg = *old
			return nil
		}
		if msg.Image != "" {
			if used, err := changes(tx.Exec("UPDATE message_images SET used = 1 WHERE sha256 = ?", msg.Image)); err != nil {
				return err
			} else if used == 0 {
				return server.ErrNoImage
			}
		}
		var subject server.Subject
		if msg.Subject != nil {
			subject = *msg.Subject
		}
		var expires sql.NullString
		if !msg.Expires.IsZero() {
			expires = text(stamp(msg.Expires))
		}
		done, err := tx.Exec("INSERT INTO messages (id, sender, by, user, client_id, created, body, language, reply_to, "+
			"subject_kind, subject_platform, subject_ident, level, expires, author, device) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", msg.ID, msg.Sender, msg.By, text(msg.User), msg.ClientID,
			stamp(msg.Created), msg.Body, text(msg.Language), text(msg.ReplyTo), text(subject.Kind), text(subject.Platform),
			text(subject.ID), text(msg.Level), expires, text(msg.Author), text(msg.Device))
		if err != nil {
			return err
		}
		if msg.Seq, err = done.LastInsertId(); err != nil {
			return err
		}
		if err := keepTargets(tx, msg.ID, targets); err != nil {
			return err
		}
		if err := keepParts(tx, msg); err != nil || msg.User != "" {
			return err
		}
		for _, user := range to {
			if _, err := tx.Exec("INSERT OR IGNORE INTO message_to VALUES (?, ?)", msg.ID, user); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return server.StoredMessage{}, err
	}
	return msg, nil
}

// Find implements server.MessageStore.
func (m *Messages) Find(_ context.Context, sender, by, clientID string) (*server.StoredMessage, error) {
	return find(m.file.db, sender, by, clientID)
}

// View implements server.MessageStore.
func (m *Messages) View(_ context.Context, user string) ([]server.StoredMessage, error) {
	return messagesWhere(m.file.db, "(user = ?1 AND NOT hidden) OR "+
		"(user IS NULL AND EXISTS (SELECT 1 FROM message_to t WHERE t.message = m.id AND t.user = ?1))", user)
}

// Every implements server.MessageStore.
func (m *Messages) Every(_ context.Context, user string) ([]server.StoredMessage, error) {
	if user == "" {
		return messagesWhere(m.file.db, "1")
	}
	return messagesWhere(m.file.db, "user = ?", user)
}

// ReadUpTo implements server.MessageStore.
func (m *Messages) ReadUpTo(_ context.Context, user string) (int64, error) {
	return readUpTo(m.file.db, user)
}

// MarkRead implements server.MessageStore.
func (m *Messages) MarkRead(_ context.Context, user string, seq int64) (changed bool, err error) {
	err = m.file.write(func(tx *sql.Tx) error {
		read, err := readUpTo(tx, user)
		if err != nil || seq <= read {
			return err
		}
		changed = true
		_, err = tx.Exec("INSERT INTO message_read VALUES (?, ?) ON CONFLICT(user) DO UPDATE SET seq = excluded.seq", user, seq)
		return err
	})
	return changed && err == nil, err
}

// Hide implements server.MessageStore.
func (m *Messages) Hide(_ context.Context, user, id string) error {
	return m.file.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE messages SET hidden = 1 WHERE id = ? AND user = ?", id, user); err != nil {
			return err
		}
		gone, err := changes(tx.Exec("DELETE FROM message_to WHERE message = ? AND user = ?", id, user))
		if err != nil || gone == 0 {
			return err
		}
		_, err = tx.Exec("INSERT INTO message_removed VALUES (?, ?)", id, user)
		return err
	})
}

// Trim implements server.MessageStore.
func (m *Messages) Trim(_ context.Context, user string, kept int) error {
	return m.file.exec("DELETE FROM messages WHERE user IS ?1 AND seq <= "+
		"(SELECT seq FROM messages WHERE user IS ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)", text(user), kept)
}

// Purge implements server.MessageStore.
func (m *Messages) Purge(_ context.Context, until, now time.Time) error {
	return m.file.exec("DELETE FROM messages WHERE created <= ? OR expires <= ?", stamp(until), stamp(now))
}

// Forget implements server.MessageStore.
func (m *Messages) Forget(_ context.Context, user string) error {
	return m.file.write(func(tx *sql.Tx) error {
		for _, table := range []string{"messages", "message_to", "message_read", "message_removed", "message_answers",
			"message_seen", "message_views"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE user = ?", user); err != nil {
				return err
			}
		}
		return nil
	})
}

// changes is how many rows a statement changed.
func changes(done sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return done.RowsAffected()
}

// Answer implements server.MessageStore.
func (m *Messages) Answer(_ context.Context, user, id, choice string, at time.Time) (bool, error) {
	n, err := changes(m.file.db.Exec("INSERT INTO message_answers SELECT id, ?, ?, ? FROM messages WHERE id = ? "+
		"ON CONFLICT(message, user) DO UPDATE SET choice = excluded.choice, time = excluded.time WHERE choice != excluded.choice",
		user, choice, stamp(at), id))
	return n > 0, err
}

// Answers implements server.MessageStore.
func (m *Messages) Answers(_ context.Context, user string) (map[string]string, error) {
	found, err := all(m.file.db, func(rows *sql.Rows) (a [2]string, err error) {
		err = rows.Scan(&a[0], &a[1])
		return a, err
	}, "SELECT message, choice FROM message_answers WHERE user = ?", user)
	out := make(map[string]string, len(found))
	for _, a := range found {
		out[a[0]] = a[1]
	}
	return out, err
}

// ShareViews implements server.MessageStore.
func (m *Messages) ShareViews(_ context.Context, user string, share bool) error {
	if share {
		return m.file.exec("INSERT OR IGNORE INTO message_views VALUES (?)", user)
	}
	return m.file.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM message_views WHERE user = ?", user); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM message_seen WHERE user = ?", user)
		return err
	})
}

// SharesViews implements server.MessageStore.
func (m *Messages) SharesViews(_ context.Context, user string) (shares bool, err error) {
	err = m.file.db.QueryRow("SELECT EXISTS (SELECT 1 FROM message_views WHERE user = ?)", user).Scan(&shares)
	return shares, err
}

// StopViews implements server.MessageStore.
func (m *Messages) StopViews(context.Context) error {
	return m.file.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM message_views"); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM message_seen")
		return err
	})
}

// Saw implements server.MessageStore.
func (m *Messages) Saw(_ context.Context, user string, ids []string, at time.Time) error {
	return m.file.write(func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec("INSERT INTO message_seen SELECT id, ?1, ?2 FROM messages WHERE id = ?3 "+
				"AND EXISTS (SELECT 1 FROM message_views WHERE user = ?1) ON CONFLICT(message, user) DO NOTHING", user, stamp(at), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Recipients implements server.MessageStore.
func (m *Messages) Recipients(_ context.Context, id string) ([]server.Recipient, error) {
	return all(m.file.db, func(rows *sql.Rows) (r server.Recipient, err error) {
		var seen, choice, answered sql.NullString
		if err := rows.Scan(&r.User, &r.Views, &seen, &choice, &answered); err != nil {
			return r, err
		}
		r.Choice = choice.String
		if r.Seen, err = moment(seen); err != nil {
			return r, err
		}
		r.Answered, err = moment(answered)
		return r, err
	}, "SELECT u.user, v.user IS NOT NULL, s.time, a.choice, a.time FROM ("+
		"SELECT user FROM messages WHERE id = ?1 AND user IS NOT NULL UNION "+
		"SELECT user FROM message_to WHERE message = ?1 UNION "+
		"SELECT user FROM message_removed WHERE message = ?1) u "+
		"LEFT JOIN message_views v ON v.user = u.user "+
		"LEFT JOIN message_seen s ON s.message = ?1 AND s.user = u.user "+
		"LEFT JOIN message_answers a ON a.message = ?1 AND a.user = u.user ORDER BY u.user", id)
}

// Targets implements server.MessageStore.
func (m *Messages) Targets(_ context.Context, user string) (map[string][]server.Target, error) {
	return targetsOf(m.file.db, user)
}

func targetsOf(q querier, user string) (map[string][]server.Target, error) {
	found, err := all(q, func(rows *sql.Rows) (kept [2]string, err error) {
		err = rows.Scan(&kept[0], &kept[1])
		return kept, err
	}, "SELECT t.message, t.targets FROM message_targets t JOIN messages m ON m.id = t.message WHERE ?1 IS NULL OR m.user = ?1", text(user))
	if err != nil {
		return nil, err
	}
	out := make(map[string][]server.Target, len(found))
	for _, kept := range found {
		var list []target
		if err := json.Unmarshal([]byte(kept[1]), &list); err != nil {
			return nil, err
		}
		targets := make([]server.Target, len(list))
		for i, t := range list {
			targets[i] = server.Target(t)
		}
		out[kept[0]] = targets
	}
	return out, nil
}

// Untarget implements server.MessageStore.
func (m *Messages) Untarget(_ context.Context, key server.TelemetryKey) error {
	return m.file.write(func(tx *sql.Tx) error {
		found, err := targetsOf(tx, key.User)
		if err != nil {
			return err
		}
		for id, targets := range found {
			left := slices.DeleteFunc(slices.Clone(targets), func(t server.Target) bool {
				return key.User == "" || t.Console == key.Console && t.Homebrew == key.Homebrew
			})
			if len(left) == len(targets) {
				continue
			}
			list, err := targetsText(left)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE message_targets SET targets = ? WHERE message = ?", list, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// KeepImage implements server.MessageStore.
func (m *Messages) KeepImage(_ context.Context, image server.StoredImage, data []byte, at time.Time) error {
	return m.file.exec("INSERT INTO message_images (sha256, type, width, height, size, added, data) VALUES (?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT(sha256) DO UPDATE SET added = excluded.added",
		image.SHA256, image.Type, image.Width, image.Height, image.Size, stamp(at), data)
}

// Image implements server.MessageStore.
func (m *Messages) Image(_ context.Context, sha256 string) (*server.StoredImage, error) {
	image := &server.StoredImage{}
	err := m.file.db.QueryRow("SELECT sha256, type, width, height, size FROM message_images WHERE sha256 = ?", sha256).
		Scan(&image.SHA256, &image.Type, &image.Width, &image.Height, &image.Size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return image, nil
}

// ImageData implements server.MessageStore.
func (m *Messages) ImageData(_ context.Context, sha256 string) (data []byte, err error) {
	err = m.file.db.QueryRow("SELECT data FROM message_images WHERE sha256 = ?", sha256).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return data, err
}

// SweepImages implements server.MessageStore.
func (m *Messages) SweepImages(_ context.Context, before time.Time) error {
	return m.file.exec("DELETE FROM message_images WHERE (used OR added < ?) AND NOT EXISTS "+
		"(SELECT 1 FROM message_parts p WHERE p.image = message_images.sha256)", stamp(before))
}
