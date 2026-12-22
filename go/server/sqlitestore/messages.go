// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"time"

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
	return &Messages{f}, nil
}

// Close closes the file, once the server no longer uses it.
func (m *Messages) Close() error { return m.file.db.Close() }

// messagesWhere are the messages m that where keeps, the oldest first.
func messagesWhere(q querier, where string, args ...any) ([]server.StoredMessage, error) {
	return all(q, func(rows *sql.Rows) (o server.StoredMessage, err error) {
		var user, created, language, replyTo, kind, platform, ident, level, expires, author, device sql.NullString
		if err := rows.Scan(&o.ID, &o.Sender, &o.By, &user, &o.ClientID, &created, &o.Body, &language, &replyTo, &kind,
			&platform, &ident, &level, &expires, &author, &device, &o.Seq); err != nil {
			return o, err
		}
		o.User, o.Language, o.ReplyTo, o.Level = user.String, language.String, replyTo.String, level.String
		o.Author, o.Device = author.String, device.String
		if kind.Valid && platform.Valid && ident.Valid {
			o.Subject = &server.Subject{Kind: kind.String, Platform: platform.String, ID: ident.String}
		}
		if o.Created, err = moment(created); err != nil {
			return o, err
		}
		o.Expires, err = moment(expires)
		return o, err
	}, "SELECT id, sender, by, user, client_id, created, body, language, reply_to, subject_kind, subject_platform, "+
		"subject_ident, level, expires, author, device, seq FROM messages m WHERE "+where+" ORDER BY seq", args...)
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
func (m *Messages) Add(_ context.Context, msg server.StoredMessage, to []string) (server.StoredMessage, error) {
	err := m.file.write(func(tx *sql.Tx) error {
		old, err := find(tx, msg.Sender, msg.By, msg.ClientID)
		if err != nil {
			return err
		}
		if old != nil {
			msg = *old
			return nil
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
		if msg.Seq, err = done.LastInsertId(); err != nil || msg.User != "" {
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
		_, err := tx.Exec("DELETE FROM message_to WHERE message = ? AND user = ?", id, user)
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
		for _, table := range []string{"messages", "message_to", "message_read"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE user = ?", user); err != nil {
				return err
			}
		}
		return nil
	})
}
