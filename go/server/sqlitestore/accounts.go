// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const accountsSchema = 2

const accountsTables = `
CREATE TABLE users (
    name TEXT PRIMARY KEY,
    scopes TEXT NOT NULL,
    state TEXT NOT NULL,
    created TEXT NOT NULL,
    rating_cap TEXT
);
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created TEXT NOT NULL,
    key BLOB,
    rating_cap TEXT,
    invitation TEXT,
    expires TEXT,
    last_used TEXT,
    suspended INTEGER NOT NULL DEFAULT 0,
    app TEXT
);
CREATE INDEX devices_by_user ON devices(user);
CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    expires TEXT NOT NULL,
    devices INTEGER NOT NULL,
    used INTEGER NOT NULL,
    rating_cap TEXT,
    note TEXT,
    created TEXT NOT NULL
)
`

// accountsHolds are the keys of the suspended devices that signed out (SPEC.md § 5.11), made at each open rather than
// with a new schema: a file of schema 2 gains it, and an older library leaves it be.
const accountsHolds = `
CREATE TABLE IF NOT EXISTS holds (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    key BLOB NOT NULL,
    created TEXT NOT NULL
)`

// accountsLater is what a file of another library may lack: the first two in one of schema 1, the last in one of
// schema 2 from before 0.6.0. It goes when no such file is left to open, as in the Python library.
var accountsLater = []struct{ table, column, definition string }{
	{"users", "rating_cap", "TEXT"},
	{"devices", "suspended", "INTEGER NOT NULL DEFAULT 0"},
	{"devices", "app", "TEXT"},
}

const (
	userColumns       = "name, scopes, state, created, rating_cap"
	deviceColumns     = "id, token_hash, user, device, scopes, created, key, rating_cap, invitation, expires, last_used, suspended, app"
	invitationColumns = "id, code, user, scopes, expires, devices, used, rating_cap, note, created"
)

var (
	errNoAccount = errors.New("lantern: no such account")
	errState     = errors.New("lantern: an account is active or frozen")
	errName      = errors.New("lantern: an account's name is 1 to 64 letters, digits, '.', '_' and '-'")
)

// Accounts are the accounts of a server, their devices and their invitations in a SQLite file, safe from several
// goroutines and processes: give it to server.Options.Accounts. It is also the server.AccountAdmin, the
// server.DeviceKeeper and the server.HoldKeeper, as server.MemoryAccounts is.
//
// Of a token, its hash alone is kept. An invitation's code is kept as it was shown, for the administration shows it
// again: hence a file for its owner's eyes only. Times are kept to the second.
type Accounts struct{ file *file }

var (
	_ server.Accounts     = (*Accounts)(nil)
	_ server.AccountAdmin = (*Accounts)(nil)
	_ server.DeviceKeeper = (*Accounts)(nil)
	_ server.HoldKeeper   = (*Accounts)(nil)
)

// OpenAccounts opens the file at path, made when it is not there. It fails for a link, and for a file of a newer
// version (a *SchemaError).
func OpenAccounts(path string) (*Accounts, error) {
	// Each commit reaches the disk: a token revoked must not come back after a power cut
	f, err := open(path, "accounts", accountsSchema, accountsTables, synced)
	if err != nil {
		return nil, err
	}
	holds := func(tx *sql.Tx) error {
		_, err := tx.Exec(accountsHolds)
		return err
	}
	if err := errors.Join(addAccountsLater(f), f.write(holds)); err != nil {
		return nil, errors.Join(err, f.db.Close())
	}
	return &Accounts{f}, nil
}

// addAccountsLater adds accountsLater to a file that lacks some, which is then of this version's schema.
func addAccountsLater(f *file) error {
	missing := func(q querier) (statements string, err error) {
		for _, c := range accountsLater {
			var n int
			if err := q.QueryRow("SELECT count(*) FROM pragma_table_info(?) WHERE name = ?", c.table, c.column).Scan(&n); err != nil {
				return "", err
			}
			if n == 0 {
				statements += "ALTER TABLE " + c.table + " ADD COLUMN " + c.column + " " + c.definition + ";\n"
			}
		}
		return statements, nil
	}
	if statements, err := missing(f.db); statements == "" || err != nil {
		return err
	}
	return f.write(func(tx *sql.Tx) error {
		statements, err := missing(tx) // another process may have done it meanwhile
		if statements == "" || err != nil {
			return err
		}
		_, err = tx.Exec(statements + "PRAGMA user_version = 2")
		return err
	})
}

// Close closes the file, once the server no longer uses it.
func (a *Accounts) Close() error { return a.file.db.Close() }

// document is an optional document as the files keep it: NULL when there is none.
func document[T any](doc *T) (sql.NullString, error) {
	if doc == nil {
		return sql.NullString{}, nil
	}
	raw, err := json.Marshal(doc)
	return sql.NullString{String: string(raw), Valid: true}, err
}

// read reads an optional document of a file. One that cannot be read is an error, never nothing: a rating cap that was
// passed over would show a child everything.
func read[T any](s sql.NullString) (*T, error) {
	if !s.Valid {
		return nil, nil
	}
	doc := new(T)
	return doc, json.Unmarshal([]byte(s.String), doc)
}

// scopesText is a list of scopes as the files keep it.
func scopesText(scopes []string) (string, error) {
	raw, err := json.Marshal(slices.Concat([]string{}, scopes)) // never null
	return string(raw), err
}

func scopesOf(text string) (scopes []string, err error) {
	return scopes, json.Unmarshal([]byte(text), &scopes)
}

// optional is an optional time as the files keep it: NULL for the zero time.
func optional(t time.Time) sql.NullString {
	if t.IsZero() {
		return sql.NullString{}
	}
	return text(stamp(t))
}

// second is a time as it is read again.
func second(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

func readUser(rows *sql.Rows) (u server.User, err error) {
	var scopes string
	var created, ratingCap sql.NullString
	if err := rows.Scan(&u.Name, &scopes, &u.State, &created, &ratingCap); err != nil {
		return u, err
	}
	var errs [3]error
	u.Scopes, errs[0] = scopesOf(scopes)
	u.Created, errs[1] = moment(created)
	u.RatingCap, errs[2] = read[lantern.RatingCap](ratingCap)
	return u, errors.Join(errs[:]...)
}

func readDevice(rows *sql.Rows) (d server.Device, err error) {
	var scopes string
	var created, ratingCap, invitation, expires, lastUsed, app sql.NullString
	if err := rows.Scan(&d.ID, &d.TokenHash, &d.User, &d.Name, &scopes, &created, &d.Key, &ratingCap, &invitation, &expires,
		&lastUsed, &d.Suspended, &app); err != nil {
		return d, err
	}
	d.Invitation = invitation.String
	var errs [6]error
	d.Scopes, errs[0] = scopesOf(scopes)
	d.Created, errs[1] = moment(created)
	d.RatingCap, errs[2] = read[lantern.RatingCap](ratingCap)
	d.Expires, errs[3] = moment(expires)
	d.LastUsed, errs[4] = moment(lastUsed)
	d.App, errs[5] = read[lantern.ClientApp](app)
	return d, errors.Join(errs[:]...)
}

func readInvitation(rows *sql.Rows) (i server.Invitation, err error) {
	var scopes string
	var expires, ratingCap, note, created sql.NullString
	if err := rows.Scan(&i.ID, &i.Code, &i.User, &scopes, &expires, &i.Devices, &i.Used, &ratingCap, &note, &created); err != nil {
		return i, err
	}
	i.Note = note.String
	var errs [4]error
	i.Scopes, errs[0] = scopesOf(scopes)
	i.Expires, errs[1] = moment(expires)
	i.RatingCap, errs[2] = read[lantern.RatingCap](ratingCap)
	i.Created, errs[3] = moment(created)
	return i, errors.Join(errs[:]...)
}

// one is the first row of a query; nil when there is none.
func one[T any](q querier, read func(*sql.Rows) (T, error), query string, args ...any) (*T, error) {
	found, err := all(q, read, query, args...)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func userOf(q querier, name string) (*server.User, error) {
	return one(q, readUser, "SELECT "+userColumns+" FROM users WHERE name = ?", name)
}

// changed runs one change, in a transaction of its own, and says whether it changed a row.
func (f *file) changed(query string, args ...any) (bool, error) {
	done, err := f.db.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := done.RowsAffected()
	return n > 0, err
}

// User implements server.Accounts.
func (a *Accounts) User(_ context.Context, name string) (*server.User, error) {
	return userOf(a.file.db, name)
}

// Users implements server.AccountAdmin.
func (a *Accounts) Users(context.Context) ([]server.User, error) {
	return all(a.file.db, readUser, "SELECT "+userColumns+" FROM users ORDER BY name")
}

// CreateUser implements server.AccountAdmin.
func (a *Accounts) CreateUser(_ context.Context, u server.User) error {
	if !server.AccountName.MatchString(u.Name) {
		return errName
	}
	switch u.State {
	case "":
		u.State = "active"
	case "active", "frozen":
	default:
		return errState
	}
	if u.Created.IsZero() {
		u.Created = time.Now()
	}
	scopes, err1 := scopesText(server.OrderedScopes(u.Scopes))
	ratingCap, err2 := document(u.RatingCap)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	made, err := a.file.changed("INSERT INTO users ("+userColumns+") VALUES (?, ?, ?, ?, ?) ON CONFLICT (name) DO NOTHING",
		u.Name, scopes, u.State, stamp(u.Created), ratingCap)
	if err == nil && !made {
		return server.ErrAccountExists
	}
	return err
}

// UpdateUser implements server.AccountAdmin. The scopes of the account's devices are cut back with its own, for good.
func (a *Accounts) UpdateUser(_ context.Context, name, state string, scopes []string) (u *server.User, err error) {
	if state != "" && state != "active" && state != "frozen" {
		return nil, errState
	}
	err = a.file.write(func(tx *sql.Tx) error {
		if u, err = userOf(tx, name); u == nil || err != nil {
			return err
		}
		if state != "" {
			u.State = state
		}
		if scopes != nil {
			u.Scopes = server.OrderedScopes(scopes)
			devices, err := all(tx, readDevice, "SELECT "+deviceColumns+" FROM devices WHERE user = ?", name)
			if err != nil {
				return err
			}
			for _, d := range devices {
				kept, err := scopesText(slices.DeleteFunc(d.Scopes, func(s string) bool { return !slices.Contains(u.Scopes, s) }))
				if err != nil {
					return err
				}
				if _, err := tx.Exec("UPDATE devices SET scopes = ? WHERE id = ?", kept, d.ID); err != nil {
					return err
				}
			}
		}
		kept, err := scopesText(u.Scopes)
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE users SET scopes = ?, state = ? WHERE name = ?", kept, u.State, name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// SetRatingCap gives an account the most it may see of what is rated (SPEC.md § 5.6), or lifts it with nil; false for an
// unknown name.
func (a *Accounts) SetRatingCap(_ context.Context, name string, ratingCap *lantern.RatingCap) (bool, error) {
	kept, err := document(ratingCap)
	if err != nil {
		return false, err
	}
	return a.file.changed("UPDATE users SET rating_cap = ? WHERE name = ?", kept, name)
}

// DeleteUser implements server.AccountAdmin.
func (a *Accounts) DeleteUser(_ context.Context, name string) (bool, error) {
	return a.file.changed("DELETE FROM users WHERE name = ?", name) // its devices and invitations go with it
}

// DeviceOf implements server.Accounts.
func (a *Accounts) DeviceOf(_ context.Context, token string) (*server.Device, error) {
	// Found by the token's SHA-256: the time it takes tells nothing of a token that its hash does not
	d, err := one(a.file.db, readDevice, "SELECT "+deviceColumns+" FROM devices WHERE token_hash = ?", server.TokenHash(token))
	if d == nil || err != nil || !d.Live(time.Now()) {
		return nil, err
	}
	return d, nil
}

// Issue implements server.Accounts.
func (a *Accounts) Issue(_ context.Context, user, device string, scopes []string, opts server.IssueOptions) (string, *server.Device, error) {
	token := server.NewToken()
	d, err := a.AddToken(token, user, device, scopes, opts)
	if err != nil {
		return "", nil, err
	}
	return token, d, nil
}

// AddToken keeps a token the server did not issue here (a demo's, or one moved from another store): its hash.
func (a *Accounts) AddToken(token, user, device string, scopes []string, opts server.IssueOptions) (*server.Device, error) {
	now := time.Now()
	d := server.Device{ID: server.NewDeviceID(), TokenHash: server.TokenHash(token), User: user, Name: device,
		Scopes: server.OrderedScopes(scopes), Created: second(now), RatingCap: opts.RatingCap, Invitation: opts.Invitation, App: opts.App}
	if len(opts.Key) > 0 {
		d.Key = slices.Clone(opts.Key)
	}
	if opts.Lifetime > 0 {
		d.Expires = second(now.Add(opts.Lifetime))
	}
	held, err1 := scopesText(d.Scopes)
	ratingCap, err2 := document(d.RatingCap)
	app, err3 := document(d.App)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	err := a.file.write(func(tx *sql.Tx) error {
		if u, err := userOf(tx, user); err != nil {
			return err
		} else if u == nil {
			return errNoAccount
		}
		_, err := tx.Exec("INSERT INTO devices ("+deviceColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?)", d.ID, d.TokenHash,
			d.User, d.Name, held, stamp(d.Created), d.Key, ratingCap, text(d.Invitation), optional(d.Expires), app)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// Devices implements server.Accounts.
func (a *Accounts) Devices(_ context.Context, user string) ([]server.Device, error) {
	found, err := all(a.file.db, readDevice, "SELECT "+deviceColumns+" FROM devices WHERE ?1 = '' OR user = ?1 ORDER BY user, created, id", user)
	now := time.Now()
	return slices.DeleteFunc(found, func(d server.Device) bool { return !d.Live(now) }), err
}

// UpdateDevice implements server.DeviceKeeper.
func (a *Accounts) UpdateDevice(_ context.Context, deviceID, name string, app *lantern.ClientApp) (d *server.Device, err error) {
	version, err := document(app)
	if err != nil {
		return nil, err
	}
	err = a.file.write(func(tx *sql.Tx) error {
		// COALESCE: what is not given stays
		if _, err := tx.Exec("UPDATE devices SET device = COALESCE(?, device), app = COALESCE(?, app) WHERE id = ?", text(name), version,
			deviceID); err != nil {
			return err
		}
		d, err = one(tx, readDevice, "SELECT "+deviceColumns+" FROM devices WHERE id = ?", deviceID)
		return err
	})
	if d == nil || err != nil || !d.Live(time.Now()) {
		return nil, err
	}
	return d, nil
}

// SetSuspended holds a device back, or lifts that: it stays paired, and is answered as a frozen account's would be. False
// for an unknown one.
func (a *Accounts) SetSuspended(_ context.Context, deviceID string, suspended bool) (bool, error) {
	return a.file.changed("UPDATE devices SET suspended = ? WHERE id = ?", suspended, deviceID)
}

// Used implements server.DeviceKeeper.
func (a *Accounts) Used(_ context.Context, deviceID string, when time.Time) error {
	return a.file.exec("UPDATE devices SET last_used = ? WHERE id = ?", stamp(when), deviceID)
}

// Revoke implements server.Accounts.
func (a *Accounts) Revoke(_ context.Context, deviceID string) (bool, error) {
	return a.file.changed("DELETE FROM devices WHERE id = ?", deviceID)
}

// Hold implements server.HoldKeeper.
func (a *Accounts) Hold(_ context.Context, device server.Device) error {
	if len(device.Key) == 0 {
		return nil
	}
	return a.file.exec("INSERT OR REPLACE INTO holds (id, user, device, key, created) VALUES (?, ?, ?, ?, ?)",
		device.ID, device.User, device.Name, device.Key, stamp(time.Now()))
}

func readHold(rows *sql.Rows) (h server.Hold, err error) {
	var created sql.NullString
	if err := rows.Scan(&h.ID, &h.User, &h.Name, &h.Key, &created); err != nil {
		return h, err
	}
	h.Created, err = moment(created)
	return h, err
}

// Holds implements server.HoldKeeper.
func (a *Accounts) Holds(context.Context) ([]server.Hold, error) {
	return all(a.file.db, readHold, "SELECT id, user, device, key, created FROM holds ORDER BY created, id")
}

// ReleaseHold implements server.HoldKeeper.
func (a *Accounts) ReleaseHold(_ context.Context, id string) (bool, error) {
	return a.file.changed("DELETE FROM holds WHERE id = ?", id)
}

// KeySuspended implements server.HoldKeeper.
func (a *Accounts) KeySuspended(_ context.Context, key []byte) (bool, error) {
	var found bool
	err := a.file.db.QueryRow("SELECT EXISTS (SELECT 1 FROM holds WHERE key = ?1) OR "+
		"EXISTS (SELECT 1 FROM devices WHERE key = ?1 AND suspended <> 0)", key).Scan(&found)
	return found, err
}

// CreateInvitation implements server.AccountAdmin.
func (a *Accounts) CreateInvitation(_ context.Context, inv server.Invitation) (server.Invitation, error) {
	inv.ID = "i_" + base64.RawURLEncoding.EncodeToString(rnd.Bytes(9))
	inv.Used, inv.Scopes = 0, server.OrderedScopes(inv.Scopes)
	inv.Expires, inv.Created = second(inv.Expires), second(time.Now())
	scopes, err1 := scopesText(inv.Scopes)
	ratingCap, err2 := document(inv.RatingCap)
	if err := errors.Join(err1, err2); err != nil {
		return server.Invitation{}, err
	}
	err := a.file.write(func(tx *sql.Tx) error {
		if u, err := userOf(tx, inv.User); err != nil {
			return err
		} else if u == nil {
			return errNoAccount
		}
		others, err := all(tx, readInvitation, "SELECT "+invitationColumns+" FROM invitations")
		if err != nil {
			return err
		}
		for taken := true; taken; {
			inv.Code = server.NewCode(16) // 80 bits (SPEC.md § 5.5)
			taken = slices.ContainsFunc(others, func(o server.Invitation) bool { return server.TypedCode(o.Code) == server.TypedCode(inv.Code) })
		}
		_, err = tx.Exec("INSERT INTO invitations ("+invitationColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", inv.ID, inv.Code, inv.User,
			scopes, stamp(inv.Expires), inv.Devices, inv.Used, ratingCap, text(inv.Note), stamp(inv.Created))
		return err
	})
	if err != nil {
		return server.Invitation{}, err
	}
	return inv, nil
}

// Invitations implements server.AccountAdmin.
func (a *Accounts) Invitations(context.Context) ([]server.Invitation, error) {
	found, err := all(a.file.db, readInvitation, "SELECT "+invitationColumns+" FROM invitations ORDER BY created, id")
	now := time.Now()
	return slices.DeleteFunc(found, func(i server.Invitation) bool { return !i.Redeemable(now) }), err
}

// RevokeInvitation implements server.AccountAdmin.
func (a *Accounts) RevokeInvitation(_ context.Context, id string) (bool, error) {
	return a.file.changed("DELETE FROM invitations WHERE id = ?", id)
}

// Redeem implements server.AccountAdmin.
func (a *Accounts) Redeem(_ context.Context, code string) (found *server.Invitation, err error) {
	typed := []byte(server.TypedCode(code))
	err = a.file.write(func(tx *sql.Tx) error {
		invitations, err := all(tx, readInvitation, "SELECT "+invitationColumns+" FROM invitations")
		if err != nil {
			return err
		}
		for i := range invitations { // every code is compared, in time that tells nothing of which matched
			if subtle.ConstantTimeCompare([]byte(server.TypedCode(invitations[i].Code)), typed) == 1 {
				found = &invitations[i]
			}
		}
		if found == nil || !found.Redeemable(time.Now()) {
			found = nil
			return nil
		}
		found.Used++
		_, err = tx.Exec("UPDATE invitations SET used = ? WHERE id = ?", found.Used, found.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}
