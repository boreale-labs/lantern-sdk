// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// CodeAlphabet is the pairing alphabet (SPEC.md § 5.2): no 0, O, 1 or I.
const CodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// Scopes are the scopes a token holds, in the order the handshake lists them (SPEC.md § 4.2).
var Scopes = []string{"library", "saves", "cheats", "cheats.write", "requests", "admin", "sync.read", "sync.write", "account", "messages", "app_backups", "groups"}

// AccountName is the form of an account's name (SPEC.md § 5.7).
var AccountName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// OrderedScopes are the scopes this package knows among scopes, in their order, each once.
func OrderedScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range Scopes {
		if slices.Contains(scopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// NewToken is a new token: `et_` and 256 random bits (SPEC.md § 5.1 asks for 128 at least).
func NewToken() string {
	raw := rnd.Bytes(32)
	return "et_" + base64.RawURLEncoding.EncodeToString(raw)
}

// TokenHash is what a server keeps of a token (SPEC.md § 5.1): its SHA-256, in hex.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewDeviceID is a device's id (SPEC.md § 5.7): `d_` and 16 hex digits.
func NewDeviceID() string {
	raw := rnd.Bytes(8)
	return "d_" + hex.EncodeToString(raw)
}

// NewCode is a code of the pairing alphabet, symbols long, in groups of 4 joined by `-` (SPEC.md § 5.2).
func NewCode(symbols int) string {
	raw := rnd.Bytes(symbols)
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(CodeAlphabet[c&31]) // 256 is a multiple of the alphabet's 32 symbols: no bias
	}
	return b.String()
}

// TypedCode is a code as a user typed it, compared without case, spaces or dashes (L-5.2-14).
func TypedCode(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// User is an account (SPEC.md § 5.7): its name, state and scopes. It holds no password: the server's
// own means sign its user in. Its RatingCap holds for every device of the account, whatever the cap
// a device carries.
type User struct {
	Name string
	// Scopes are what the account may be given; a device's are cut back to them.
	Scopes []string
	// State is `active` (the default) or `frozen`.
	State     string
	Created   time.Time
	RatingCap *lantern.RatingCap
	// Suspension is why, with the State `frozen` (SPEC.md § 5.11).
	Suspension *Suspension
}

// Device is a paired device and its token (SPEC.md § 5.1), as kept: the token's hash, never the token.
type Device struct {
	ID        string
	TokenHash string
	User      string
	Name      string
	Scopes    []string
	Created   time.Time
	// Key is the device's public key (32 bytes) when it paired with one: the token is then bound to it
	// (SPEC.md § 5.4).
	Key       []byte
	RatingCap *lantern.RatingCap
	// Expires is when the token stops working; the zero time is never.
	Expires time.Time
	// Suspended holds the device back: it stays paired and is answered as a frozen account.
	Suspended bool
	// Suspension is why, with Suspended (SPEC.md § 5.11).
	Suspension *Suspension
	// Invitation is the id of the invitation the device paired with (SPEC.md § 5.5); empty when it did not.
	Invitation string
	// LastUsed is when a request last came with its token, to the minute (SPEC.md § 5.8, L-5.8-4); the zero time
	// when it is not known.
	LastUsed time.Time
	// App is the client's name and version, as it says them (SPEC.md § 5.2): shown to people, trusted for nothing.
	App *lantern.ClientApp
}

// Bound reports whether the token is bound to a device key.
func (d Device) Bound() bool { return len(d.Key) > 0 }

// Live reports whether the token has not expired at now.
func (d Device) Live(now time.Time) bool { return d.Expires.IsZero() || d.Expires.After(now) }

// IssueOptions are what a token is issued with.
type IssueOptions struct {
	// Key binds the token to a device's public key (SPEC.md § 5.4).
	Key []byte
	// RatingCap is the cap the token carries (SPEC.md § 5.6), set by whoever approved it.
	RatingCap *lantern.RatingCap
	// Lifetime is how long the token lives; zero is for ever.
	Lifetime time.Duration
	// Invitation is the id of the invitation the device came by (SPEC.md § 5.5).
	Invitation string
	// App is the client's name and version, as it says them (SPEC.md § 5.2).
	App *lantern.ClientApp
}

// Accounts is where a server keeps its accounts and devices, so that it can issue tokens by pairing
// and check them (SPEC.md § 5.1). An application implements it over its own store; MemoryAccounts is
// a complete one held in memory. Every method is called per request, from several goroutines.
//
// A method that finds nothing returns a nil pointer and a nil error. Invitations and the
// administration of accounts (SPEC.md § 5.5, § 5.7) are the family `admin`'s: a store that also implements
// AccountAdmin offers it. One's own account (§ 5.8) is the family `account`'s: a store that also implements
// DeviceKeeper offers it.
type Accounts interface {
	// User is the account named name; nil when there is none.
	User(ctx context.Context, name string) (*User, error)
	// DeviceOf is the live device whose token is token (by its hash); nil when the token is unknown,
	// revoked or expired.
	DeviceOf(ctx context.Context, token string) (*Device, error)
	// Issue makes a token for a device of user with scopes, and returns it with the device as kept.
	Issue(ctx context.Context, user, device string, scopes []string, opts IssueOptions) (string, *Device, error)
	// Devices are the live devices, of user when it is not empty.
	Devices(ctx context.Context, user string) ([]Device, error)
	// Revoke revokes a device's token at once; false when there is none.
	Revoke(ctx context.Context, deviceID string) (bool, error)
}

// DeviceKeeper is what an Accounts also implements to offer the family `account` (SPEC.md § 5.8): a device renamed by
// its user, its client's version, and when it was last used. MemoryAccounts implements it.
type DeviceKeeper interface {
	// UpdateDevice changes a device's name (when not empty) and its app (when not nil), and returns it as kept; its
	// id, token and scopes stay (L-5.8-5). A nil device for an unknown id.
	UpdateDevice(ctx context.Context, deviceID, name string, app *lantern.ClientApp) (*Device, error)
	// Used says that a request came with the device's token at when, a minute: its LastUsed. The server calls it once
	// a minute per device at most; it does nothing for a device that is not there.
	Used(ctx context.Context, deviceID string, when time.Time) error
}

// Hold is the device key of a suspended device that signed out (SPEC.md § 5.11): no key held is paired again, until
// the hold is released or its account deleted. ID is the device's former id, and Name its name.
type Hold struct {
	ID      string
	User    string
	Name    string
	Key     []byte
	Created time.Time
	// Until is when the suspension it keeps ends by itself; the zero time is when it is released (SPEC.md § 5.11).
	Until time.Time
}

// HoldKeeper is what an Accounts also implements so that a suspended device that signs out is still recognised when
// it pairs again (SPEC.md § 5.11, L-5.11-11). MemoryAccounts implements it. Without it, nothing is held, and only the
// keys of the suspended devices still paired are refused. Deleting an account deletes its holds.
type HoldKeeper interface {
	// Hold keeps the key of a device that signs out while suspended; nothing for one without a key.
	Hold(ctx context.Context, device Device) error
	// Holds are the keys held, the oldest first.
	Holds(ctx context.Context) ([]Hold, error)
	// ReleaseHold lifts a hold; false when there is none.
	ReleaseHold(ctx context.Context, id string) (bool, error)
	// KeySuspended reports whether key is held, or is that of a suspended device, its token expired or not; neither
	// once the suspension's `until` has passed.
	KeySuspended(ctx context.Context, key []byte) (bool, error)
}

// keySuspended is HoldKeeper.KeySuspended; a store without it answers from its live devices alone.
func keySuspended(ctx context.Context, accounts Accounts, key []byte, now time.Time) (bool, error) {
	if keeper, ok := accounts.(HoldKeeper); ok {
		return keeper.KeySuspended(ctx, key)
	}
	devices, err := accounts.Devices(ctx, "")
	return slices.ContainsFunc(devices, func(d Device) bool { return d.Frozen(now) && bytes.Equal(d.Key, key) }), err
}

// MemoryAccounts is an Accounts held in memory: for tests, demos, and as a reference to read.
type MemoryAccounts struct {
	mu          sync.RWMutex
	users       map[string]User
	devices     map[string]Device // by token hash
	invitations map[string]Invitation
	holds       map[string]Hold // by id
	now         func() time.Time
}

// NewMemoryAccounts is a store holding users.
func NewMemoryAccounts(users ...User) *MemoryAccounts {
	m := &MemoryAccounts{users: map[string]User{}, devices: map[string]Device{}, invitations: map[string]Invitation{}, holds: map[string]Hold{}, now: time.Now}
	for _, u := range users {
		_ = m.AddUser(u)
	}
	return m
}

// SetClock sets the clock tokens expire by (default time.Now).
func (m *MemoryAccounts) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

// AddUser adds an account, or replaces the one of that name. Its scopes are ordered, its state
// `active` when empty.
func (m *MemoryAccounts) AddUser(u User) error {
	if !AccountName.MatchString(u.Name) {
		return errors.New("lantern: an account's name is 1 to 64 letters, digits, '.', '_' and '-'")
	}
	switch u.State {
	case "":
		u.State = "active"
	case "active", "frozen":
	default:
		return errors.New("lantern: an account is active or frozen")
	}
	u.Scopes = OrderedScopes(u.Scopes)
	if u.State != "frozen" {
		u.Suspension = nil
	}
	u.Suspension = cloneSuspension(u.Suspension)
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.Created.IsZero() {
		u.Created = m.now().UTC()
	}
	m.users[u.Name] = u
	return nil
}

// SetState freezes or thaws an account: its devices answer 403 `account_frozen` while it is frozen.
func (m *MemoryAccounts) SetState(name, state string) error {
	if state != "active" && state != "frozen" {
		return errors.New("lantern: an account is active or frozen")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[name]
	if !ok {
		return errors.New("lantern: no such account")
	}
	u.State, u.Suspension = state, nil
	m.users[name] = u
	return nil
}

// User implements Accounts.
func (m *MemoryAccounts) User(_ context.Context, name string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[name]
	if !ok {
		return nil, nil
	}
	u.Scopes, u.Suspension = slices.Clone(u.Scopes), cloneSuspension(u.Suspension)
	return &u, nil
}

// DeviceOf implements Accounts.
func (m *MemoryAccounts) DeviceOf(_ context.Context, token string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// The map is keyed by the token's SHA-256: a lookup tells nothing of a token that its hash does not.
	d, ok := m.devices[TokenHash(token)]
	if !ok || !d.Live(m.now()) {
		return nil, nil
	}
	d.Scopes, d.Suspension = slices.Clone(d.Scopes), cloneSuspension(d.Suspension)
	return &d, nil
}

// Issue implements Accounts.
func (m *MemoryAccounts) Issue(_ context.Context, user, device string, scopes []string, opts IssueOptions) (string, *Device, error) {
	token := NewToken()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[user]; !ok {
		return "", nil, errors.New("lantern: no such account")
	}
	d := Device{ID: NewDeviceID(), TokenHash: TokenHash(token), User: user, Name: device, Scopes: OrderedScopes(scopes),
		Created: m.now().UTC(), Key: slices.Clone(opts.Key), RatingCap: opts.RatingCap, Invitation: opts.Invitation, App: opts.App}
	if opts.Lifetime > 0 {
		d.Expires = m.now().Add(opts.Lifetime).UTC()
	}
	m.devices[d.TokenHash] = d
	return token, &d, nil
}

// AddToken keeps a token the server did not issue here (a demo's, or one moved from another store).
func (m *MemoryAccounts) AddToken(token, user, device string, scopes []string, opts IssueOptions) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[user]; !ok {
		return nil, errors.New("lantern: no such account")
	}
	d := Device{ID: NewDeviceID(), TokenHash: TokenHash(token), User: user, Name: device, Scopes: OrderedScopes(scopes),
		Created: m.now().UTC(), Key: slices.Clone(opts.Key), RatingCap: opts.RatingCap, App: opts.App}
	if opts.Lifetime > 0 {
		d.Expires = m.now().Add(opts.Lifetime).UTC()
	}
	m.devices[d.TokenHash] = d
	return &d, nil
}

// Devices implements Accounts.
func (m *MemoryAccounts) Devices(_ context.Context, user string) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Device
	for _, d := range m.devices {
		if d.Live(m.now()) && (user == "" || d.User == user) {
			d.Suspension = cloneSuspension(d.Suspension)
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Device) int {
		if c := strings.Compare(a.User, b.User); c != 0 {
			return c
		}
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// UpdateDevice implements DeviceKeeper.
func (m *MemoryAccounts) UpdateDevice(_ context.Context, deviceID, name string, app *lantern.ClientApp) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, d := range m.devices {
		if d.ID == deviceID && d.Live(m.now()) {
			if name != "" {
				d.Name = name
			}
			if app != nil {
				d.App = app
			}
			m.devices[h] = d
			d.Scopes, d.Suspension = slices.Clone(d.Scopes), cloneSuspension(d.Suspension)
			return &d, nil
		}
	}
	return nil, nil
}

// SetSuspended holds a device back, or lifts that: it stays paired, and is answered as a frozen account's would be.
// False for an unknown one. Why it was suspended is erased either way: SuspendDevice says why.
func (m *MemoryAccounts) SetSuspended(_ context.Context, deviceID string, suspended bool) (bool, error) {
	return m.suspendDevice(deviceID, suspended, nil), nil
}

// SuspendDevice holds a device back and says why (SPEC.md § 5.11), nothing with nil; SetSuspended lifts it. False for an
// unknown one.
func (m *MemoryAccounts) SuspendDevice(_ context.Context, deviceID string, suspension *Suspension) (bool, error) {
	return m.suspendDevice(deviceID, true, suspension), nil
}

func (m *MemoryAccounts) suspendDevice(deviceID string, suspended bool, suspension *Suspension) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, d := range m.devices {
		if d.ID == deviceID {
			d.Suspended, d.Suspension = suspended, cloneSuspension(suspension)
			m.devices[h] = d
			return true
		}
	}
	return false
}

// SetSuspension implements SuspensionKeeper.
func (m *MemoryAccounts) SetSuspension(_ context.Context, name string, suspension *Suspension) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[name]
	if ok && u.State == "frozen" {
		u.Suspension = cloneSuspension(suspension)
		m.users[name] = u
	}
	return ok, nil
}

// Hold implements HoldKeeper.
func (m *MemoryAccounts) Hold(_ context.Context, device Device) error {
	if len(device.Key) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held := Hold{ID: device.ID, User: device.User, Name: device.Name, Key: slices.Clone(device.Key), Created: m.now().UTC()}
	if device.Suspension != nil {
		held.Until = device.Suspension.Until
	}
	m.holds[device.ID] = held
	return nil
}

// Holds implements HoldKeeper.
func (m *MemoryAccounts) Holds(context.Context) ([]Hold, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Hold
	for _, h := range m.holds {
		h.Key = slices.Clone(h.Key)
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b Hold) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// ReleaseHold implements HoldKeeper.
func (m *MemoryAccounts) ReleaseHold(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.holds[id]
	delete(m.holds, id)
	return ok, nil
}

// KeySuspended implements HoldKeeper.
func (m *MemoryAccounts) KeySuspended(_ context.Context, key []byte) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()
	for _, h := range m.holds {
		if bytes.Equal(h.Key, key) && (h.Until.IsZero() || h.Until.After(now)) {
			return true, nil
		}
	}
	for _, d := range m.devices {
		if d.Frozen(now) && bytes.Equal(d.Key, key) {
			return true, nil
		}
	}
	return false, nil
}

// Used implements DeviceKeeper.
func (m *MemoryAccounts) Used(_ context.Context, deviceID string, when time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, d := range m.devices {
		if d.ID == deviceID {
			d.LastUsed = when.UTC()
			m.devices[h] = d
			return nil
		}
	}
	return nil
}

// Revoke implements Accounts.
func (m *MemoryAccounts) Revoke(_ context.Context, deviceID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, d := range m.devices {
		if d.ID == deviceID {
			delete(m.devices, h)
			return true, nil
		}
	}
	return false, nil
}
