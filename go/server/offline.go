// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// What a server signs for when it is away (SPEC.md § 27), and what it keeps to take it back: Options.Offline.
//
// A permit cannot be called back. So the server remembers the list of each one that is still good, and compares it, at
// each request of the family, with what its device may read now: whatever took a right away (a device revoked, an account
// frozen, a file hidden or removed, a rating cap), what changed is withdrawn, without a hook in each place that changes a
// right.

const (
	// permitsFollowed for one device and one platform: more than one only while a file is away for a moment.
	permitsFollowed = 8
	// cardsKept is the consoles one device may have a card for.
	cardsKept = 4
)

// OfflineSettings is what the server's owner chose of the permits, which Server.SetOffline changes while it runs.
type OfflineSettings struct {
	// Off offers the family to nobody.
	Off bool
	// Lifetime is how many seconds a permit is good, an hour to 30 days (a week by default): the longest that a right
	// withdrawn can last at a holder cut off from the server, which an owner is told where they set it (L-27.7-1).
	Lifetime int64
	// Peers is whether consoles give files on a permit too (§ 27.5).
	Peers bool
}

// OfflineQuery is who asks for a permit.
type OfflineQuery struct {
	// Platform is the one the caller named, empty when it named none.
	Platform string
	// Address is the caller's network address, as the server sees it behind the proxies it trusts.
	Address string
	// Account and DeviceID are the caller's.
	Account, DeviceID string
}

// OfflineMirrorNamer names the mirrors that take permits (SPEC.md § 27.1): each checks them with a Holder.
type OfflineMirrorNamer func(ctx context.Context, q OfflineQuery) ([]lantern.OfflineMirror, error)

// StoredPermit is a permit still good, as the server follows it: whose, and the list it stands for.
type StoredPermit struct {
	// ID is what the store calls it, from 1, higher for each one added; Add gives it.
	ID int64
	// Device is the device's id, Platform the one it asked for, empty for all, and Key the KeyID of its key.
	Device, Platform, Key string
	// Exp is the latest end of the permits this one stands for.
	Iat, Exp int64
	Root     string
}

// StoredCard is the card of a console that shares: its peer's uid, the device it was given to, and when it ends.
type StoredCard struct {
	Peer, Device string
	Exp          int64
}

// OfflineState is what an OfflineStore keeps, inside one change of it. Its methods give no error: once one fails, they do
// nothing more, and Changing gives the error and keeps nothing of the change.
type OfflineState interface {
	// Permits are all, the oldest first.
	Permits() []StoredPermit
	// Files is the list of this root, in ascending order; empty when no permit has it.
	Files(root string) []string
	// Add follows a permit, whose list is files, in ascending order.
	Add(p StoredPermit, files []string)
	// Drop follows it no more; its list goes with the last permit that has it.
	Drop(p StoredPermit)
	// WithdrawnAt is when what was withdrawn last changed, 0 at first.
	WithdrawnAt() int64
	Withdrawn() *lantern.Withdrawn
	// Withdraw adds the entries of w, or puts them later, never earlier, and says that the list changed at w.Iat.
	Withdraw(w lantern.Withdrawn)
	// ForgetWithdrawn drops the entries of before that time, and says that the list changed at iat if there were any.
	ForgetWithdrawn(iat, before int64) bool
	Cards() []StoredCard
	// KeepCard keeps a card, in place of the one of the same peer.
	KeepCard(c StoredCard)
	DropCard(peer string)
	// Account is the value of an account in a permit: NewPermitAccount the first time, the same after (L-27.1-4).
	Account(user string) string
	ForgetAccount(user string)
}

// OfflineStore is where a server keeps what it signed (SPEC.md § 27). A server that forgot what it signed would never
// withdraw it (L-27.3-2): a real one keeps it in a file, with package sqlitestore.
type OfflineStore interface {
	// Changing runs work on what is kept: one change at a time, for all the processes of the server, whole or not at all
	// (when work fails, nothing is kept), and once made, it outlives a power cut.
	Changing(ctx context.Context, work func(OfflineState) error) error
}

// NewPermitAccount is a new value of an account in a permit, which says nothing of it.
func NewPermitAccount() string { return "a_" + base64.RawURLEncoding.EncodeToString(rnd.Bytes(16)) }

type withdrawnName struct {
	file bool
	name string
}

// memoryOffline is what a MemoryOfflineStore holds.
type memoryOffline struct {
	next, at  int64
	permits   []StoredPermit
	lists     map[string][]string
	withdrawn map[withdrawnName]int64
	cards     map[string]StoredCard
	accounts  map[string]string
}

func (m *memoryOffline) Permits() []StoredPermit    { return slices.Clone(m.permits) }
func (m *memoryOffline) Files(root string) []string { return m.lists[root] }

func (m *memoryOffline) Add(p StoredPermit, files []string) {
	if _, ok := m.lists[p.Root]; !ok {
		m.lists[p.Root] = slices.Clone(files)
	}
	m.next++
	p.ID = m.next
	m.permits = append(m.permits, p)
}

func (m *memoryOffline) Drop(p StoredPermit) {
	m.permits = slices.DeleteFunc(m.permits, func(q StoredPermit) bool { return q.ID == p.ID })
	if !slices.ContainsFunc(m.permits, func(q StoredPermit) bool { return q.Root == p.Root }) {
		delete(m.lists, p.Root)
	}
}

func (m *memoryOffline) WithdrawnAt() int64 { return m.at }

func (m *memoryOffline) Withdrawn() *lantern.Withdrawn {
	w := &lantern.Withdrawn{Iat: m.at, Keys: map[string]int64{}, Files: map[string]int64{}}
	for n, at := range m.withdrawn {
		if n.file {
			w.Files[n.name] = at
		} else {
			w.Keys[n.name] = at
		}
	}
	return w
}

func (m *memoryOffline) Withdraw(w lantern.Withdrawn) {
	for name, at := range w.Keys {
		n := withdrawnName{false, name}
		m.withdrawn[n] = max(at, m.withdrawn[n])
	}
	for name, at := range w.Files {
		n := withdrawnName{true, name}
		m.withdrawn[n] = max(at, m.withdrawn[n])
	}
	m.at = w.Iat
}

func (m *memoryOffline) ForgetWithdrawn(iat, before int64) bool {
	count := len(m.withdrawn)
	maps.DeleteFunc(m.withdrawn, func(_ withdrawnName, at int64) bool { return at < before })
	if len(m.withdrawn) == count {
		return false
	}
	m.at = iat
	return true
}

func (m *memoryOffline) Cards() []StoredCard {
	out := make([]StoredCard, 0, len(m.cards))
	for _, peer := range slices.Sorted(maps.Keys(m.cards)) {
		out = append(out, m.cards[peer])
	}
	return out
}

func (m *memoryOffline) KeepCard(c StoredCard) { m.cards[c.Peer] = c }
func (m *memoryOffline) DropCard(peer string)  { delete(m.cards, peer) }

func (m *memoryOffline) Account(user string) string {
	if _, ok := m.accounts[user]; !ok {
		m.accounts[user] = NewPermitAccount()
	}
	return m.accounts[user]
}

func (m *memoryOffline) ForgetAccount(user string) { delete(m.accounts, user) }

// MemoryOfflineStore is an OfflineStore held in memory, for tests and demos: a server that restarts with it forgets the
// permits it signed, and never withdraws them.
type MemoryOfflineStore struct {
	mu    sync.Mutex
	state *memoryOffline
}

// NewMemoryOfflineStore is an empty store.
func NewMemoryOfflineStore() *MemoryOfflineStore {
	return &MemoryOfflineStore{state: &memoryOffline{lists: map[string][]string{}, withdrawn: map[withdrawnName]int64{},
		cards: map[string]StoredCard{}, accounts: map[string]string{}}}
}

// Changing implements OfflineStore.
func (m *MemoryOfflineStore) Changing(_ context.Context, work func(OfflineState) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := *m.state
	next.permits, next.lists = slices.Clone(next.permits), maps.Clone(next.lists)
	next.withdrawn, next.cards, next.accounts = maps.Clone(next.withdrawn), maps.Clone(next.cards), maps.Clone(next.accounts)
	if err := work(&next); err != nil {
		return err
	}
	m.state = &next
	return nil
}

// What a device may read.

// readable is the files a device may read now: every one, and files, those its permit lists, in ascending order, whose
// tree has the root.
type readable struct {
	every map[string]bool
	files []string
	root  string
}

// whole is whether its permit lists all of them.
func (l *readable) whole() bool { return len(l.every) == len(l.files) }

// remembered is what was worked out for a key, for limit keys at most.
type remembered[K comparable, V any] struct {
	mu    sync.Mutex
	limit int
	held  map[K]V
}

func (m *remembered[K, V]) get(key K) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.held[key]
	return v, ok
}

func (m *remembered[K, V]) keep(key K, value V) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held == nil || len(m.held) >= m.limit {
		m.held = map[K]V{}
	}
	m.held[key] = value
}

// permits is what a server signs in advance (SPEC.md § 27.1 to § 27.3, § 27.5), over an OfflineStore.
type permits struct {
	store   OfflineStore
	uid     string
	key     ed25519.PrivateKey
	mirrors OfflineMirrorNamer
	away    func(context.Context) ([]string, error)

	mu       sync.Mutex
	settings OfflineSettings
	signed   *lantern.OfflineWithdrawn // the last list that was signed

	// roots are FilesRoot's, by the SHA-256 of the lists: the tree of a large library is long to make, and changes only
	// with it. complete are the pairs of roots of which nothing of the first is missing in the second.
	roots    remembered[[sha256.Size]byte, string]
	complete remembered[[2]string, bool]
}

func (o OfflineSettings) withDefaults() (OfflineSettings, error) {
	if o.Lifetime == 0 {
		o.Lifetime = lantern.OfflineLifetime
	}
	if o.Lifetime < lantern.OfflineLifetimeLeast || o.Lifetime > lantern.OfflineLifetimeMost {
		return o, errors.New("lantern: OfflineSettings.Lifetime is 3600 to 2592000 seconds (SPEC.md § 27)")
	}
	return o, nil
}

// setupOffline reads the options of permits.
func (s *Server) setupOffline(opts Options) error {
	if opts.Offline == nil {
		if opts.OfflineSettings != (OfflineSettings{}) || opts.OfflineMirrors != nil || opts.OfflineAway != nil {
			return errors.New("lantern: OfflineSettings, OfflineMirrors and OfflineAway need Options.Offline")
		}
		return nil
	}
	if opts.Accounts == nil || opts.GrantKey == nil {
		return errors.New("lantern: Offline needs Options.Accounts, whose devices the permits are for, and Options.GrantKey, which signs them")
	}
	settings, err := opts.OfflineSettings.withDefaults()
	if err != nil {
		return err
	}
	s.permits = &permits{store: opts.Offline, uid: s.uid, key: opts.GrantKey, mirrors: opts.OfflineMirrors, away: opts.OfflineAway, settings: settings}
	s.permits.roots.limit, s.permits.complete.limit = 64, 1024
	return nil
}

// OfflineSettings are the settings of the permits in force; Off without Options.Offline.
func (s *Server) OfflineSettings() OfflineSettings {
	if s.permits == nil {
		return OfflineSettings{Off: true}
	}
	s.permits.mu.Lock()
	defer s.permits.mu.Unlock()
	return s.permits.settings
}

// SetOffline changes the settings of the permits while the server runs. The permits given already stay good until they end:
// a shorter lifetime is for the next ones.
func (s *Server) SetOffline(settings OfflineSettings) error {
	if s.permits == nil {
		return errors.New("lantern: this server signs no permit: it has no Options.Offline")
	}
	settings, err := settings.withDefaults()
	if err != nil {
		return err
	}
	s.permits.mu.Lock()
	defer s.permits.mu.Unlock()
	s.permits.settings = settings
	return nil
}

// offlineDoc is the handshake's `offline`, for a caller that may have a permit.
func (s *Server) offlineDoc() *lantern.HandshakeOffline {
	o := s.OfflineSettings()
	return &lantern.HandshakeOffline{Lifetime: o.Lifetime, Peers: &o.Peers}
}

func (p *permits) readable(every map[string]bool) *readable {
	files := slices.Sorted(maps.Keys(every))
	files = files[:min(len(files), lantern.PermitFilesLimit)]
	return &readable{every, files, p.rootOf(files)}
}

func (p *permits) rootOf(files []string) string {
	name := sha256.Sum256([]byte(strings.Join(files, "")))
	root, ok := p.roots.get(name)
	if !ok {
		root = lantern.FilesRoot(files)
		p.roots.keep(name, root)
	}
	return root
}

// rights is who may read what, at one moment.
type rights struct {
	permits *permits
	// held is every file the server serves to someone; away, those on a disk that was unplugged for a moment, which need
	// not be withdrawn.
	held, away map[string]bool
	apps       []lantern.App
	homebrew   []lantern.Homebrew
	// callers are the devices that may have a permit, by their ids; hides what each cap hides.
	callers map[string]rightsCaller
	hides   map[string]func(platform, titleID string) bool
	found   map[[2]string]*readable
}

type rightsCaller struct {
	key, capName string
	cap          *lantern.RatingCap
}

// of is what this device may read, for this platform (empty: all); nil when it is no longer one of the server's, with this
// key and the right to read the library.
func (g *rights) of(device, key, platform string) *readable {
	c, ok := g.callers[device]
	if !ok || c.key != key {
		return nil
	}
	name := [2]string{platform, c.capName}
	if one := g.found[name]; one != nil {
		return one
	}
	every := map[string]bool{}
	for _, a := range g.apps {
		if (platform == "" || a.Platform == platform) && !g.hides[c.capName](a.Platform, a.TitleID) {
			every[a.SHA256] = true
		}
	}
	for _, e := range g.homebrew {
		if (platform == "" || e.Platform == platform) && (c.cap == nil || !lantern.HiddenByCap(e.Ratings, c.cap)) {
			for _, pkg := range lantern.PackagesOf(&e) {
				every[pkg.SHA256] = true
			}
		}
	}
	g.found[name] = g.permits.readable(every)
	return g.found[name]
}

// rightsNow are what each of these devices may read at this moment, each answer worked out once.
func (s *Server) rightsNow(r *http.Request, devices map[string]bool) (*rights, error) {
	ctx := r.Context()
	g := &rights{permits: s.permits, held: map[string]bool{}, away: map[string]bool{}, callers: map[string]rightsCaller{},
		hides: map[string]func(string, string) bool{}, found: map[[2]string]*readable{}}
	if s.permits.away != nil {
		away, err := s.permits.away(ctx)
		if err != nil {
			return nil, err
		}
		for _, sha := range away {
			g.away[sha] = true
		}
	}
	var err error
	if g.apps, err = s.apps(r); err != nil {
		return nil, err
	}
	for _, a := range g.apps {
		g.held[a.SHA256] = true
	}
	if source := s.homebrewSource(); source != nil {
		if g.homebrew, err = source.Homebrew(ctx, nil); err != nil {
			return nil, err
		}
		for _, e := range g.homebrew {
			for _, pkg := range lantern.PackagesOf(&e) {
				g.held[pkg.SHA256] = true
			}
		}
	}
	all, err := s.accounts.Devices(ctx, "")
	if err != nil {
		return nil, err
	}
	users := map[string]*User{}
	for _, d := range all {
		if !devices[d.ID] || !d.Bound() || !d.Live(s.now()) || d.Frozen(s.now()) {
			continue
		}
		user, known := users[d.User]
		if !known {
			if user, err = s.accounts.User(ctx, d.User); err != nil {
				return nil, err
			}
			users[d.User] = user
		}
		if user == nil || user.Frozen(s.now()) || !slices.Contains(d.Scopes, "library") || !slices.Contains(user.Scopes, "library") {
			continue
		}
		cap := lantern.StricterCap(d.RatingCap, user.RatingCap)
		name, err := json.Marshal(cap)
		if err != nil {
			return nil, err
		}
		g.callers[d.ID] = rightsCaller{lantern.KeyID(d.Key), string(name), cap}
		if g.hides[string(name)] == nil {
			if g.hides[string(name)], err = s.hider(r, &caller{cap: cap}); err != nil {
				return nil, err
			}
		}
	}
	return g, nil
}

// changeOffline is one change of the store, for the caller device, with what each device may read. That is read just before
// it, once the permits to judge are known: one that another request, or another process, adds meanwhile is not judged by
// it, since it may be of a device paired since. It is at the next request.
func (s *Server) changeOffline(r *http.Request, device string, now int64, work func(OfflineState, *rights) error) error {
	devices := map[string]bool{device: true}
	var last int64
	err := s.permits.store.Changing(r.Context(), func(state OfflineState) error {
		for _, p := range state.Permits() {
			devices[p.Device], last = true, max(last, p.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	g, err := s.rightsNow(r, devices)
	if err != nil {
		return err
	}
	return s.permits.store.Changing(r.Context(), func(state OfflineState) error {
		s.permits.sweep(state, g, last, now)
		return work(state, g)
	})
}

// What is taken back (L-27.3-1).

// sweep withdraws what is no longer allowed, before any answer of the family: of the permits up to last.
func (p *permits) sweep(state OfflineState, g *rights, last, now int64) {
	keys, files := map[string]int64{}, map[string]int64{}
	var before *lantern.Withdrawn
	type compared struct {
		root string
		with *readable
	}
	missed := map[compared][]string{}
	for _, one := range state.Permits() {
		if one.Exp < now {
			state.Drop(one)
			continue
		}
		if one.ID > last {
			continue
		}
		allowed, at := g.of(one.Device, one.Key, one.Platform), max(now, one.Iat)
		if allowed == nil {
			keys[one.Key] = max(at, keys[one.Key])
			continue
		}
		if allowed.root == one.Root {
			continue
		}
		pair := [2]string{one.Root, allowed.root}
		if done, _ := p.complete.get(pair); done && allowed.whole() {
			continue // each list is compared once with what is read now
		}
		missing, seen := missed[compared{one.Root, allowed}]
		if !seen {
			for _, f := range state.Files(one.Root) {
				if !allowed.every[f] {
					missing = append(missing, f)
				}
			}
			missed[compared{one.Root, allowed}] = missing
		}
		if len(missing) == 0 && allowed.whole() {
			p.complete.keep(pair, true)
		}
		gone, another := map[string]bool{}, false
		for _, f := range missing {
			if !g.away[f] {
				gone[f] = true
				another = another || g.held[f] // held still, for others: it is this device's right that went
			}
		}
		if len(gone) == 0 {
			continue
		}
		if before == nil {
			before = state.Withdrawn()
		}
		listed := maps.Clone(before.Files)
		maps.Copy(listed, files)
		for f := range gone {
			listed[f] = at
		}
		if another || len(listed) > lantern.WithdrawnLimit {
			keys[one.Key] = max(at, keys[one.Key])
			continue
		}
		var rest []string
		for f := range gone {
			files[f] = max(at, files[f])
		}
		for _, f := range state.Files(one.Root) {
			if !gone[f] {
				rest = append(rest, f)
			}
		}
		state.Drop(one)
		if len(rest) > 0 {
			one.Root = p.rootOf(rest)
			state.Add(one, rest)
		}
	}
	if len(keys) > 0 || len(files) > 0 {
		withdraw(state, now, keys, files)
	}
	// An entry stays until the permits that it ends have all expired (L-27.3-2)
	state.ForgetWithdrawn(max(state.WithdrawnAt()+1, now), now-lantern.OfflineLifetimeMost)
	for _, c := range state.Cards() {
		if c.Exp < now {
			state.DropCard(c.Peer)
		}
	}
}

func withdraw(state OfflineState, now int64, keys, files map[string]int64) {
	state.Withdraw(lantern.Withdrawn{Iat: max(state.WithdrawnAt()+1, now), Keys: keys, Files: files}) // iat grows (L-27.3-4)
	for _, p := range state.Permits() {
		if at, ok := keys[p.Key]; ok && at >= p.Iat {
			state.Drop(p) // ended
		}
	}
}

// What is given.

var errPermitsFull = &Problem{Status: 503, Code: "unavailable", Title: titles[503], Detail: "Too many devices have a permit; try again later."}

// permitFor is a permit for this caller, and what it states. It fails when the server could not take it back, its lists of
// what was withdrawn being full.
func (s *Server) permitFor(r *http.Request, c *caller, platform string) (string, *lantern.PermitPayload, error) {
	now, key := s.now().Unix(), lantern.KeyID(c.key)
	lifetime := s.OfflineSettings().Lifetime
	var made *lantern.PermitPayload
	err := s.changeOffline(r, c.deviceID, now, func(state OfflineState, g *rights) error {
		allowed := g.of(c.deviceID, key, platform)
		if allowed == nil {
			allowed = s.permits.readable(nil)
		}
		listed := make(map[string]bool, len(allowed.files))
		for _, f := range allowed.files {
			listed[f] = true
		}
		exp, followed, first := now, 0, int64(0)
		for _, p := range state.Permits() {
			if p.Device != c.deviceID || p.Platform != platform {
				continue
			}
			// The new one stands for those whose list it holds; it is followed until the last of them ends
			if p.Root != allowed.root && slices.ContainsFunc(state.Files(p.Root), func(f string) bool { return !listed[f] }) {
				if followed++; followed == 1 || p.Iat < first {
					first = p.Iat
				}
				continue
			}
			exp = max(exp, p.Exp)
			state.Drop(p)
		}
		if followed >= permitsFollowed {
			withdraw(state, now, map[string]int64{key: first}, nil)
		}
		withdrawn := state.Withdrawn()
		keys := map[string]bool{key: true}
		for name := range withdrawn.Keys {
			keys[name] = true
		}
		for _, p := range state.Permits() {
			keys[p.Key] = true
		}
		if len(keys) > lantern.WithdrawnLimit {
			return errPermitsFull
		}
		// Later than what ended others, of this device or of these files (L-27.3-3)
		iat := now
		if at, ok := withdrawn.Keys[key]; ok {
			iat = max(iat, at+1)
		}
		for f, at := range withdrawn.Files {
			if listed[f] {
				iat = max(iat, at+1)
			}
		}
		made = &lantern.PermitPayload{Account: state.Account(c.name), Count: int64(len(allowed.files)), Exp: iat + lifetime, Iat: iat,
			Key: c.key, Root: allowed.root, UID: s.uid}
		if len(allowed.files) > 0 { // one that lists nothing opens nothing
			state.Add(StoredPermit{Device: c.deviceID, Platform: platform, Key: key, Iat: iat, Exp: max(exp, made.Exp), Root: allowed.root}, allowed.files)
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	permit, err := lantern.SignPermit(s.permits.key, *made)
	return permit, made, err
}

// listFor is the list of root, when a permit made now for this caller has it, for this platform or for one that it asked a
// permit for (L-27.2-1).
func (s *Server) listFor(r *http.Request, c *caller, platform, root string) (files []string, found bool, err error) {
	err = s.changeOffline(r, c.deviceID, s.now().Unix(), func(state OfflineState, g *rights) error {
		wanted := []string{platform}
		for _, p := range state.Permits() {
			if p.Device == c.deviceID && !slices.Contains(wanted, p.Platform) {
				wanted = append(wanted, p.Platform)
			}
		}
		for _, name := range wanted {
			if allowed := g.of(c.deviceID, lantern.KeyID(c.key), name); allowed != nil && allowed.root == root {
				files, found = allowed.files, true
				return nil
			}
		}
		return nil
	})
	return files, found, err
}

// offlineMirrorsFor are the `mirrors` of a permit's answer: those Options.OfflineMirrors gives that a client may ask
// (L-27.1-5), one at a private address for a caller of a private network alone (L-19.7-4), 8 at most. A mirror is a hint:
// when naming them fails, that is logged, and the permit goes without any.
func (s *Server) offlineMirrorsFor(r *http.Request, c *caller, platform string) (out []lantern.OfflineMirror) {
	if s.permits.mirrors == nil {
		return nil
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("lantern: the mirrors of a permit could not be named", "error", fmt.Errorf("panic: %v", p))
			out = nil
		}
	}()
	address, shared := s.callerAddr(r)
	named, err := s.permits.mirrors(r.Context(), OfflineQuery{Platform: platform, Address: address, Account: c.name, DeviceID: c.deviceID})
	if err != nil {
		slog.Error("lantern: the mirrors of a permit could not be named", "error", err)
		return nil
	}
	near := !shared && lantern.PlainHTTPToPeer(address) // a proxy's address says nothing of who is behind it
	for _, one := range named {
		usable := lantern.PermitMirrors([]lantern.OfflineMirror{one})
		if len(usable) == 0 {
			slog.Warn("lantern: a mirror whose address or spki is not one is not named", "url", lantern.Clip(one.URL, 200))
			continue
		}
		if u, err := url.Parse(usable[0].URL); err != nil || !near && lantern.PlainHTTPToPeer(u.Hostname()) {
			continue
		}
		if out = append(out, usable[0]); len(out) == lantern.MirrorsLimit {
			break
		}
	}
	return out
}

// handleOffline is GET <base>/v1/offline (SPEC.md § 27.1): a permit.
func (s *Server) handleOffline(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	c := callerOf(r)
	permit, made, err := s.permitFor(r, c, platform)
	if err != nil {
		return s.fail(r, err)
	}
	w.Header().Set("Cache-Control", "no-store") // of the moment, and of one device (L-27.1-6)
	s.writeJSON(w, r, http.StatusOK, lantern.Offline{Schema: lantern.Schema, Permit: permit, Expires: utc(time.Unix(made.Exp, 0)),
		Files: lantern.OfflineList{URL: s.base + "/v1/offline/files/" + made.Root, Count: made.Count}, Mirrors: s.offlineMirrorsFor(r, c, platform)})
	return nil
}

// handleOfflineFiles is GET <base>/v1/offline/files/{root} (SPEC.md § 27.2): the list that a permit stands for.
func (s *Server) handleOfflineFiles(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	var files []string
	found := false
	if root := argsOf(r)[0]; lantern.SHA256Pattern.MatchString(root) {
		var err error
		if files, found, err = s.listFor(r, callerOf(r), platform, root); err != nil {
			return s.fail(r, err)
		}
	}
	if !found {
		return NotFound("Not the list that a permit of this device would have now: ask for a new one.")
	}
	if files == nil {
		files = []string{}
	}
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable") // its address names it (L-14-5)
	s.writeJSON(w, r, http.StatusOK, lantern.OfflineFiles{Schema: lantern.Schema, Files: files})
	return nil
}

// handleOfflineWithdrawn is GET <base>/v1/offline/withdrawn (SPEC.md § 27.3): what was withdrawn, signed.
func (s *Server) handleOfflineWithdrawn(w http.ResponseWriter, r *http.Request) *Problem {
	p := s.permits
	p.mu.Lock()
	signed := p.signed
	p.mu.Unlock()
	var changed *lantern.Withdrawn
	err := s.changeOffline(r, callerOf(r).deviceID, s.now().Unix(), func(state OfflineState, _ *rights) error {
		if signed == nil || signed.Iat != state.WithdrawnAt() {
			changed = state.Withdrawn()
		}
		return nil
	})
	if err == nil && changed != nil {
		if signed, err = lantern.SignWithdrawn(p.key, s.uid, changed); err == nil {
			p.mu.Lock()
			p.signed = signed
			p.mu.Unlock()
		}
	}
	if err != nil {
		return s.fail(r, err)
	}
	s.writeJSON(w, r, http.StatusOK, signed)
	return nil
}

// handleOfflineCard is PUT and DELETE <base>/v1/offline/card (SPEC.md § 27.5): the card of a console that shares.
func (s *Server) handleOfflineCard(w http.ResponseWriter, r *http.Request) *Problem {
	c, ctx := callerOf(r), r.Context()
	if r.Method == http.MethodDelete { // the console shares no more (L-27.5-3)
		err := s.permits.store.Changing(ctx, func(state OfflineState) error {
			for _, card := range state.Cards() {
				if card.Device == c.deviceID {
					state.DropCard(card.Peer)
				}
			}
			return nil
		})
		if err != nil {
			return s.fail(r, err)
		}
		return noContent(w, r)
	}
	settings := s.OfflineSettings()
	if !settings.Peers { // L-27.5-1
		return NewProblem(403, "forbidden", "This server does not let consoles give files.")
	}
	body, p := document(r)
	if p != nil {
		return p
	}
	peer, _ := body["peer"].(string)
	spki, _ := body["spki"].(string)
	if !lantern.IsPeerUID(peer) || !lantern.SHA256Pattern.MatchString(spki) {
		return badRequest("peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits.")
	}
	now := s.now().Unix()
	exp := now + settings.Lifetime
	err := s.permits.store.Changing(ctx, func(state OfflineState) error {
		// L-27.5-2, without a word of whose it is (L-27.5-4)
		taken := NewProblem(409, "conflict", "Another device has a card for this peer, or this one has too many.")
		mine, kept := 0, exp
		for _, card := range state.Cards() {
			switch {
			case card.Exp < now:
			case card.Peer == peer && card.Device != c.deviceID:
				return taken
			case card.Peer == peer:
				kept = max(kept, card.Exp)
			case card.Device == c.deviceID:
				mine++
			}
		}
		if mine >= cardsKept {
			return taken
		}
		state.KeepCard(StoredCard{Peer: peer, Device: c.deviceID, Exp: kept})
		return nil
	})
	if err != nil {
		return s.fail(r, err)
	}
	card, err := lantern.SignCard(s.permits.key, lantern.CardPayload{Exp: exp, Iat: now, Peer: peer, SPKI: spki, UID: s.uid})
	if err != nil {
		return s.fail(r, err)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, lantern.OfflineCard{Schema: lantern.Schema, Card: card, Expires: ptr(utc(time.Unix(exp, 0)))})
	return nil
}

// forgetOffline forgets a deleted account: another of the same name gets another value. Its permits are withdrawn at the
// next request of the family, with its devices.
func (s *Server) forgetOffline(ctx context.Context, user string) error {
	return s.permits.store.Changing(ctx, func(state OfflineState) error {
		state.ForgetAccount(user)
		return nil
	})
}
