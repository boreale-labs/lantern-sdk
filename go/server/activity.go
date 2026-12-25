// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What an account's devices did (SPEC.md § 5.8), for the account to read and erase. What is kept holds no address,
// key or token (L-5.8-4): a device's name and id, and the title.

const (
	// ActivityLimit is the items kept per account, the oldest erased beyond.
	ActivityLimit = 1000
	// MaxActivityDays is how many days a server may keep an item (SPEC.md § 5.8).
	MaxActivityDays     = 90
	defaultActivityDays = 30
)

// StoredActivity is an item of an account's activity as an ActivityStore keeps it.
type StoredActivity struct {
	ID, User string
	Kind     string    // signed_in, signed_out, download, save or request
	Time     time.Time // UTC, to the second
	// Device is the device's name when it happened, DeviceID its id, which no client reads.
	Device, DeviceID string
	// Platform and TitleID, or Homebrew (its id), are what a download, a save or a request is of, and Name its name
	// when the server knows it; empty otherwise.
	Platform, TitleID, Homebrew, Name string
	// Seq is its order, which the store gives.
	Seq int64
}

// SameDownload is whether both are a download of the same thing by the same device.
func (a StoredActivity) SameDownload(b StoredActivity) bool {
	return a.Kind == "download" && b.Kind == a.Kind && a.User == b.User && a.DeviceID == b.DeviceID && a.Platform == b.Platform &&
		a.TitleID == b.TitleID && a.Homebrew == b.Homebrew
}

func (a StoredActivity) doc() lantern.ActivityItem {
	some := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	return lantern.ActivityItem{ID: a.ID, Kind: a.Kind, Time: utc(a.Time), Device: a.Device, Platform: some(a.Platform),
		TitleID: some(a.TitleID), Homebrew: some(a.Homebrew), Name: some(a.Name)}
}

// ActivityStore is where a server keeps the activity of its accounts (Options.Activity): it keeps items and applies
// none of the protocol's rules but the two its methods say. MemoryActivity holds them in memory,
// sqlitestore.Activity in a file. Every method is called from several goroutines.
type ActivityStore interface {
	// Add keeps an item as its account's newest, with its Seq; false, and nothing kept, for a download already kept
	// after since (SameDownload). Beyond ActivityLimit items, the account's oldest go.
	Add(ctx context.Context, item StoredActivity, since time.Time) (bool, error)
	// Activity is an account's items of after since, the newest first.
	Activity(ctx context.Context, user string, since time.Time) ([]StoredActivity, error)
	// Purge erases every account's items of until or before.
	Purge(ctx context.Context, until time.Time) error
	// Forget erases an account's items: it asked for it, or it is deleted.
	Forget(ctx context.Context, user string) error
}

// MemoryActivity is an ActivityStore in memory.
type MemoryActivity struct {
	mu    sync.Mutex
	items map[string][]StoredActivity // by account, the oldest first
	seq   int64
}

// NewMemoryActivity is an empty store.
func NewMemoryActivity() *MemoryActivity {
	return &MemoryActivity{items: map[string][]StoredActivity{}}
}

// Add implements ActivityStore.
func (m *MemoryActivity) Add(_ context.Context, item StoredActivity, since time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mine := m.items[item.User]
	if slices.ContainsFunc(mine, func(i StoredActivity) bool { return i.Time.After(since) && i.SameDownload(item) }) {
		return false, nil
	}
	m.seq++
	item.Seq = m.seq
	mine = append(mine, item)
	m.items[item.User] = slices.Clone(mine[max(0, len(mine)-ActivityLimit):])
	return true, nil
}

// Activity implements ActivityStore.
func (m *MemoryActivity) Activity(_ context.Context, user string, since time.Time) ([]StoredActivity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.DeleteFunc(slices.Clone(m.items[user]), func(i StoredActivity) bool { return !i.Time.After(since) })
	slices.Reverse(out)
	return out, nil
}

// Purge implements ActivityStore.
func (m *MemoryActivity) Purge(_ context.Context, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for user, items := range m.items {
		items = slices.DeleteFunc(items, func(i StoredActivity) bool { return !i.Time.After(until) })
		if len(items) == 0 {
			delete(m.items, user)
		} else {
			m.items[user] = items
		}
	}
	return nil
}

// Forget implements ActivityStore.
func (m *MemoryActivity) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, user)
	return nil
}

func (s *Server) setupActivity(opts Options) error {
	if opts.Activity == nil {
		if opts.ActivityDays != 0 {
			return errors.New("lantern: ActivityDays needs Options.Activity")
		}
		return nil
	}
	if s.deviceKeeper() == nil {
		return errors.New("lantern: activity is an account's: it needs Options.Accounts, which implements DeviceKeeper")
	}
	s.activity, s.activityDays = opts.Activity, opts.ActivityDays
	if s.activityDays == 0 {
		s.activityDays = defaultActivityDays
	}
	if s.activityDays < 1 || s.activityDays > MaxActivityDays {
		return errors.New("lantern: ActivityDays is 1 to 90 (SPEC.md § 5.8)")
	}
	return nil
}

// second is a time as the protocol writes it, to the second.
func second(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

const day = 24 * time.Hour

// purges says when what is old was last erased: once a minute at most per store.
type purges struct {
	mu sync.Mutex
	at map[string]time.Time
}

// due is whether to erase what is old in what, unless it was within a minute; at once when now is set.
func (p *purges) due(what string, at time.Time, now bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if last, ok := p.at[what]; ok && !now && at.Sub(last) < time.Minute && !at.Before(last) {
		return false
	}
	if p.at == nil {
		p.at = map[string]time.Time{}
	}
	p.at[what] = at
	return true
}

// activityOf is an account's activity, the newest first; what is older than ActivityDays is erased (L-5.8-12).
func (s *Server) activityOf(ctx context.Context, user string) ([]StoredActivity, error) {
	if s.activity == nil {
		return nil, nil
	}
	now := s.now()
	since := second(now.Add(-time.Duration(s.activityDays) * day))
	if s.purges.due("activity", now, false) {
		if err := s.activity.Purge(ctx, since); err != nil {
			return nil, err
		}
	}
	return s.activity.Activity(ctx, user, since)
}

// noteActivity keeps an item of an account's activity: a download already noted within a day for this device and
// title is the same one, however many requests it takes (L-5.8-11). A store that fails is told to OnError and fails
// nothing: what the device asked for is done.
func (s *Server) noteActivity(ctx context.Context, user, deviceID, device string, item StoredActivity) {
	if s.activity == nil {
		return
	}
	defer s.underway.begin().end()
	if there, err := s.remains(ctx, user); err != nil || !there {
		if err != nil {
			s.failed(nil, err)
		}
		return
	}
	now := s.now()
	item.ID, item.User, item.DeviceID, item.Device, item.Time = randomID("a_", 9), user, deviceID, device, second(now)
	if _, err := s.activity.Add(ctx, item, second(now.Add(-day))); err != nil {
		s.failed(nil, err)
	}
}

// noteTitle notes what the calling device did about a title.
func (s *Server) noteTitle(r *http.Request, kind, platform, titleID string) {
	c := callerOf(r)
	if s.activity == nil || c.deviceID == "" {
		return
	}
	s.noteActivity(r.Context(), c.name, c.deviceID, c.device,
		StoredActivity{Kind: kind, Platform: platform, TitleID: titleID, Name: s.titleName(r, platform, titleID)})
}

// filesOf remembers what each file is of: a file's id never names another.
type filesOf struct {
	mu sync.Mutex
	of map[string]StoredActivity
}

// noteDownload notes that the calling device read a file of an app or a homebrew.
func (s *Server) noteDownload(r *http.Request, id string) {
	c := callerOf(r)
	if s.activity == nil || c.deviceID == "" {
		return
	}
	s.filesOf.mu.Lock()
	what, ok := s.filesOf.of[id]
	s.filesOf.mu.Unlock()
	if !ok {
		if what, ok = s.whatIs(r, id); !ok {
			return
		}
		s.filesOf.mu.Lock()
		if s.filesOf.of == nil || len(s.filesOf.of) >= 1024 {
			s.filesOf.of = map[string]StoredActivity{}
		}
		s.filesOf.of[id] = what
		s.filesOf.mu.Unlock()
	}
	s.noteActivity(r.Context(), c.name, c.deviceID, c.device, what)
}

// whatIs is the app or the homebrew a file is of.
func (s *Server) whatIs(r *http.Request, id string) (StoredActivity, bool) {
	tail := "/files/" + id
	apps, err := s.apps(r)
	if err != nil {
		s.failed(r, err)
		return StoredActivity{}, false
	}
	for _, a := range apps {
		if strings.HasSuffix(a.File, tail) {
			return StoredActivity{Kind: "download", Platform: a.Platform, TitleID: a.TitleID, Name: s.titleName(r, a.Platform, a.TitleID)}, true
		}
	}
	if source := s.homebrewSource(); source != nil {
		entries, err := source.Homebrew(r.Context(), nil)
		if err != nil {
			s.failed(r, err)
			return StoredActivity{}, false
		}
		for _, e := range entries {
			if slices.ContainsFunc(lantern.PackagesOf(&e), func(p lantern.Package) bool { return strings.HasSuffix(p.File, tail) }) {
				return StoredActivity{Kind: "download", Platform: e.Platform, Homebrew: e.ID, Name: e.Name}, true
			}
		}
	}
	return StoredActivity{}, false
}

// usedDevices are the devices whose LastUsed is this minute already.
type usedDevices struct {
	mu     sync.Mutex
	minute time.Time
	ids    map[string]bool
}

// deviceUsed notes when the device's token last came, to the minute (L-5.8-4): written once a minute at most.
func (s *Server) deviceUsed(r *http.Request, c *caller) {
	keeper := s.deviceKeeper()
	if keeper == nil || c.deviceID == "" {
		return
	}
	minute := s.now().UTC().Truncate(time.Minute)
	s.used.mu.Lock()
	if s.used.ids == nil || !s.used.minute.Equal(minute) {
		s.used.minute, s.used.ids = minute, map[string]bool{}
	}
	seen := s.used.ids[c.deviceID]
	s.used.ids[c.deviceID] = true
	s.used.mu.Unlock()
	if seen {
		return
	}
	if err := keeper.Used(r.Context(), c.deviceID, minute); err != nil {
		s.failed(r, err)
	}
}
