// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Messages between an account and the administrators (SPEC.md § 5.9). A server's own pages answer with
// Server.WriteMessage.

var (
	clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	languagePattern = regexp.MustCompile(`^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$`)
)

// MessageLimits are what a server announces of its messages in `limits` (SPEC.md § 5.9, L-5.9-18). Zero values are
// the defaults.
type MessageLimits struct {
	// Size is the bytes of UTF-8 of a body: 512 to 4096, default 2048.
	Size int
	// PerMinute and PerDay are what an account may write, all its devices together (defaults 10 and 100).
	PerMinute, PerDay int
	// Kept is how many messages are kept per conversation, and as many announcements (default 500).
	Kept int
	// Days is how many days a message is kept: 1 to 365, default 90.
	Days int
}

func (l MessageLimits) withDefaults() (MessageLimits, error) {
	for _, f := range []struct {
		v   *int
		def int
	}{{&l.Size, 2048}, {&l.PerMinute, 10}, {&l.PerDay, 100}, {&l.Kept, 500}, {&l.Days, 90}} {
		if *f.v == 0 {
			*f.v = f.def
		}
	}
	if l.Size < 512 || l.Size > 4096 || l.PerMinute < 1 || l.PerDay < 1 || l.Kept < 1 || l.Days < 1 || l.Days > 365 {
		return l, errors.New("lantern: message limits: Size is 512 to 4096, PerMinute, PerDay and Kept 1 or more, Days 1 to 365 (SPEC.md § 5.9)")
	}
	return l, nil
}

// Subject is what a message is about: Kind is title or homebrew, ID its title id or its homebrew's id.
type Subject struct {
	Kind, Platform, ID string
}

// StoredMessage is a message as a MessageStore keeps it.
type StoredMessage struct {
	ID string
	// Sender is `account` or `server`, and By the account that wrote it.
	Sender, By string
	// User is the account whose conversation it is in; empty for an announcement.
	User     string
	ClientID string
	Created  time.Time // UTC, to the second
	Body     string
	// Language, ReplyTo, Level, Author and Device (the name of the device that sent it) are empty when not said.
	Language, ReplyTo, Level, Author, Device string
	Subject                                  *Subject
	Expires                                  time.Time // the zero time is never
	// Seq is its order, which the store gives.
	Seq int64
}

// SameContent is whether both say the same thing to the same account: what a ClientID sent again must do (L-5.9-9).
func (m StoredMessage) SameContent(o StoredMessage) bool {
	return m.User == o.User && m.Body == o.Body && m.Language == o.Language && m.ReplyTo == o.ReplyTo && m.Level == o.Level &&
		m.Author == o.Author && m.Expires.Equal(o.Expires) &&
		(m.Subject == o.Subject || m.Subject != nil && o.Subject != nil && *m.Subject == *o.Subject)
}

// MessageStore is where a server keeps its messages (Options.Messages): it keeps them and applies none of the
// protocol's rules, which the server does under its own lock. MemoryMessages holds them in memory,
// sqlitestore.Messages in a file.
type MessageStore interface {
	// Add keeps a message as the newest, and gives it with its Seq; to: the accounts an announcement reaches, those
	// that exist now (L-5.9-17). When the same Sender and By already have one with this ClientID, it gives that one
	// and keeps nothing.
	Add(ctx context.Context, m StoredMessage, to []string) (StoredMessage, error)
	// Find is the message a sender wrote with this ClientID; nil when there is none.
	Find(ctx context.Context, sender, by, clientID string) (*StoredMessage, error)
	// View is what an account sees, the oldest first: its conversation without what it removed, and the announcements
	// that reached it.
	View(ctx context.Context, user string) ([]StoredMessage, error)
	// Every is what the administrators see, the oldest first: everything when user is empty, or one account's
	// conversation (without the announcements), with what the account removed from its own view.
	Every(ctx context.Context, user string) ([]StoredMessage, error)
	// ReadUpTo is the Seq up to which an account has read; 0 at first.
	ReadUpTo(ctx context.Context, user string) (int64, error)
	// MarkRead is read up to seq; false, and nothing changed, when the account had read as far (L-5.9-14).
	MarkRead(ctx context.Context, user string, seq int64) (bool, error)
	// Hide removes a message from the account's view alone (L-5.9-15).
	Hide(ctx context.Context, user, id string) error
	// Trim erases the oldest beyond kept of an account's conversation, or of the announcements (an empty user).
	Trim(ctx context.Context, user string, kept int) error
	// Purge erases what was created at until or before, and what expired at now or before (L-5.9-19).
	Purge(ctx context.Context, until, now time.Time) error
	// Forget erases an account's conversation, what it read, and its place among an announcement's accounts, so that
	// one made later with its name does not see it (SPEC.md § 5.7).
	Forget(ctx context.Context, user string) error
}

// MemoryMessages is a MessageStore in memory.
type MemoryMessages struct {
	mu       sync.Mutex
	messages []StoredMessage            // the oldest first
	to       map[string]map[string]bool // an announcement's accounts, by its id
	hidden   map[string]bool
	read     map[string]int64
	seq      int64
}

// NewMemoryMessages is an empty store.
func NewMemoryMessages() *MemoryMessages {
	return &MemoryMessages{to: map[string]map[string]bool{}, hidden: map[string]bool{}, read: map[string]int64{}}
}

func (m *MemoryMessages) findLocked(sender, by, clientID string) *StoredMessage {
	for _, o := range m.messages {
		if o.Sender == sender && o.By == by && o.ClientID == clientID {
			return &o
		}
	}
	return nil
}

func (m *MemoryMessages) keptLocked(keep func(StoredMessage) bool) []StoredMessage {
	var out []StoredMessage
	for _, o := range m.messages {
		if keep(o) {
			out = append(out, o)
		}
	}
	return out
}

func (m *MemoryMessages) dropLocked(drop func(StoredMessage) bool) {
	m.messages = slices.DeleteFunc(m.messages, func(o StoredMessage) bool {
		if !drop(o) {
			return false
		}
		delete(m.hidden, o.ID)
		delete(m.to, o.ID)
		return true
	})
}

// Add implements MessageStore.
func (m *MemoryMessages) Add(_ context.Context, msg StoredMessage, to []string) (StoredMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.findLocked(msg.Sender, msg.By, msg.ClientID); old != nil {
		return *old, nil
	}
	m.seq++
	msg.Seq = m.seq
	m.messages = append(m.messages, msg)
	if msg.User == "" {
		m.to[msg.ID] = map[string]bool{}
		for _, user := range to {
			m.to[msg.ID][user] = true
		}
	}
	return msg, nil
}

// Find implements MessageStore.
func (m *MemoryMessages) Find(_ context.Context, sender, by, clientID string) (*StoredMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.findLocked(sender, by, clientID), nil
}

// View implements MessageStore.
func (m *MemoryMessages) View(_ context.Context, user string) ([]StoredMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keptLocked(func(o StoredMessage) bool {
		if o.User == "" {
			return m.to[o.ID][user]
		}
		return o.User == user && !m.hidden[o.ID]
	}), nil
}

// Every implements MessageStore.
func (m *MemoryMessages) Every(_ context.Context, user string) ([]StoredMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keptLocked(func(o StoredMessage) bool { return user == "" || o.User == user }), nil
}

// ReadUpTo implements MessageStore.
func (m *MemoryMessages) ReadUpTo(_ context.Context, user string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.read[user], nil
}

// MarkRead implements MessageStore.
func (m *MemoryMessages) MarkRead(_ context.Context, user string, seq int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if seq <= m.read[user] {
		return false, nil
	}
	m.read[user] = seq
	return true, nil
}

// Hide implements MessageStore.
func (m *MemoryMessages) Hide(_ context.Context, user, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if to, ok := m.to[id]; ok {
		delete(to, user)
	} else if slices.ContainsFunc(m.messages, func(o StoredMessage) bool { return o.ID == id && o.User == user }) {
		m.hidden[id] = true
	}
	return nil
}

// Trim implements MessageStore.
func (m *MemoryMessages) Trim(_ context.Context, user string, kept int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	over := len(m.keptLocked(func(o StoredMessage) bool { return o.User == user })) - kept
	m.dropLocked(func(o StoredMessage) bool {
		if o.User != user || over <= 0 {
			return false
		}
		over--
		return true
	})
	return nil
}

// Purge implements MessageStore.
func (m *MemoryMessages) Purge(_ context.Context, until, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropLocked(func(o StoredMessage) bool { return !o.live(until, now) })
	return nil
}

// Forget implements MessageStore.
func (m *MemoryMessages) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropLocked(func(o StoredMessage) bool { return o.User == user })
	delete(m.read, user)
	for _, to := range m.to {
		delete(to, user)
	}
	return nil
}

// live is whether the message was created after until and has not expired at now.
func (m StoredMessage) live(until, now time.Time) bool {
	return m.Created.After(until) && (m.Expires.IsZero() || m.Expires.After(now))
}

func (s *Server) setupMessages(opts Options) error {
	if opts.Messages == nil {
		if opts.MessageLimits != (MessageLimits{}) {
			return errors.New("lantern: MessageLimits needs Options.Messages")
		}
		return nil
	}
	if opts.Accounts == nil {
		return errors.New("lantern: messages are an account's: they need Options.Accounts")
	}
	limits, err := opts.MessageLimits.withDefaults()
	if err != nil {
		return err
	}
	s.messages, s.messageLimits = opts.Messages, limits
	s.messageMinute, s.messageDay = newLimiter(limits.PerMinute, time.Minute), newLimiter(limits.PerDay, day)
	return nil
}

// What is read. A name that ends in Locked is called under messagesMu.

// liveMessagesLocked erases what is older than the limits' Days or has expired (L-5.9-19), and gives the messages
// that found gives, without those that are to be erased: none is shown past its time, whenever it is erased.
func (s *Server) liveMessagesLocked(ctx context.Context, now bool, found func() ([]StoredMessage, error)) ([]StoredMessage, error) {
	at := s.now()
	until, second := second(at.Add(-time.Duration(s.messageLimits.Days)*day)), second(at)
	if s.purges.due("messages", at, now) {
		if err := s.messages.Purge(ctx, until, second); err != nil {
			return nil, err
		}
	}
	messages, err := found()
	return slices.DeleteFunc(messages, func(m StoredMessage) bool { return !m.live(until, second) }), err
}

// messagesOfLocked is what an account sees, the oldest first.
func (s *Server) messagesOfLocked(ctx context.Context, user string) ([]StoredMessage, error) {
	return s.liveMessagesLocked(ctx, false, func() ([]StoredMessage, error) { return s.messages.View(ctx, user) })
}

func (s *Server) everyMessageLocked(ctx context.Context, user string) ([]StoredMessage, error) {
	return s.liveMessagesLocked(ctx, false, func() ([]StoredMessage, error) { return s.messages.Every(ctx, user) })
}

// messageCountsLocked are the messages an account sees, and those of the server it has not read.
func (s *Server) messageCountsLocked(ctx context.Context, user string) (seen, unread int64, err error) {
	messages, err := s.messagesOfLocked(ctx, user)
	if err != nil {
		return 0, 0, err
	}
	read, err := s.messages.ReadUpTo(ctx, user)
	if err != nil {
		return 0, 0, err
	}
	for _, m := range messages {
		if m.Sender == "server" && m.Seq > read {
			unread++
		}
	}
	return int64(len(messages)), unread, nil
}

// EveryMessage is what the administrators see, the oldest first, for a server's own pages: every conversation and the
// announcements, or one account's conversation.
func (s *Server) EveryMessage(ctx context.Context, user string) ([]StoredMessage, error) {
	if s.messages == nil {
		return nil, errNoMessages
	}
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	return s.everyMessageLocked(ctx, user)
}

var errNoMessages = errors.New("lantern: this server keeps no messages (Options.Messages)")

// messageEvent is the event `message` (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each
// account's own count, which seenMessage gives to it alone. Never the text.
func (s *Server) messageEvent(ctx context.Context, users []string, m *StoredMessage) {
	if s.events == nil {
		return
	}
	data, user := map[string]any{"schema": lantern.Schema}, ""
	if m != nil {
		data["id"], data["from"], user = m.ID, m.Sender, m.User
	}
	counts := make(map[string]int64, len(users))
	s.messagesMu.Lock()
	for _, u := range users {
		_, unread, err := s.messageCountsLocked(ctx, u)
		if err != nil {
			s.failed(nil, err)
			continue
		}
		counts[u] = unread
	}
	s.messagesMu.Unlock()
	data["unread"] = counts
	s.emit("message", data, user, "", "")
}

// seenMessage is the event `message` for this caller (SPEC.md § 18.2): to an account it is about, with its own count;
// to an admin, with whose conversation it is, when a message was written.
func seenMessage(c *caller, admin bool, rec *recorded) (map[string]any, bool) {
	counts, _ := rec.data["unread"].(map[string]int64)
	unread, mine := counts[c.name]
	mine = mine && slices.Contains(c.scopes, "messages")
	_, written := rec.data["id"]
	admin = admin && written
	if !mine && !admin {
		return nil, false
	}
	out := map[string]any{}
	for k, v := range rec.data {
		if k != "unread" {
			out[k] = v
		}
	}
	if admin && rec.user != "" {
		out["user"] = rec.user
	}
	if mine {
		out["unread"] = unread
	}
	return out, true
}

// messageView gives messages as one caller sees them.
type messageView struct {
	s     *Server
	r     *http.Request
	c     *caller
	hide  func(platform, titleID string) bool
	admin bool  // as the administrators see them: with whose conversation it is, and without what the account read
	read  int64 // the Seq up to which the account has read
}

func (s *Server) messageView(r *http.Request, admin bool) messageView {
	c := callerOf(r)
	return messageView{s: s, r: r, c: c, hide: s.hideFor(r, c), admin: admin}
}

// subject is a subject as this caller sees it: with its name when the library has it and the caller may read it
// (L-5.9-12); nil when a rating cap hides it, or would if the library had it (L-5.9-20).
func (v messageView) subject(of Subject) *lantern.MessageSubject {
	doc := &lantern.MessageSubject{Kind: of.Kind, Platform: &of.Platform}
	name, hidden := "", false
	if of.Kind == "title" {
		doc.TitleID = &of.ID
		name, hidden = v.s.titleName(v.r, of.Platform, of.ID), v.c.cap != nil && v.hide(of.Platform, of.ID)
	} else {
		doc.Homebrew = &of.ID
		if source := v.s.homebrewSource(); source != nil {
			entries, err := source.Homebrew(v.r.Context(), nil)
			if err != nil { // said without its name
				v.s.failed(v.r, err)
			}
			for _, e := range entries {
				if e.Platform == of.Platform && e.ID == of.ID {
					name, hidden = e.Name, lantern.HiddenByCap(e.Ratings, v.c.cap)
				}
			}
		}
	}
	if v.c.cap != nil && (hidden || name == "") {
		return nil
	}
	if name != "" && slices.Contains(v.c.scopes, "library") {
		doc.Name = &name
	}
	return doc
}

func (v messageView) doc(m StoredMessage) lantern.Message {
	said := func(text string) *string {
		if text == "" {
			return nil
		}
		return &text
	}
	doc := lantern.Message{ID: m.ID, From: m.Sender, Created: utc(m.Created), Body: m.Body, Author: said(m.Author),
		Language: said(m.Language), ReplyTo: said(m.ReplyTo), Expires: timePtr(m.Expires), Device: said(m.Device)}
	if m.User == "" {
		doc.Announcement = ptr(true)
	} else if v.admin {
		doc.User = &m.User
	}
	if m.Sender == "server" {
		doc.Level = ptr("info")
		if m.Level != "" {
			doc.Level = &m.Level
		}
		if !v.admin {
			doc.Read = ptr(m.Seq <= v.read)
		}
	}
	if m.Subject != nil {
		doc.Subject = v.subject(*m.Subject)
	}
	return doc
}

// page is a page of messages, the newest first.
func (v messageView) page(found []StoredMessage, scopeID string) (items []lantern.Message, total int64, next *string, p *Problem) {
	pg, p := adminPage(v.s, v.r, found, func(m StoredMessage) sortKey { return sortKey{-m.Seq} }, scopeID)
	if p != nil {
		return nil, 0, nil, p
	}
	items = make([]lantern.Message, 0, len(pg.items))
	for _, m := range pg.items {
		items = append(items, v.doc(m))
	}
	if pg.next != "" {
		next = &pg.next
	}
	return items, int64(pg.total), next, nil
}

// What is written.

// textOf is an optional text of a document; ok is false when it is absent.
func textOf(doc map[string]any, key string) (text string, ok bool, p *Problem) {
	value, present := doc[key]
	if !present || value == nil {
		return "", false, nil
	}
	text, ok = value.(string)
	if !ok || text == "" {
		return "", false, badRequest(key + " is a text, not empty.")
	}
	return text, true, nil
}

// subjectOf is the subject a message is given: its form alone is checked, never whether the library has it
// (L-5.9-12). Nil for a kind of a later version, left out while the message goes; 400 for one not of its form.
func subjectOf(value any) (*Subject, *Problem) {
	if value == nil {
		return nil, nil
	}
	if doc, ok := value.(map[string]any); ok {
		kind, _ := doc["kind"].(string)
		if platform, _ := doc["platform"].(string); lantern.IsPlatform(platform) {
			if id, _ := doc["title_id"].(string); kind == "title" && titleIDOK(platform, id) {
				return &Subject{kind, platform, id}, nil
			}
			if id, _ := doc["homebrew"].(string); kind == "homebrew" && lantern.IsHomebrewID(id) {
				return &Subject{kind, platform, id}, nil
			}
		}
		if lantern.WordPattern.MatchString(kind) && kind != "title" && kind != "homebrew" {
			return nil, nil
		}
	}
	return nil, badRequest("subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.")
}

// newMessage is a message as its writer gives it, without what the administrators alone may say; 400 or 413 when its
// text is not one (L-5.9-6).
func (s *Server) newMessage(doc map[string]any, sender, by, user string) (StoredMessage, *Problem) {
	fail := func(p *Problem) (StoredMessage, *Problem) { return StoredMessage{}, p }
	clientID, _, p := textOf(doc, "client_id")
	if p != nil {
		return fail(p)
	}
	if !clientIDPattern.MatchString(clientID) {
		return fail(badRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message."))
	}
	body, _, p := textOf(doc, "body")
	if p != nil {
		return fail(p)
	}
	if strings.TrimSpace(body) == "" || strings.ContainsFunc(body, func(c rune) bool { return c != '\n' && unicode.IsControl(c) }) {
		return fail(badRequest("body is a plain text, not blank, its only control character the line feed."))
	}
	if len(body) > s.messageLimits.Size {
		return fail(NewProblem(413, "too_large", fmt.Sprintf("A message is %d bytes of UTF-8 at most.", s.messageLimits.Size)))
	}
	language, said, p := textOf(doc, "language")
	if p != nil {
		return fail(p)
	}
	if said && !languagePattern.MatchString(language) {
		return fail(badRequest("language is a language tag, such as fr or pt-BR."))
	}
	replyTo, _, p := textOf(doc, "reply_to")
	if p != nil {
		return fail(p)
	}
	subject, p := subjectOf(doc["subject"])
	if p != nil {
		return fail(p)
	}
	return StoredMessage{ID: randomID("m_", 9), Sender: sender, By: by, User: user, ClientID: clientID, Created: second(s.now()),
		Body: body, Language: language, ReplyTo: replyTo, Subject: subject}, nil
}

// keepMessage keeps a message, and says whether it is new. The same ClientID again gives the one already kept, and
// counts for nothing (L-5.9-9); with another content, 409 (L-5.9-10). view is where its ReplyTo is looked for.
func (s *Server) keepMessage(ctx context.Context, draft StoredMessage, to []string, view func() ([]StoredMessage, error)) (StoredMessage, bool, error) {
	replayed := func(old StoredMessage) (StoredMessage, bool, error) {
		if !old.SameContent(draft) {
			return old, false, NewProblem(409, "conflict", "This client_id is another message's (SPEC.md § 5.9).")
		}
		return old, false, nil
	}
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	seen, err := s.liveMessagesLocked(ctx, true, view)
	if err != nil {
		return draft, false, err
	}
	old, err := s.messages.Find(ctx, draft.Sender, draft.By, draft.ClientID)
	if err != nil {
		return draft, false, err
	}
	if old != nil {
		return replayed(*old)
	}
	if draft.ReplyTo != "" && !slices.ContainsFunc(seen, func(m StoredMessage) bool { return m.ID == draft.ReplyTo }) {
		return draft, false, badRequest("reply_to is a message of this conversation (SPEC.md § 5.9).")
	}
	if draft.Sender == "account" { // all its devices together (L-5.9-13)
		now := s.now()
		if wait := max(s.messageMinute.wait(draft.By, now), s.messageDay.wait(draft.By, now)); wait > 0 {
			return draft, false, slowDown(wait, fmt.Sprintf("At most %d messages a minute and %d a day.", s.messageLimits.PerMinute, s.messageLimits.PerDay))
		}
		s.messageMinute.record(draft.By, now)
		s.messageDay.record(draft.By, now)
	}
	kept, err := s.messages.Add(ctx, draft, to)
	if err != nil {
		return draft, false, err
	}
	if kept.ID != draft.ID { // another process kept it meanwhile
		return replayed(kept)
	}
	return kept, true, s.messages.Trim(ctx, draft.User, s.messageLimits.Kept)
}

// MessageDraft is a message to write as the administrators do (Server.WriteMessage).
type MessageDraft struct {
	// User is the account it is for; Everyone, instead, makes it an announcement to every account there is.
	User     string
	Everyone bool
	Body     string
	// By is the administrator's account when there is one: it is never shown. Author is the name they sign with.
	By, Author string
	// ClientID names this message: the same one again writes nothing. Drawn when empty.
	ClientID string
	// Language is the body's language tag, ReplyTo the id of a message of the conversation, Level `info` (the
	// default) or `important`.
	Language, ReplyTo, Level string
	Subject                  *Subject
	// Expires is when it goes; the zero time is never.
	Expires time.Time
}

// WriteMessage writes as the administrators do, for a server's own pages: to one account, or to everyone. The
// account's devices and the administrators' get the event (SPEC.md § 18.2). An error is a *Problem, as the route
// answers, when the draft is not a message.
func (s *Server) WriteMessage(ctx context.Context, d MessageDraft) (StoredMessage, error) {
	if s.messages == nil {
		return StoredMessage{}, errNoMessages
	}
	if d.ClientID == "" {
		d.ClientID = randomID("", 18)
	}
	doc := map[string]any{"client_id": d.ClientID, "body": d.Body}
	if d.Everyone {
		doc["everyone"] = true
	}
	for key, value := range map[string]string{"user": d.User, "level": d.Level, "language": d.Language, "reply_to": d.ReplyTo, "author": d.Author} {
		if value != "" {
			doc[key] = value
		}
	}
	if !d.Expires.IsZero() {
		doc["expires"] = utc(d.Expires)
	}
	if d.Subject != nil {
		key := "homebrew"
		if d.Subject.Kind == "title" {
			key = "title_id"
		}
		doc["subject"] = map[string]any{"kind": d.Subject.Kind, "platform": d.Subject.Platform, key: d.Subject.ID}
	}
	kept, _, err := s.writeAsServer(ctx, doc, d.By)
	return kept, err
}

// untaken are the parts of an administrator's message that this toolkit does not take yet, so does not announce, and what
// no administrator writes (L-5.9-49): refused, never dropped in silence (L-5.9-26).
var untaken = []string{"display", "rich", "image", "actions", "targeted", "targets"}

func (s *Server) writeAsServer(ctx context.Context, doc map[string]any, by string) (StoredMessage, bool, error) {
	fail := func(err error) (StoredMessage, bool, error) { return StoredMessage{}, false, err }
	for _, key := range untaken {
		if doc[key] != nil {
			return fail(badRequest("This server takes no " + key + " in a message (SPEC.md § 5.9)."))
		}
	}
	user, named, p := textOf(doc, "user")
	if p != nil {
		return fail(p)
	}
	everyone, _ := doc["everyone"].(bool)
	if (doc["everyone"] != nil && !everyone) || named == everyone {
		return fail(badRequest("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9)."))
	}
	to := []string{user}
	if named {
		found, err := s.accounts.User(ctx, user)
		if err != nil {
			return fail(err)
		}
		if found == nil {
			return fail(badRequest("No account of this name."))
		}
	} else {
		admin := s.admin()
		if admin == nil {
			return fail(errors.New("lantern: a message to everyone needs an Accounts that implements AccountAdmin"))
		}
		users, err := admin.Users(ctx)
		if err != nil {
			return fail(err)
		}
		to = nil
		for _, u := range users {
			to = append(to, u.Name)
		}
	}
	level, said, p := textOf(doc, "level")
	if p != nil {
		return fail(p)
	}
	if !said {
		level = "info"
	}
	if level != "info" && level != "important" {
		return fail(badRequest("level is info or important."))
	}
	author, said, p := textOf(doc, "author")
	if p != nil {
		return fail(p)
	}
	if author = strings.TrimSpace(author); said && !oneLine(author) {
		return fail(badRequest("author is the name to sign with, 512 bytes at most, without control characters."))
	}
	var expires time.Time
	text, said, p := textOf(doc, "expires")
	if p != nil {
		return fail(p)
	}
	if said {
		when, err := time.Parse(time.RFC3339, text)
		if err != nil || !when.After(s.now()) {
			return fail(badRequest("expires is an RFC 3339 time in the future."))
		}
		expires = second(when)
	}
	draft, p := s.newMessage(doc, "server", by, user)
	if p != nil {
		return fail(p)
	}
	if everyone && draft.ReplyTo != "" {
		return fail(badRequest("An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9)."))
	}
	draft.Level, draft.Author, draft.Expires = level, author, expires
	kept, made, err := s.keepMessage(ctx, draft, to, func() ([]StoredMessage, error) { return s.messages.Every(ctx, user) })
	if err != nil {
		return fail(err)
	}
	if made {
		s.messageEvent(ctx, to, &kept)
	}
	return kept, made, nil
}

// messageDocument reads the body of a message: one above `limits.message_size` answers 413, not § 13's 400, so its
// size is not read here.
func messageDocument(r *http.Request) (map[string]any, *Problem) {
	caps := map[string]int{"body": bodyLimit}
	for k, v := range lantern.StringCaps {
		caps[k] = v
	}
	return documentOf(r, bodyLimit, caps)
}

func (s *Server) writeMessageDoc(w http.ResponseWriter, r *http.Request, m StoredMessage, made, admin bool) {
	doc := s.messageView(r, admin).doc(m)
	doc.Schema = ptr(int64(lantern.Schema))
	status := http.StatusOK
	if made {
		status = http.StatusCreated
	}
	s.writeJSON(w, r, status, doc)
}

// handleMessages is GET and POST <base>/v1/messages: the account's conversation, and writing to the administrators.
func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request) *Problem {
	c, ctx := callerOf(r), r.Context()
	if r.Method != http.MethodPost {
		s.messagesMu.Lock()
		mine, err := s.messagesOfLocked(ctx, c.name)
		view := s.messageView(r, false)
		var unread int64
		if err == nil {
			view.read, err = s.messages.ReadUpTo(ctx, c.name)
		}
		if err == nil {
			_, unread, err = s.messageCountsLocked(ctx, c.name)
		}
		s.messagesMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		items, total, next, p := view.page(mine, scope("messages", c.name))
		if p != nil {
			return p
		}
		s.writeJSON(w, r, http.StatusOK, lantern.Messages{Schema: lantern.Schema, Items: items, Total: &total, Unread: unread, Next: next})
		return nil
	}
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := messageDocument(r)
	if p != nil {
		return p
	}
	// level, expires, author, announcement and device are not the account's to give (L-5.9-4, L-5.9-11).
	draft, p := s.newMessage(doc, "account", c.name, c.name)
	if p != nil {
		return p
	}
	draft.Device = c.device
	kept, made, err := s.keepMessage(ctx, draft, nil, func() ([]StoredMessage, error) { return s.messages.View(ctx, c.name) })
	if err != nil {
		return s.fail(r, err)
	}
	if made {
		s.messageEvent(ctx, []string{c.name}, &kept)
	}
	s.writeMessageDoc(w, r, kept, made, false)
	return nil
}

// messageInViewLocked is a message the account sees; 404 for any other.
func (s *Server) messageInViewLocked(ctx context.Context, user, id string) (StoredMessage, error) {
	mine, err := s.messagesOfLocked(ctx, user)
	if err != nil {
		return StoredMessage{}, err
	}
	i := slices.IndexFunc(mine, func(m StoredMessage) bool { return m.ID == id })
	if i < 0 {
		return StoredMessage{}, NotFound("No such message.")
	}
	return mine[i], nil
}

// handleMessagesRead is POST <base>/v1/messages/read: what the account has read, up to a message.
func (s *Server) handleMessagesRead(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.MessageRead](r, "What is read is {schema, up_to}, the id of the last message read.")
	if p != nil {
		return p
	}
	if doc.UpTo == nil {
		return badRequest("up_to is the id of the last message read.")
	}
	user, changed := callerOf(r).name, false
	s.messagesMu.Lock()
	last, err := s.messageInViewLocked(r.Context(), user, *doc.UpTo)
	if err == nil {
		changed, err = s.messages.MarkRead(r.Context(), user, last.Seq)
	}
	s.messagesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	if changed {
		s.messageEvent(r.Context(), []string{user}, nil)
	}
	return noContent(w, r)
}

// handleMessageDelete is DELETE <base>/v1/messages/{id}: it removes a message from the account's view alone
// (L-5.9-15).
func (s *Server) handleMessageDelete(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	user := callerOf(r).name
	s.messagesMu.Lock()
	found, err := s.messageInViewLocked(r.Context(), user, argsOf(r)[0])
	if err == nil {
		err = s.messages.Hide(r.Context(), user, found.ID)
	}
	s.messagesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	s.messageEvent(r.Context(), []string{user}, nil)
	return noContent(w, r)
}

// handleAdminMessages is GET and POST <base>/v1/admin/messages: every conversation, and answering or announcing.
func (s *Server) handleAdminMessages(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	if r.Method != http.MethodPost {
		s.messagesMu.Lock()
		found, err := s.everyMessageLocked(r.Context(), q["user"])
		s.messagesMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		items, total, next, p := s.messageView(r, true).page(found, scope("admin-messages", q["user"]))
		if p != nil {
			return p
		}
		s.writeJSON(w, r, http.StatusOK, lantern.AdminMessages{Schema: lantern.Schema, Items: items, Total: &total, Next: next})
		return nil
	}
	doc, p := messageDocument(r)
	if p != nil {
		return p
	}
	kept, made, err := s.writeAsServer(r.Context(), doc, callerOf(r).name)
	if err != nil {
		return s.fail(r, err)
	}
	s.writeMessageDoc(w, r, kept, made, true)
	return nil
}
