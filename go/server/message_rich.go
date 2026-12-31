// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a message holds beyond its text (SPEC.md § 5.9), as a server keeps it and gives it: its parts, its image, the
// answers, and what was seen. What it may hold is in message_parts.go.

// ErrNoImage is a message that names an image its store does not have (MessageStore.Add).
var ErrNoImage = errors.New("lantern: no such image")

// StoredImage is what is kept of a message's image, its bytes apart.
type StoredImage struct {
	SHA256, Type        string
	Width, Height, Size int64
}

// Recipient is an account a message of the server was written to. Times are to the minute.
type Recipient struct {
	User string
	// Views is whether it says which messages it saw; Seen when it first saw this one, the zero time when it has not
	// said so.
	Views bool
	Seen  time.Time
	// Choice is its last answer, and Answered when; empty without one.
	Choice   string
	Answered time.Time
}

type memoryAnswer struct {
	choice string
	at     time.Time
}

type memoryImage struct {
	image StoredImage
	data  []byte
	came  time.Time // the last time
	used  bool      // whether a message named it
}

// setIn sets a value of a map of maps.
func setIn[V any](in map[string]map[string]V, key, user string, value V) {
	if in[key] == nil {
		in[key] = map[string]V{}
	}
	in[key][user] = value
}

func (m *MemoryMessages) byIDLocked(id string) *StoredMessage {
	i := slices.IndexFunc(m.messages, func(o StoredMessage) bool { return o.ID == id })
	if i < 0 {
		return nil
	}
	return &m.messages[i]
}

func (m *MemoryMessages) unseenLocked(user string) {
	for _, seen := range m.seen {
		delete(seen, user)
	}
}

// Answer implements MessageStore.
func (m *MemoryMessages) Answer(_ context.Context, user, id, choice string, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byIDLocked(id) == nil || m.answers[id][user].choice == choice {
		return false, nil
	}
	setIn(m.answers, id, user, memoryAnswer{choice, at})
	return true, nil
}

// Answers implements MessageStore.
func (m *MemoryMessages) Answers(_ context.Context, user string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for id, answers := range m.answers {
		if answer, ok := answers[user]; ok {
			out[id] = answer.choice
		}
	}
	return out, nil
}

// ShareViews implements MessageStore.
func (m *MemoryMessages) ShareViews(_ context.Context, user string, share bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if share {
		m.views[user] = true
		return nil
	}
	delete(m.views, user)
	m.unseenLocked(user)
	return nil
}

// SharesViews implements MessageStore.
func (m *MemoryMessages) SharesViews(_ context.Context, user string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.views[user], nil
}

// StopViews implements MessageStore.
func (m *MemoryMessages) StopViews(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.views)
	clear(m.seen)
	return nil
}

// Saw implements MessageStore.
func (m *MemoryMessages) Saw(_ context.Context, user string, ids []string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.views[user] {
		return nil
	}
	for _, id := range ids {
		if _, seen := m.seen[id][user]; !seen && m.byIDLocked(id) != nil {
			setIn(m.seen, id, user, at)
		}
	}
	return nil
}

// Recipients implements MessageStore.
func (m *MemoryMessages) Recipients(_ context.Context, id string) ([]Recipient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found := m.byIDLocked(id)
	if found == nil {
		return nil, nil
	}
	users := []string{found.User}
	if found.User == "" {
		users = nil
		for _, of := range []map[string]bool{m.to[id], m.removed[id]} {
			for user := range of {
				users = append(users, user)
			}
		}
		slices.Sort(users)
	}
	out := make([]Recipient, 0, len(users))
	for _, user := range users {
		answer := m.answers[id][user]
		out = append(out, Recipient{User: user, Views: m.views[user], Seen: m.seen[id][user], Choice: answer.choice, Answered: answer.at})
	}
	return out, nil
}

// KeepImage implements MessageStore.
func (m *MemoryMessages) KeepImage(_ context.Context, image StoredImage, data []byte, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if kept := m.images[image.SHA256]; kept != nil {
		kept.came = at
		return nil
	}
	m.images[image.SHA256] = &memoryImage{image: image, data: slices.Clone(data), came: at}
	return nil
}

// Image implements MessageStore.
func (m *MemoryMessages) Image(_ context.Context, sha256 string) (*StoredImage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.images[sha256]
	if kept == nil {
		return nil, nil
	}
	image := kept.image
	return &image, nil
}

// ImageData implements MessageStore.
func (m *MemoryMessages) ImageData(_ context.Context, sha256 string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if kept := m.images[sha256]; kept != nil {
		return slices.Clone(kept.data), nil
	}
	return nil, nil
}

// SweepImages implements MessageStore.
func (m *MemoryMessages) SweepImages(_ context.Context, before time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for sha256, kept := range m.images {
		held := slices.ContainsFunc(m.messages, func(o StoredMessage) bool { return o.Image == sha256 })
		if !held && (kept.used || kept.came.Before(before)) {
			delete(m.images, sha256)
		}
	}
	return nil
}

// MessageParts are what the administrators' messages may hold beyond a text (SPEC.md § 5.9), and whether views are taken.
func (s *Server) MessageParts() MessageParts {
	if parts := s.messageParts.Load(); parts != nil {
		return parts.clone()
	}
	return MessageParts{}
}

// SetMessageParts changes them while the server runs: a part turned off leaves every message, those written before
// included (L-5.9-25), and turning Views off erases every view and every agreement to give them (L-5.9-58).
func (s *Server) SetMessageParts(ctx context.Context, parts MessageParts) error {
	if s.messages == nil {
		return errNoMessages
	}
	if err := parts.check(); err != nil {
		return err
	}
	parts = parts.clone()
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	s.messageParts.Store(&parts)
	if parts.Views {
		return nil
	}
	return s.messages.StopViews(ctx)
}

// sweepImagesLocked erases the images whose last message is gone, and those no message named within a day (L-5.9-36).
func (s *Server) sweepImagesLocked(ctx context.Context) error {
	return s.messages.SweepImages(ctx, second(s.now().Add(-day)))
}

// KeepMessageImage keeps an image for the messages to come, for a day at least, and gives its SHA-256, by which a
// message names it (L-5.9-36). A *Problem: 413 above MessageParts.Image bytes, 400 for what is not a PNG or a JPEG, whole,
// not animated, of 64x64 to 1280x720 pixels, 404 when no image is offered.
func (s *Server) KeepMessageImage(ctx context.Context, data []byte) (string, error) {
	if s.messages == nil {
		return "", errNoMessages
	}
	most := s.MessageParts().Image
	if most == 0 {
		return "", NotFound("This server takes no image in a message.")
	}
	if len(data) > most {
		return "", NewProblem(413, "too_large", imageAtMost(most))
	}
	image, err := readImage(data)
	if err != nil {
		return "", badRequest("Not an image a message may hold: " + err.Error() + ".")
	}
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	return image.SHA256, s.messages.KeepImage(ctx, image, data, second(s.now()))
}

func imageAtMost(most int) string { return fmt.Sprintf("An image is %d bytes at most here.", most) }

// MessageRecipients are the accounts a message of the server was written to, of those there still are, by name: their
// answers, and what those that agreed say they saw. A *Problem 404 for another message. For a server's own pages: never
// show as "not seen" an account that does not share its views (L-5.9-59).
func (s *Server) MessageRecipients(ctx context.Context, id string) ([]Recipient, error) {
	if s.messages == nil {
		return nil, errNoMessages
	}
	found, err := s.recipients(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]Recipient, 0, len(found))
	for _, r := range found {
		user, err := s.accounts.User(ctx, r.User)
		if err != nil {
			return nil, err
		}
		if user != nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Server) recipients(ctx context.Context, id string) ([]Recipient, error) {
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	every, err := s.everyMessageLocked(ctx, "")
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(every, func(m StoredMessage) bool { return m.ID == id && m.Sender == "server" }) {
		return nil, NotFound("No such message of the server.")
	}
	return s.messages.Recipients(ctx, id)
}

// addParts adds to doc what the message holds beyond its text, of what this server announces now (L-5.9-25).
func (v messageView) addParts(doc *lantern.Message, m StoredMessage) {
	if slices.Contains(v.parts.Displays, m.Display) {
		doc.Display = &m.Display
	}
	if len(m.Rich) <= v.parts.Rich {
		doc.Rich = m.Rich
	}
	if m.Image != "" && v.parts.Image > 0 {
		image, err := v.s.messages.Image(v.r.Context(), m.Image)
		if err != nil { // given without its image
			v.s.failed(v.r, err)
		}
		if image != nil {
			doc.Image = &lantern.MessageImage{URL: v.s.base + "/v1/messages/images/" + image.SHA256, SHA256: image.SHA256, Type: image.Type,
				Width: image.Width, Height: image.Height, Size: image.Size}
		}
	}
	for _, kept := range m.Actions {
		if v.c.state == "frozen" && kept.Kind != "answer" && kept.Kind != "link" { // L-5.11-10
			continue
		}
		if slices.Contains(v.parts.Actions, kept.Kind) {
			if action, ok := v.action(kept, m.ID); ok {
				doc.Actions = append(doc.Actions, action)
			}
		}
	}
}

// action is a button as this caller sees it, with the name of what it opens and what the account answered; false when a
// rating cap hides what it opens (L-5.9-20).
func (v messageView) action(kept lantern.MessageAction, id string) (lantern.MessageAction, bool) {
	b := lantern.ReadButton(kept)
	of := Subject{Kind: "title", Platform: b.Platform, ID: b.TitleID}
	if b.Homebrew != "" {
		of.Kind, of.ID = "homebrew", b.Homebrew
	}
	if of.ID != "" {
		subject := v.subject(of)
		if subject == nil {
			return kept, false
		}
		if subject.Name != nil {
			b.Name = *subject.Name
		}
	}
	if b.Kind == "answer" {
		b.Chosen = v.chosen[id]
	}
	return b.MessageAction(), true
}

// handleMessageAnswer is PUT <base>/v1/messages/{id}/answer: the account's answer, the last one for all its devices
// (L-5.9-46).
func (s *Server) handleMessageAnswer(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.MessageAnswer](r, "An answer is {schema, choice}, the id of one of the message's choices.")
	if p != nil {
		return p
	}
	user := callerOf(r).name
	changed, err := s.keepAnswer(r.Context(), user, argsOf(r)[0], doc.Choice)
	if err != nil {
		return s.fail(r, err)
	}
	if changed {
		s.messageEvent(r.Context(), []string{user}, nil) // `chosen` changed for its other devices
	}
	return noContent(w, r)
}

func (s *Server) keepAnswer(ctx context.Context, user, id, choice string) (bool, error) {
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	m, err := s.messageInViewLocked(ctx, user, id)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(m.Actions, func(a lantern.MessageAction) bool { return a.Kind == "answer" })
	if i < 0 || !slices.Contains(s.MessageParts().Actions, "answer") {
		return false, badRequest("This message asks for no answer.")
	}
	if !slices.ContainsFunc(lantern.ReadButton(m.Actions[i]).Choices, func(c lantern.Choice) bool { return c.ID == choice }) {
		return false, badRequest("choice is the id of one of the message's choices.")
	}
	return s.messages.Answer(ctx, user, m.ID, choice, s.now().UTC().Truncate(time.Minute))
}

// handleMessageImage is GET <base>/v1/messages/images/{sha256}: a message's image, for an account whose view holds a
// message with it, and for an admin (L-5.9-37). Reading it is no view, and nothing is kept of it (L-5.9-39).
func (s *Server) handleMessageImage(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	image, data, err := s.messageImage(r.Context(), callerOf(r), argsOf(r)[0])
	if err != nil {
		return s.fail(r, err)
	}
	if image == nil || data == nil {
		return NotFound("No such image.")
	}
	file := FileOfBytes(data)
	file.ContentType, file.Immutable = image.Type, true
	if etagMatches(r.Header.Get("If-None-Match"), file.ETag()) {
		h := w.Header()
		setCaching(h, r)
		h.Set("ETag", file.ETag())
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	return s.serveFile(w, r, file)
}

func (s *Server) messageImage(ctx context.Context, c *caller, sha256 string) (*StoredImage, []byte, error) {
	s.messagesMu.Lock()
	defer s.messagesMu.Unlock()
	if c.state == "frozen" || !slices.Contains(c.scopes, "admin") { // a suspended admin sees their own alone (L-5.11-9)
		mine, err := s.messagesOfLocked(ctx, c.name)
		if err != nil || !slices.ContainsFunc(mine, func(m StoredMessage) bool { return m.Image == sha256 }) {
			return nil, nil, err
		}
	}
	image, err := s.messages.Image(ctx, sha256)
	if err != nil || image == nil {
		return nil, nil, err
	}
	data, err := s.messages.ImageData(ctx, sha256)
	return image, data, err
}

// handleAdminMessageImage is PUT <base>/v1/admin/messages/images/{sha256}: an image for the messages to come.
func (s *Server) handleAdminMessageImage(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	said, most := argsOf(r)[0], s.MessageParts().Image
	if !lantern.SHA256Pattern.MatchString(said) {
		return NotFound("Not a SHA-256.")
	}
	data, p := readBytes(r, int64(most), imageAtMost(most))
	if p != nil {
		return p
	}
	if lantern.SHA256Hex(data) != said {
		return badRequest("These bytes have another SHA-256.")
	}
	if _, err := s.KeepMessageImage(r.Context(), data); err != nil {
		return s.fail(r, err)
	}
	return noContent(w, r)
}

// handleMessageRecipients is GET <base>/v1/admin/messages/{id}/recipients: whom a message of the server went to.
func (s *Server) handleMessageRecipients(w http.ResponseWriter, r *http.Request) *Problem {
	id := argsOf(r)[0]
	found, err := s.MessageRecipients(r.Context(), id)
	if err != nil {
		return s.fail(r, err)
	}
	pg, p := adminPage(s, r, found, func(to Recipient) sortKey { return sortKey{to.User} }, scope("admin-message-recipients", id))
	if p != nil {
		return p
	}
	views := s.MessageParts().Views
	out := lantern.AdminMessageRecipients{Schema: lantern.Schema, Items: []lantern.MessageRecipient{}, Total: ptr(int64(pg.total))}
	for _, to := range pg.items {
		doc := lantern.MessageRecipient{User: to.User}
		if views { // and never "not seen" for who does not share them (L-5.9-59)
			doc.Views = &to.Views
			if to.Views {
				doc.Seen = timePtr(to.Seen)
			}
		}
		if to.Choice != "" {
			doc.Answer = &lantern.MessageRecipientAnswer{Choice: to.Choice, Time: utc(to.Answered)}
		}
		out.Items = append(out.Items, doc)
	}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}
