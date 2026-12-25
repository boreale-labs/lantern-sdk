// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// Messages between an account and the administrators (SPEC.md § 5.9). An app shows Body and Author as plain text,
// opens no address they hold unless the user asks, and does nothing because of what they say (L-5.9-21 to L-5.9-23).

var clientID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// NewClientID draws the ClientID of a message: once per message, kept until the server has answered, so that sending
// it again after a cut writes it once (L-5.9-8).
func NewClientID() string { return base64.RawURLEncoding.EncodeToString(rnd.Bytes(18)) }

// MessageOptions are what a message may say besides its body.
type MessageOptions struct {
	// Language is the body's language tag, such as fr or pt-BR.
	Language string
	// ReplyTo is the id of a message of the conversation.
	ReplyTo string
	// Subject is the title or the homebrew it is about.
	Subject *lantern.MessageSubject
}

// AdminMessageOptions are what an administrator's message says besides its body: User or Everyone is needed.
type AdminMessageOptions struct {
	MessageOptions
	// User is the account it is for; Everyone, instead, makes it an announcement.
	User     string
	Everyone bool
	// Level is `info` (the default), `important` or `quiet`, which counts in no badge.
	Level string
	// Expires is when it goes; the zero time is never.
	Expires time.Time
	// Author is the name it is signed with.
	Author string
	// Display is the most it is shown (lantern.MessageDisplays): `banner` and `poster` need Expires.
	Display string
	// Rich is the same text in blocks (lantern.TextBlock), the body being its lantern.PlainRich.
	Rich []lantern.MessageBlock
	// Image is what KeepMessageImage gave.
	Image string
	// Actions are 1 to 3 buttons (lantern.Button).
	Actions []lantern.MessageAction
}

func said(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

// checkMessage refuses, before it is sent, what a server would (L-5.9-6): the size is counted in bytes of UTF-8,
// against the server's own limit once its handshake is read.
func (c *Client) checkMessage(id, body string) error {
	if !clientID.MatchString(id) {
		return errors.New("lantern: a client id is 16 to 64 letters, digits, '_' and '-': see NewClientID")
	}
	if !utf8.ValidString(body) || strings.TrimSpace(body) == "" ||
		strings.ContainsFunc(body, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) {
		return errors.New("lantern: a message is a plain text, not blank, its only control character the line feed")
	}
	if h := c.Hello(); h != nil && h.Limits != nil && h.Limits.MessageSize != nil && int64(len(body)) > *h.Limits.MessageSize {
		return fmt.Errorf("lantern: a message is %d bytes of UTF-8 at most on this server", *h.Limits.MessageSize)
	}
	return nil
}

func (c *Client) postMessage(ctx context.Context, path string, doc any) (*lantern.Message, error) {
	resp, err := c.send(ctx, &call{method: http.MethodPost, path: path, body: doc, what: "message"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "message", http.StatusOK, http.StatusCreated); err != nil {
		return nil, err
	}
	return read[lantern.Message](c, "message", resp)
}

// Messages are the account's conversation with the administrators and their announcements, the newest first (scope
// messages). MessagesPage also gives the count of those not read.
func (c *Client) Messages(ctx context.Context) iter.Seq2[*lantern.Message, error] {
	return adminList(c, ctx, "messages", "/messages", nil, func(p *lantern.Messages) ([]lantern.Message, *string) { return p.Items, p.Next })
}

// MessagesPage is one page of Messages, with Unread: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) MessagesPage(ctx context.Context, pageSize int, cursor string) (*lantern.Messages, error) {
	return onePage[lantern.Messages](c, ctx, "messages", "/messages", nil, pageSize, cursor)
}

// SendMessage writes to the administrators. id is drawn once per message, with NewClientID: after a cut, send again
// with the same one, and the server keeps one message (L-5.9-8). The error is of the kind lantern.ErrConflict when
// it is another message's, lantern.ErrSlowDown past the server's limits. A body above `limits.message_size` is
// refused here once the handshake is read.
func (c *Client) SendMessage(ctx context.Context, id, body string, opts MessageOptions) (*lantern.Message, error) {
	if err := c.checkMessage(id, body); err != nil {
		return nil, err
	}
	return c.postMessage(ctx, "/messages", &lantern.MessageCreate{Schema: lantern.Schema, ClientID: id, Body: body,
		Language: said(opts.Language), ReplyTo: said(opts.ReplyTo), Subject: opts.Subject})
}

// MarkMessagesRead marks as read the message upTo and all before it, on every device of the account.
func (c *Client) MarkMessagesRead(ctx context.Context, upTo string) error {
	return c.noContent(ctx, &call{method: http.MethodPost, path: "/messages/read", body: &lantern.MessageRead{Schema: lantern.Schema, UpTo: &upTo}, what: "messages read"})
}

// AnswerMessage sends the choice its user picked among those of a message's button `answer`, in place of the one before,
// for the whole account; the message then gives it as chosen. Say before the press that the administrators see it, with
// the account's name. Nothing else tells the server that a button was pressed (L-5.9-47).
func (c *Client) AnswerMessage(ctx context.Context, id, choice string) error {
	if err := checkMessageID(id); err != nil {
		return err
	}
	return c.noContent(ctx, &call{method: http.MethodPut, path: "/messages/" + url.PathEscape(id) + "/answer",
		body: &lantern.MessageAnswer{Schema: lantern.Schema, Choice: choice}, what: "answer"})
}

// MessageImage is a message's image, checked before anything decodes it: from this server's origin alone, no redirect
// followed, its size, its SHA-256, its type and its dimensions as said (L-5.9-38). Nil when anything differs: show the
// message without it, and no error. The error is the handshake's, when it was not read yet.
func (c *Client) MessageImage(ctx context.Context, image lantern.MessageImage) ([]byte, error) {
	if c.Hello() == nil {
		if _, err := c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	if image.Size <= 0 || image.Size > lantern.MaxMessageImage {
		return nil, nil
	}
	address, err := c.onOrigin(image.URL, "image")
	if err != nil {
		return nil, nil //nolint:nilerr // an image that fails is no image
	}
	resp, err := c.send(ctx, &call{method: http.MethodGet, rawURL: address, what: "image", headers: http.Header{"Accept": {image.Type}}}, image.Size)
	if err != nil || resp.status != http.StatusOK || lantern.MessageImageProblem(image, resp.body) != "" {
		return nil, nil //nolint:nilerr // an image that fails is no image
	}
	return resp.body, nil
}

// ShareViews says whether the account agrees to tell which messages it saw (Views in Account, false at first). Ask its
// user as for telemetry, naming it, and take no other agreement for it (L-5.9-54, L-5.9-55). False erases what the
// server kept. The error is of the kind lantern.ErrForbidden for true on a server without `limits.message_views`.
func (c *Client) ShareViews(ctx context.Context, share bool) (*lantern.AccountDetails, error) {
	resp, err := c.send(ctx, &call{method: http.MethodPatch, path: "/account", body: &lantern.AccountUpdate{Schema: lantern.Schema, Views: share},
		what: "account"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "account", http.StatusOK); err != nil {
		return nil, err
	}
	return read[lantern.AccountDetails](c, "account", resp)
}

// SaySeen says that these messages were seen: their whole text was on the screen, opened and read to its end, or in a
// poster; never one that was a notice, a banner, a line of the list, or that was seen before its user agreed (L-5.9-52,
// L-5.9-56). The account's Views is read again first: false when it does not share them, and nothing was sent; erase
// those you kept.
func (c *Client) SaySeen(ctx context.Context, ids ...string) (bool, error) {
	var once []string
	for _, id := range ids {
		if !slices.Contains(once, id) {
			once = append(once, id)
		}
	}
	if len(once) == 0 {
		return true, nil
	}
	account, err := c.Account(ctx)
	if err != nil || account.Views == nil || !*account.Views {
		return false, err
	}
	for some := range slices.Chunk(once, lantern.MaxSeenAtOnce) {
		if err := c.noContent(ctx, &call{method: http.MethodPost, path: "/messages/read", body: &lantern.MessageRead{Schema: lantern.Schema, Seen: some},
			what: "messages seen"}); err != nil {
			return false, err
		}
	}
	return true, nil
}

func checkMessageID(id string) error {
	if id == "" || len(id) > 128 || id == "." || id == ".." {
		return errors.New("lantern: a message's id is 1 to 128 characters")
	}
	return nil
}

// RemoveMessage removes a message from the account's view, on every device; the administrators keep theirs.
func (c *Client) RemoveMessage(ctx context.Context, id string) error {
	if err := checkMessageID(id); err != nil {
		return err
	}
	return c.noContent(ctx, &call{method: http.MethodDelete, path: "/messages/" + url.PathEscape(id), what: "message"})
}

func ofUser(user string) url.Values {
	if user == "" {
		return nil
	}
	return url.Values{"user": {user}}
}

// AdminMessages are every conversation and the announcements, the newest first, or the conversation of one account
// alone when user is not empty (scope admin).
func (c *Client) AdminMessages(ctx context.Context, user string) iter.Seq2[*lantern.Message, error] {
	return adminList(c, ctx, "messages", "/admin/messages", ofUser(user), func(p *lantern.AdminMessages) ([]lantern.Message, *string) { return p.Items, p.Next })
}

// AdminMessagesPage is one page of AdminMessages: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) AdminMessagesPage(ctx context.Context, user string, pageSize int, cursor string) (*lantern.AdminMessages, error) {
	return onePage[lantern.AdminMessages](c, ctx, "messages", "/admin/messages", ofUser(user), pageSize, cursor)
}

// AdminMessageRecipients are whom a message of the server went to, by name, with their answers (scope admin). Views false
// says that the account does not share what it saw, never that it did not see the message (L-5.9-59).
func (c *Client) AdminMessageRecipients(ctx context.Context, id string) iter.Seq2[*lantern.MessageRecipient, error] {
	if err := checkMessageID(id); err != nil {
		return func(yield func(*lantern.MessageRecipient, error) bool) { yield(nil, err) }
	}
	return adminList(c, ctx, "recipients", recipientsPath(id), nil, func(p *lantern.AdminMessageRecipients) ([]lantern.MessageRecipient, *string) { return p.Items, p.Next })
}

// AdminMessageRecipientsPage is one page of AdminMessageRecipients: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) AdminMessageRecipientsPage(ctx context.Context, id string, pageSize int, cursor string) (*lantern.AdminMessageRecipients, error) {
	if err := checkMessageID(id); err != nil {
		return nil, err
	}
	return onePage[lantern.AdminMessageRecipients](c, ctx, "recipients", recipientsPath(id), nil, pageSize, cursor)
}

func recipientsPath(id string) string { return "/admin/messages/" + url.PathEscape(id) + "/recipients" }

// announced are the limits of the server's handshake, read when it was not yet.
func (c *Client) announced(ctx context.Context) (lantern.Limits, error) {
	hello := c.Hello()
	if hello == nil {
		var err error
		if hello, err = c.Handshake(ctx); err != nil {
			return lantern.Limits{}, err
		}
	}
	if hello.Limits == nil {
		return lantern.Limits{}, nil
	}
	return *hello.Limits, nil
}

// KeepMessageImage sends an image for the messages to come (scope admin), and gives its SHA-256, by which
// AdminMessageOptions.Image names it: a PNG or a JPEG, not animated, of 64x64 to 1280x720 pixels, `limits.message_image`
// bytes at most. The server keeps it for a day at least.
func (c *Client) KeepMessageImage(ctx context.Context, data []byte) (string, error) {
	limits, err := c.announced(ctx)
	if err != nil {
		return "", err
	}
	if limits.MessageImage == nil {
		return "", errNoImage
	}
	if int64(len(data)) > *limits.MessageImage {
		return "", fmt.Errorf("lantern: an image is %d bytes at most on this server", *limits.MessageImage)
	}
	shape, ok := lantern.ImageShapeOf(data)
	if !ok {
		return "", errors.New("lantern: an image is a PNG or a JPEG")
	}
	sha256 := lantern.SHA256Hex(data)
	return sha256, c.noContent(ctx, &call{method: http.MethodPut, path: "/admin/messages/images/" + sha256, raw: data,
		headers: http.Header{"Content-Type": {shape.Type}}, what: "image"})
}

var errNoImage = errors.New("lantern: this server takes no image in a message")

// checkParts refuses what this server does not announce of what a message holds beyond a text: an older one would drop it
// in silence, and what is sent to everyone cannot be taken back (L-5.9-27).
func (c *Client) checkParts(ctx context.Context, body string, opts AdminMessageOptions) error {
	known := opts.Level == "" || opts.Level == "info" || opts.Level == "important"
	if known && opts.Display == "" && opts.Rich == nil && opts.Image == "" && opts.Actions == nil {
		return nil // a text, which every server takes
	}
	limits, err := c.announced(ctx)
	if err != nil {
		return err
	}
	if !known && !slices.Contains(limits.MessageLevels, opts.Level) {
		return fmt.Errorf("lantern: this server does not take the level %q in a message", opts.Level)
	}
	if opts.Display != "" && !slices.Contains(limits.MessageDisplays, opts.Display) {
		return fmt.Errorf("lantern: this server does not take the display %q in a message", opts.Display)
	}
	for _, action := range opts.Actions {
		if !slices.Contains(limits.MessageActions, action.Kind) {
			return fmt.Errorf("lantern: this server does not take the button %q in a message", action.Kind)
		}
	}
	if opts.Image != "" && limits.MessageImage == nil {
		return errNoImage
	}
	if opts.Rich != nil {
		if limits.MessageRich == nil {
			return errors.New("lantern: this server takes no text in blocks")
		}
		if n := int64(len(opts.Rich)); n < 1 || n > *limits.MessageRich {
			return fmt.Errorf("lantern: a text is 1 to %d blocks on this server", *limits.MessageRich)
		}
		if plain, ok := lantern.PlainRich(opts.Rich); !ok || plain != body {
			return errors.New("lantern: the body is the plain text of Rich: see lantern.PlainRich")
		}
	}
	if (opts.Display == "banner" || opts.Display == "poster") && opts.Expires.IsZero() {
		return errors.New("lantern: a banner or a poster needs Expires")
	}
	return nil
}

// SendAdminMessage writes as the administrators do (scope admin), to one account or to everyone. id is as in
// SendMessage. Display, Rich, Image, Actions and the level `quiet` go only to a server that announces them in `limits`: an
// error otherwise, and nothing is sent (L-5.9-27). The body says everything: older clients show it alone.
func (c *Client) SendAdminMessage(ctx context.Context, id, body string, opts AdminMessageOptions) (*lantern.Message, error) {
	if (opts.User == "") != opts.Everyone {
		return nil, errors.New("lantern: a message goes to one account (User) or to everyone, not both")
	}
	if opts.Everyone && opts.ReplyTo != "" {
		return nil, errors.New("lantern: an announcement answers no message")
	}
	if err := errors.Join(c.checkMessage(id, body), c.checkParts(ctx, body, opts)); err != nil {
		return nil, err
	}
	doc := &lantern.AdminMessageCreate{Schema: lantern.Schema, ClientID: id, Body: body, Language: said(opts.Language),
		ReplyTo: said(opts.ReplyTo), Subject: opts.Subject, User: said(opts.User), Level: said(opts.Level), Author: said(opts.Author),
		Display: said(opts.Display), Rich: opts.Rich, Actions: opts.Actions}
	if opts.Image != "" {
		doc.Image = &lantern.AdminMessageCreateImage{SHA256: opts.Image}
	}
	if opts.Everyone {
		doc.Everyone = &opts.Everyone
	}
	if !opts.Expires.IsZero() {
		doc.Expires = said(opts.Expires.UTC().Format(time.RFC3339))
	}
	return c.postMessage(ctx, "/admin/messages", doc)
}
