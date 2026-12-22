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
	// Level is `info` (the default) or `important`.
	Level string
	// Expires is when it goes; the zero time is never.
	Expires time.Time
	// Author is the name it is signed with.
	Author string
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

// RemoveMessage removes a message from the account's view, on every device; the administrators keep theirs.
func (c *Client) RemoveMessage(ctx context.Context, id string) error {
	if id == "" || len(id) > 128 || id == "." || id == ".." {
		return errors.New("lantern: a message's id is 1 to 128 characters")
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

// SendAdminMessage writes as the administrators do (scope admin), to one account or to everyone. id is as in
// SendMessage.
func (c *Client) SendAdminMessage(ctx context.Context, id, body string, opts AdminMessageOptions) (*lantern.Message, error) {
	if (opts.User == "") != opts.Everyone {
		return nil, errors.New("lantern: a message goes to one account (User) or to everyone, not both")
	}
	if opts.Everyone && opts.ReplyTo != "" {
		return nil, errors.New("lantern: an announcement answers no message")
	}
	if err := c.checkMessage(id, body); err != nil {
		return nil, err
	}
	doc := &lantern.AdminMessageCreate{Schema: lantern.Schema, ClientID: id, Body: body, Language: said(opts.Language),
		ReplyTo: said(opts.ReplyTo), Subject: opts.Subject, User: said(opts.User), Level: said(opts.Level), Author: said(opts.Author)}
	if opts.Everyone {
		doc.Everyone = &opts.Everyone
	}
	if !opts.Expires.IsZero() {
		doc.Expires = said(opts.Expires.UTC().Format(time.RFC3339))
	}
	return c.postMessage(ctx, "/admin/messages", doc)
}
