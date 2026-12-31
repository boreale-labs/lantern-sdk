// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// One account's devices together (SPEC.md § 28): lantern.GroupKey seals what is sent and opens what comes, and the rules
// every application shares are in package lantern (NextGroupSeq, GroupTakes, GroupAway, GroupToResend,
// JudgeGroupMember, GroupDayCount, ReadGroupAnswer).

// groupPath is the path of a homebrew's group, once the server offers the family to this account.
func (c *Client) groupPath(ctx context.Context, homebrew string) (string, error) {
	if !lantern.IsHomebrewID(homebrew) {
		return "", errors.New("lantern: a group is named by its homebrew's id")
	}
	offered, err := c.Offers(ctx, "groups")
	if err != nil {
		return "", err
	}
	if !offered { // L-28-2
		return "", errors.New("lantern: the server does not offer this account its devices' groups")
	}
	return "/groups/" + url.PathEscape(homebrew), nil
}

// GroupsOpen reports whether the server takes a device that keeps nothing in a group yet (L-28-5).
func (c *Client) GroupsOpen(ctx context.Context) (bool, error) {
	offered, err := c.Offers(ctx, "groups")
	if err != nil || !offered {
		return false, err
	}
	limits := c.Hello().Limits
	return limits == nil || limits.GroupsNew == nil || *limits.GroupsNew, nil
}

// GroupExchange sends what changed of this device's documents and takes the others' (scope `groups`). Call it only once
// its user turned the service on for this server (L-28-3); since is what an earlier answer gave, "" to read everything.
// A document that is not sealed never leaves. An error says whether the service is withdrawn or the server out of reach:
// lantern.ReadGroupAnswer, with the status and code of a *lantern.ProblemError.
func (c *Client) GroupExchange(ctx context.Context, homebrew string, documents []lantern.GroupDocument, since string) (*lantern.GroupExchange, error) {
	if len(documents) > lantern.GroupNamesLimit {
		return nil, fmt.Errorf("lantern: an exchange sends at most %d documents, each name once", lantern.GroupNamesLimit)
	}
	body := &lantern.GroupExchangeRequest{Schema: lantern.Schema, Documents: []lantern.GroupExchangeRequestDocuments{}}
	names := map[string]bool{}
	for _, d := range documents {
		if names[d.Name] {
			return nil, fmt.Errorf("lantern: an exchange sends at most %d documents, each name once", lantern.GroupNamesLimit)
		}
		names[d.Name] = true
		if !lantern.IsGroupName(d.Name) || d.Seq < 1 || d.Seq > lantern.GroupSeqLimit || len(d.Sealed) > lantern.GroupSealedLimit {
			return nil, fmt.Errorf("lantern: not a document of a group: %q", lantern.Clip(d.Name, 40))
		}
		if lantern.GroupKeyIDOf(d.Sealed) == "" { // nothing in clear leaves (L-28-9)
			return nil, fmt.Errorf("lantern: %q is not sealed (lantern.GroupKey.Seal)", d.Name)
		}
		body.Documents = append(body.Documents, lantern.GroupExchangeRequestDocuments{Name: d.Name, Seq: d.Seq,
			Sealed: base64.StdEncoding.EncodeToString(d.Sealed)})
	}
	if since != "" {
		body.Since = &since
	}
	path, err := c.groupPath(ctx, homebrew)
	if err != nil {
		return nil, err
	}
	resp, err := c.send(ctx, &call{method: http.MethodPost, path: path, body: body, what: "group exchange"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "group exchange", http.StatusOK); err != nil {
		return nil, err
	}
	return c.readGroupExchange(resp)
}

// readGroupExchange is read, with room for the sealed documents, whose base64 is above SPEC.md § 13's strings.
func (c *Client) readGroupExchange(resp *response) (*lantern.GroupExchange, error) {
	const what = "group exchange"
	c.note(what, resp.header)
	if mt, _, _ := strings.Cut(resp.header.Get("Content-Type"), ";"); strings.ToLower(strings.TrimSpace(mt)) != "application/json" {
		return nil, fmt.Errorf("%w: %s: Content-Type %q, not JSON", lantern.ErrUnexpectedResponse, what, lantern.Clip(resp.header.Get("Content-Type"), 80))
	}
	caps := map[string]int{"sealed": base64.StdEncoding.EncodedLen(lantern.GroupSealedLimit)}
	value, err := lantern.LoadJSON(resp.body, lantern.LoadOptions{Where: what, Caps: caps})
	if err != nil {
		return nil, err
	}
	schema, err := lantern.SchemaOf(value, what)
	if err != nil {
		return nil, err
	}
	if schema > lantern.Schema {
		return nil, &lantern.NewerSchemaError{What: what, Schema: schema}
	}
	out := &lantern.GroupExchange{}
	if err := out.UnmarshalJSON(resp.body); err != nil {
		return nil, err
	}
	if len(out.Devices) == 0 || !out.Devices[0].Current {
		return nil, fmt.Errorf("%w: %s: this device is not listed first", lantern.ErrUnexpectedResponse, what)
	}
	return out, nil
}

// GroupLeave erases what this device keeps in the group, as when its user turns the service off (L-28-38).
func (c *Client) GroupLeave(ctx context.Context, homebrew string) error {
	return c.groupDelete(ctx, homebrew, "/devices/current")
}

// GroupErase erases what every device of the account keeps in the group.
func (c *Client) GroupErase(ctx context.Context, homebrew string) error {
	return c.groupDelete(ctx, homebrew, "")
}

func (c *Client) groupDelete(ctx context.Context, homebrew, rest string) error {
	path, err := c.groupPath(ctx, homebrew)
	if err != nil {
		return err
	}
	return c.noContent(ctx, &call{method: http.MethodDelete, path: path + rest, what: "group"})
}
