// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// One's own account (SPEC.md § 5.8): who it is, its devices, what they did, and signing this one out.

// checkLine is why text is not a line for people: not blank, 512 bytes at most, without control characters.
func checkLine(what, text string) error {
	if strings.TrimSpace(text) == "" || strings.Contains(text, "\n") || lantern.Printable(text, lantern.MaxName) != text {
		return fmt.Errorf("lantern: %s is 1 to %d bytes of text, on one line, without control characters", what, lantern.MaxName)
	}
	return nil
}

func checkApp(app *lantern.ClientApp) error {
	if app == nil {
		return nil
	}
	return errors.Join(checkLine("the app's name", app.Name), checkLine("the app's version", app.Version))
}

// onePage reads a page of a list: pageSize 0 is the server's, cursor "" the first.
func onePage[T any, P interface {
	*T
	UnmarshalJSON([]byte) error
}](c *Client, ctx context.Context, what, path string, q url.Values, pageSize int, cursor string) (*T, error) {
	if pageSize < 0 {
		return nil, fmt.Errorf("lantern: a page size is a positive integer, not %d", pageSize)
	}
	query := url.Values{}
	for k, v := range q {
		query[k] = v
	}
	if pageSize > 0 {
		query.Set("page_size", strconv.Itoa(pageSize))
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	return getJSON[T, P](c, ctx, what, path, query)
}

// Account is the account this device is of, and the device itself: for any active token, with the counts and the
// scopes its own scopes let it read (L-5.8-2).
func (c *Client) Account(ctx context.Context) (*lantern.AccountDetails, error) {
	return getJSON[lantern.AccountDetails](c, ctx, "account", "/account", nil)
}

// AccountDevices are the account's devices, the last paired first; Current is true on this one alone (scope account).
func (c *Client) AccountDevices(ctx context.Context) iter.Seq2[*lantern.AccountDevice, error] {
	return adminList(c, ctx, "devices", "/account/devices", nil, func(p *lantern.AccountDevices) ([]lantern.AccountDevice, *string) { return p.Items, p.Next })
}

// AccountDevicesPage is one page of AccountDevices: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) AccountDevicesPage(ctx context.Context, pageSize int, cursor string) (*lantern.AccountDevices, error) {
	return onePage[lantern.AccountDevices](c, ctx, "devices", "/account/devices", nil, pageSize, cursor)
}

// UpdateCurrentDevice renames this device ("" leaves its name), says which app it runs now (nil leaves it), or both.
// Its token stays (L-5.8-5).
func (c *Client) UpdateCurrentDevice(ctx context.Context, device string, app *lantern.ClientApp) (*lantern.AccountDevice, error) {
	if device == "" && app == nil {
		return nil, errors.New("lantern: give the device's new name, the app, or both")
	}
	doc := &lantern.AccountDeviceUpdate{Schema: lantern.Schema, App: app}
	if device != "" {
		if err := checkLine("device", device); err != nil {
			return nil, err
		}
		doc.Device = &device
	}
	if err := checkApp(app); err != nil {
		return nil, err
	}
	resp, err := c.send(ctx, &call{method: http.MethodPatch, path: "/account/devices/current", body: doc, what: "device"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "device", http.StatusOK); err != nil {
		return nil, err
	}
	return read[lantern.AccountDevice](c, "device", resp)
}

// SignOut signs this device out: it asks the server to revoke its token, then forgets the token and the key here,
// whatever the answer and even without one (L-5.8-8). Whatever `features.account` says, the server is asked. True
// when no access is left on the server; false when it may still exist: tell the user, and where to remove it
// (L-5.8-9). Forget the ServerRecord too (ServerStore.Forget): the store is the app's own, and keeps the device key
// alone for the next pairing with this server.
func (c *Client) SignOut(ctx context.Context) bool {
	defer c.SetToken("", nil)
	var err error
	if _, held := c.waiting.holds("account"); held { // the user asks: the server is looked at again before it is given up
		_, err = c.Handshake(ctx)
	}
	if err == nil {
		err = c.noContent(ctx, &call{method: http.MethodDelete, path: "/account/devices/current", what: "sign-out"})
	}
	// A 401 says that the token was dead already; one about the signature (a wrong clock) says nothing of it.
	return err == nil || errors.Is(err, lantern.ErrUnauthorized) && !errors.Is(err, lantern.ErrSignatureRefused)
}

// activityKinds are the kinds of activity this version knows (SPEC.md § 5.8).
var activityKinds = []string{"download", "save", "request", "signed_in", "signed_out"}

// AccountActivity is what the account's devices did, the newest first, for `limits.activity_days` days (scope
// account), without the items of a kind this version does not know (L-5.8-10).
func (c *Client) AccountActivity(ctx context.Context) iter.Seq2[*lantern.ActivityItem, error] {
	all := adminList(c, ctx, "activity", "/account/activity", nil, func(p *lantern.AccountActivity) ([]lantern.ActivityItem, *string) { return p.Items, p.Next })
	return func(yield func(*lantern.ActivityItem, error) bool) {
		for item, err := range all {
			if err == nil && !slices.Contains(activityKinds, item.Kind) {
				continue
			}
			if !yield(item, err) {
				return
			}
		}
	}
}

// AccountActivityPage is one page of the activity as the server gives it: skip an item whose Kind is not known
// (L-5.8-10), as AccountActivity does. pageSize 0 is the server's, cursor "" the first page.
func (c *Client) AccountActivityPage(ctx context.Context, pageSize int, cursor string) (*lantern.AccountActivity, error) {
	return onePage[lantern.AccountActivity](c, ctx, "activity", "/account/activity", nil, pageSize, cursor)
}

// EraseActivity erases the account's activity, of every device, at once.
func (c *Client) EraseActivity(ctx context.Context) error {
	return c.noContent(ctx, &call{method: http.MethodDelete, path: "/account/activity", what: "activity"})
}
