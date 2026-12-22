// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"net/http"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// ServerIcon is the server's icon (SPEC.md § 4.2, `about.icon`), checked before anything decodes it: its size, its
// SHA-256, a PNG or a JPEG that is not animated and is as said (L-4.2-13, L-4.2-15). Nil when the server has none, or
// one that fails: show something of your own, and no error. It is asked for without a token. It proves nothing of who
// the server is: never show it as a sign of trust. The error is the handshake's, when it was not read yet.
func (c *Client) ServerIcon(ctx context.Context) ([]byte, error) {
	hello := c.Hello()
	if hello == nil {
		var err error
		if hello, err = c.Handshake(ctx); err != nil {
			return nil, err
		}
	}
	if hello.About == nil || hello.About.Icon == nil {
		return nil, nil
	}
	icon := *hello.About.Icon
	if icon.Size <= 0 || icon.Size > lantern.MaxIcon {
		return nil, nil
	}
	address, err := c.onOrigin(icon.URL, "icon")
	if err != nil {
		return nil, nil //nolint:nilerr // an icon that fails is no icon
	}
	resp, err := c.send(ctx, &call{method: http.MethodGet, rawURL: address, anonymous: true, what: "icon",
		headers: http.Header{"Accept": {icon.Type}}}, icon.Size)
	if err != nil || resp.status != http.StatusOK || lantern.IconProblem(icon, resp.body) != "" {
		return nil, nil //nolint:nilerr // an icon that fails is no icon
	}
	return resp.body, nil
}
