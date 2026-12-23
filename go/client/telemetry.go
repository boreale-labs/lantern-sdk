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

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Telemetry (SPEC.md § 5.10): what this console says of itself, once its user agreed; lantern.PlanTelemetry says what to
// ask them first. All of it is under the scope account.

// telemetryPath is the address of a console and an app, or of a choice of theirs when it is not empty.
func telemetryPath(console, homebrew, choice string) (string, error) {
	switch {
	case !lantern.ConsoleIDPattern.MatchString(console):
		return "", errors.New("lantern: a console's id is 22 to 64 letters, digits, '_' and '-': see lantern.NewConsoleID")
	case !lantern.IsHomebrewID(homebrew):
		return "", fmt.Errorf("lantern: %q is not a homebrew's id", lantern.Clip(homebrew, 40))
	}
	path := "/telemetry/" + url.PathEscape(console) + "/" + url.PathEscape(homebrew)
	if choice == "" {
		return path, nil
	}
	if !slices.Contains(lantern.TelemetryUses, choice) && !slices.Contains(lantern.TelemetrySections, choice) {
		return "", fmt.Errorf("lantern: %q is neither a use nor a section of telemetry", lantern.Clip(choice, 40))
	}
	return path + "/" + choice, nil
}

// Telemetry is what the server keeps of the account's consoles, without the documents, the last received first.
func (c *Client) Telemetry(ctx context.Context) iter.Seq2[*lantern.TelemetryEntry, error] {
	return adminList(c, ctx, "telemetry", "/telemetry", nil, func(p *lantern.TelemetryEntries) ([]lantern.TelemetryEntry, *string) { return p.Items, p.Next })
}

// TelemetryPage is one page of Telemetry: pageSize 0 is the server's, cursor "" the first page.
func (c *Client) TelemetryPage(ctx context.Context, pageSize int, cursor string) (*lantern.TelemetryEntries, error) {
	return onePage[lantern.TelemetryEntries](c, ctx, "telemetry", "/telemetry", nil, pageSize, cursor)
}

// TelemetryEntry is what the server keeps of a console for an app, its document in Telemetry. The error is of the kind
// lantern.ErrNotFound when there is none.
func (c *Client) TelemetryEntry(ctx context.Context, console, homebrew string) (*lantern.TelemetryEntry, error) {
	path, err := telemetryPath(console, homebrew, "")
	if err != nil {
		return nil, err
	}
	return getJSON[lantern.TelemetryEntry](c, ctx, "telemetry", path, nil)
}

// PlanTelemetry is what to ask the user and what may be sent, by what this server announces (its handshake is read when
// it was not) and by the agreement the app kept: its zero value before the first.
func (c *Client) PlanTelemetry(ctx context.Context, agreed lantern.TelemetryAgreement) (lantern.TelemetryPlan, error) {
	hello := c.Hello()
	if hello == nil {
		var err error
		if hello, err = c.Handshake(ctx); err != nil {
			return lantern.TelemetryPlan{Agreed: agreed}, err
		}
	}
	return lantern.PlanTelemetryOf(hello, agreed), nil
}

// SendTelemetry sends a document that TelemetryPlan.Document made, in place of the last one: once a day at most, unless
// its user changed a choice (L-5.10-24). platform is the client's when "". Nothing leaves when the server does not
// announce telemetry, for more than agreed holds, nor above `limits.telemetry_size`.
//
// Keep agreed.Taking(entry): what its user stopped elsewhere is their choice here too. An error of the kind
// lantern.ErrGone says that they stopped it all: keep agreed.Ended(), and do not ask again (L-5.10-32).
func (c *Client) SendTelemetry(ctx context.Context, console, homebrew string, document *lantern.Telemetry, agreed lantern.TelemetryAgreement, platform string) (*lantern.TelemetryEntry, error) {
	path, err := telemetryPath(console, homebrew, "")
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	switch {
	case platform == "" && c.platform == "":
		return nil, errors.New("lantern: telemetry needs a platform")
	case platform != "" && !lantern.IsPlatform(platform):
		return nil, fmt.Errorf("lantern: %q is not a platform", lantern.Clip(platform, 40))
	case platform != "":
		query.Set("platform", platform)
	}
	if document == nil {
		return nil, errors.New("lantern: no telemetry to send")
	}
	plan, err := c.PlanTelemetry(ctx, agreed)
	if err != nil {
		return nil, err
	}
	checked, err := plan.Check(document)
	if err != nil {
		return nil, err
	}
	body, err := checked.MarshalJSON()
	if err != nil {
		return nil, err
	}
	if h := c.Hello(); h.Limits != nil && h.Limits.TelemetrySize != nil && int64(len(body)) > *h.Limits.TelemetrySize {
		return nil, fmt.Errorf("lantern: a telemetry document is %d bytes at most on this server, not %d", *h.Limits.TelemetrySize, len(body))
	}
	resp, err := c.send(ctx, &call{method: http.MethodPut, path: path, query: query, raw: body,
		headers: http.Header{"Content-Type": {"application/json"}}, what: "telemetry"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "telemetry", http.StatusOK, http.StatusCreated); err != nil {
		return nil, err
	}
	return read[lantern.TelemetryEntry](c, "telemetry", resp)
}

// StopTelemetry stops a use or a section of a console for an app (choice), or all of it when choice is "", and erases
// what the server kept of it. The error is of the kind lantern.ErrNotFound for a choice of an entry that is not there.
// Send nothing before it was said to the server (L-5.10-12), and keep the agreement without it
// (lantern.TelemetryAgreement.Without, Ended).
func (c *Client) StopTelemetry(ctx context.Context, console, homebrew, choice string) error {
	path, err := telemetryPath(console, homebrew, choice)
	if err != nil {
		return err
	}
	return c.noContent(ctx, &call{method: http.MethodDelete, path: path, what: "telemetry"})
}

// StopAllTelemetry is StopTelemetry for every console and app of the account.
func (c *Client) StopAllTelemetry(ctx context.Context) error {
	return c.noContent(ctx, &call{method: http.MethodDelete, path: "/telemetry", what: "telemetry"})
}
