// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"fmt"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// SystemDecider is told, before a download, that the device's system is below the app's
// min_system (SPEC.md § 6.1, L-6.1-8): say check.Says to the user, and return false to stop.
type SystemDecider func(ctx context.Context, check lantern.SystemCheck, app *lantern.App) bool

// checkSystem says it when the device's system (Options.System) is below the app's min_system, and
// refuses only when the version is exact and nothing said to go on, or the user stopped it (L-6.1-9).
// It runs before anything is downloaded.
func (c *Client) checkSystem(ctx context.Context, app *lantern.App) error {
	check := lantern.CheckMinSystem(app.MinSystem, c.system)
	if check.Decision == lantern.SystemOK {
		return nil
	}
	if c.systemDecide != nil {
		if !c.systemDecide(ctx, check, app) {
			return fmt.Errorf("%w: %s", lantern.ErrSystemTooOld, check.Says)
		}
		return nil
	}
	if check.Decision == lantern.SystemRefusable {
		return fmt.Errorf("%w: %s", lantern.ErrSystemTooOld, check.Says)
	}
	return nil
}
