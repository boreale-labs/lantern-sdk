// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"net/http"
	"time"
)

// GetForTest is a GET below <base>/v1, for the tests of the pipeline before the calls exist.
func (c *Client) GetForTest(ctx context.Context, path string) (int, error) {
	resp, err := c.send(ctx, &call{method: http.MethodGet, path: path, what: "test"}, 1<<20)
	if resp != nil {
		return resp.status, err
	}
	return 0, err
}

// HurryForTest makes what Annex B.19 advises to a client that reads from mirrors small enough for a small file.
func (c *Client) HurryForTest(rng, measure, measureFrom int64, silence time.Duration) {
	c.pace.rng, c.pace.measure, c.pace.measureFrom, c.pace.silence = rng, measure, measureFrom, silence
}

// SetClockForTest replaces the clock of what is learnt.
func (m *MirrorMemory) SetClockForTest(now func() time.Time) { m.now = now }

// ShiftClockForTest puts the client's clock forward.
func (c *Client) ShiftClockForTest(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clockOffset += by
}
