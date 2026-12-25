// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/x509"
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

// SleepForTest replaces how the client lets time pass in a wait.
func (c *Client) SleepForTest(sleep func(context.Context, time.Duration) error) { c.sleep = sleep }

// RealSleepForTest is the one it uses.
var RealSleepForTest = sleep

// SetClockForTest replaces the clock of what is learnt.
func (m *MirrorMemory) SetClockForTest(now func() time.Time) { m.now = now }

// ShiftClockForTest puts the client's clock forward.
func (c *Client) ShiftClockForTest(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clockOffset += by
}

// ClockOfLineForTest replaces the clock that times the line for the server's files.
func (c *Client) ClockOfLineForTest(now func() time.Time) { c.line.clock = now }

// ClockOfMaintenanceForTest replaces the clock that times a maintenance of the server.
func (c *Client) ClockOfMaintenanceForTest(now func() time.Time) { c.waiting.clock = now }

// SlowestForTest replaces the bytes per second under which a source is slow.
func (c *Client) SlowestForTest(rate float64) { c.pace.slowest = rate }

// TrustForTest has the CA store of mirrors be roots.
func (c *Client) TrustForTest(roots *x509.CertPool) {
	c.mirror.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
}
