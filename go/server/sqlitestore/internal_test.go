// SPDX-License-Identifier: MIT

package sqlitestore

import (
	"path/filepath"
	"testing"
)

// A revocation is on the disk before the call returns, so each commit of the accounts reaches it.
func TestWhatEachConnectionIsSetTo(t *testing.T) {
	accounts, err := OpenAccounts(filepath.Join(t.TempDir(), "accounts"))
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	telemetry, err := OpenTelemetry(filepath.Join(t.TempDir(), "telemetry"))
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.Close()
	for _, c := range []struct {
		file   *file
		pragma string
		want   int
	}{
		{accounts.file, "synchronous", 2}, {telemetry.file, "synchronous", 1}, {telemetry.file, "secure_delete", 1},
		{accounts.file, "foreign_keys", 1}, {accounts.file, "busy_timeout", 5000},
	} {
		var got int
		if err := c.file.db.QueryRow("PRAGMA " + c.pragma).Scan(&got); err != nil || got != c.want {
			t.Errorf("%s: %d, not %d (%v)", c.pragma, got, c.want, err)
		}
	}
}
