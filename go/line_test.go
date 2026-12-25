// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The vectors of the line for files (spec/vectors/queue.json), read as a client does. L-25.5-2, L-25.5-5
func TestQueueVectors(t *testing.T) {
	var vectors struct {
		Cases []map[string]json.RawMessage `json:"cases"`
		Ask   []struct {
			Name   string          `json:"name"`
			Queue  json.RawMessage `json:"queue"`
			Waited float64         `json:"waited"`
			Told   bool            `json:"told"`
			May    bool            `json:"may"`
		} `json:"ask"`
	}
	testutil.Vectors(t, "queue", &vectors)
	// a problem's `queue` is read by the library's own reader, which leaves out what it cannot read
	problem := func(raw json.RawMessage) []byte {
		doc := map[string]any{"schema": 1, "type": "about:blank", "title": "Waiting", "status": 503, "code": "queued"}
		if string(raw) != "null" {
			doc["queue"] = raw
		}
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	read := func(raw json.RawMessage) *QueuePlace {
		doc, err := Parse[Problem](problem(raw))
		if err != nil {
			t.Fatal(err)
		}
		return ReadPlace(doc.Queue)
	}
	if len(vectors.Cases) == 0 || len(vectors.Ask) == 0 {
		t.Fatal("no vector")
	}
	for _, c := range vectors.Cases {
		var reads *QueuePlace
		if err := json.Unmarshal(c["reads"], &reads); err != nil {
			t.Fatal(err)
		}
		got := (*QueuePlace)(nil)
		if after, ok := c["retry_after"]; ok { // through a 503's own answer
			headers := map[string]string{}
			var text any
			if _ = json.Unmarshal(after, &text); text != nil {
				headers["Retry-After"] = string(after)
				if s, ok := text.(string); ok {
					headers["Retry-After"] = s
				}
			}
			err := NewProblemError(http.StatusServiceUnavailable, problem(c["queue"]), headers)
			if !errors.Is(err, ErrQueued) || errors.Is(err, ErrServer) || err.RetryAfter != int(*err.Queue.Retry) {
				t.Errorf("%s: %+v", c["name"], err)
			}
			got = err.Queue
		} else {
			got = read(c["queue"])
		}
		if !reflect.DeepEqual(got, reads) {
			a, _ := json.Marshal(got)
			t.Errorf("%s: %s, not %s", c["name"], a, c["reads"])
		}
	}
	for _, c := range vectors.Ask {
		if got := read(c.Queue).MayTake(time.Duration(c.Waited*float64(time.Second)), c.Told); got != c.May {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
}

// Who says that it can wait.
func TestCanWait(t *testing.T) {
	for _, yes := range []string{"?1", " ?1 ", "?1;late"} {
		if !CanWait(yes) {
			t.Error(yes)
		}
	}
	for _, no := range []string{"?0", "1", "?11", ""} {
		if CanWait(no) {
			t.Error(no)
		}
	}
}
