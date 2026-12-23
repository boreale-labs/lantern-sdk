// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What FileSaves and FileAppBackups share: a folder whose index.json follows the rule of versioned formats.

// readFolderIndex reads the index at path: nil when there is none, and newer when its `schema` is above this package's,
// to be read as absent and never written over. An error for an index that is not one.
func readFolderIndex(path string) (doc map[string]json.RawMessage, newer bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, false, &lantern.DocumentError{Where: path, Reason: "not a JSON object"}
	}
	version := integer(doc["schema"])
	if version == nil {
		return nil, false, &lantern.DocumentError{Where: path, Reason: "an object with an integer schema expected"}
	}
	return doc, *version > lantern.Schema, nil
}

// integer is the JSON integer raw holds; nil for anything else, null included.
func integer(raw json.RawMessage) *int64 {
	var n *int64
	if json.Unmarshal(raw, &n) != nil {
		return nil
	}
	return n
}

// ofUser is whether an entry of an index is of the account.
func ofUser(entry map[string]json.RawMessage, user string) bool {
	var owner *string
	return json.Unmarshal(entry["user"], &owner) == nil && owner != nil && *owner == user
}

// newerIndex is the answer to a write in a folder whose index is of a newer schema; what is what it keeps.
func newerIndex(what string) *Problem {
	p := NewProblem(503, "unavailable", "The index of "+what+" is of a newer schema than this server: it keeps none now.")
	p.Header = http.Header{"Retry-After": {"3600"}}
	return p
}
