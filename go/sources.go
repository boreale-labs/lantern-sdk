// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"slices"
	"strings"
)

// The sources of a grant: mirrors that ask for one (SPEC.md § 19.7). A server names them in the answer to a grant, in
// the order to try them, for this caller at this moment. What a client decides about them is here, without any I/O:
// which it may try, over which connection it sends the grant, what it does of an answer, and which it takes when it
// measures several. A source is trusted for nothing: the size, the SHA-256 and the chunk index are the server's, and
// the server is always the last source. client.DownloadVia does all of it; server.Options.Sources names them.

// SourcesLimit is the sources of a grant at most (SPEC.md § 13), SourcesMeasured those a client measures at most
// (§ 19.7, L-19.7-20).
const (
	SourcesLimit    = MirrorsLimit
	SourcesMeasured = 3
)

// How busy a mirror is, as its server says it (GrantSource.Load).
const (
	LoadLow    = "low"
	LoadMedium = "medium"
	LoadHigh   = "high"
)

// GrantSources are the sources of a grant that a client may try, in their order (SPEC.md § 19.7, L-19.7-5). Read from
// JSON, one that cannot be used is skipped and the others kept: its address is not of a mirror's form (§ 19.2), or its
// `spki` is there and is not 64 digits of lower-case hex, or comes with plain HTTP. It is never read as one without
// `spki`. A `load` this library does not know is dropped, and its source kept.
type GrantSources []GrantSource

// UnmarshalJSON reads the list, source by source; anything but a list is none.
func (l *GrantSources) UnmarshalJSON(data []byte) error {
	*l = nil
	var items []json.RawMessage
	if json.Unmarshal(data, &items) != nil {
		return nil
	}
	for _, raw := range items[:min(len(items), SourcesLimit)] {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			continue
		}
		if load, ok := fields["load"]; ok && !knownLoad(load) {
			delete(fields, "load")
		}
		if spki, ok := fields["spki"]; ok && string(spki) == "null" {
			continue // not a fingerprint, and not a source without one
		}
		var s GrantSource
		if clean, err := json.Marshal(fields); err != nil || s.UnmarshalJSON(clean) != nil || !SourceUsable(s) {
			continue
		}
		*l = append(*l, s)
	}
	return nil
}

func knownLoad(raw json.RawMessage) bool {
	var load string
	return json.Unmarshal(raw, &load) == nil && slices.Contains([]string{LoadLow, LoadMedium, LoadHigh}, load)
}

// SourceUsable is whether a client may try a source (SPEC.md § 19.7, L-19.7-5), and a server name it (L-19.7-1): an
// address of a mirror's form and, when it has an SPKI, 64 digits of lower-case hex with an https address.
func SourceUsable(s GrantSource) bool {
	if !MirrorAllowed(s.URL) {
		return false
	}
	return s.SPKI == nil || SHA256Pattern.MatchString(*s.SPKI) && overHTTPS(s.URL)
}

func overHTTPS(address string) bool {
	return len(address) >= 6 && strings.EqualFold(address[:6], "https:")
}

// SourceTrusted is whether the grant may go to a source over this connection (SPEC.md § 19.7, L-19.7-6): presented is
// the fingerprint of the certificate it shows ("" over plain HTTP), vouched whether the CA store accepts it for that
// name. An SPKI stands in for the CA store; without one the store alone decides, and nobody is asked (L-19.7-18).
func SourceTrusted(s GrantSource, presented string, vouched bool) bool {
	switch {
	case !overHTTPS(s.URL):
		return true
	case s.SPKI != nil:
		return CheckPin(presented, *s.SPKI)
	}
	return vouched
}

// SourceStep is what a client does after a source's answer.
type SourceStep string

// The steps after a source's answer (SPEC.md § 19.7).
const (
	SourceKeep     SourceStep = "keep"  // keep the bytes
	SourceDrop     SourceStep = "drop"  // drop them, and the source (L-19.7-9)
	SourceNewGrant SourceStep = "grant" // ask the server once for another grant: this one may have expired
	SourceNext     SourceStep = "next"  // go on with the next source, the server last (L-19.7-11)
)

// AfterSource is what a client does of a source's answer: status is 0 when it did not answer or stopped, intact
// whether the chunk or the file matched its SHA-256.
func AfterSource(status int, intact bool) SourceStep {
	switch {
	case (status == 200 || status == 206) && intact:
		return SourceKeep
	case status == 200 || status == 206:
		return SourceDrop
	case status == 403:
		return SourceNewGrant
	}
	return SourceNext
}

// ChooseSource is the place of the source that a client which measures reads from (SPEC.md § 19.7, L-19.7-21): rates
// are the bytes per second of the first ones (three at most), below 0 for one that failed, loads what the server says
// of each, "" for nothing. It is the first that answers, unless others are at least twice as fast and not under a high
// load: then the fastest of them. -1 when all failed.
func ChooseSource(loads []string, rates []float64) int {
	rates = rates[:min(len(rates), SourcesMeasured)]
	first := slices.IndexFunc(rates, func(rate float64) bool { return rate >= 0 })
	if first < 0 {
		return -1
	}
	best := first
	for i, rate := range rates {
		if i <= first || rate < 2*rates[first] || i < len(loads) && loads[i] == LoadHigh {
			continue
		}
		if best == first || rate > rates[best] {
			best = i
		}
	}
	return best
}
