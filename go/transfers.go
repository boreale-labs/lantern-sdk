// SPDX-License-Identifier: MIT

package lantern

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// What slows a download (SPEC.md § 5.10, § 6.7): the server, the network, the console's own work, or its storage. Test
// vectors: vectors/transfers.json.
//
// Pace is what a server says of itself with the bytes of a file: server.Options.Pace sends it, client.Options.OnPace
// hears it. Download is what an app measured of one download, SlowedBy its cause, and TransfersOf makes of several the
// section `transfers` of telemetry, which leaves only for a user who agreed to it.

const (
	// PaceHeader is the header a Pace is said in.
	PaceHeader = "Lantern-Pace"
	// paceLimit is the bytes above which it is read as absent, paceLongest the seconds within which a limit ends.
	paceLimit   = 256
	paceLongest = 604800
)

// The words of a Pace, which are causes of a slow download too: the server holds the bytes back; others download too;
// the file comes from a slower place.
const (
	PaceLimited = "limited"
	PaceBusy    = "busy"
	PaceCold    = "cold"
)

// The other causes: nothing said, so the network; the console's own work (decrypting, checking); writing.
const (
	SlowNetwork    = "network"
	SlowProcessing = "processing"
	SlowStorage    = "storage"
)

// Whose limit PaceLimited is.
const (
	PaceOnAccount = "account"
	PaceOnDevice  = "device"
)

// SlowCauses are the causes of a slow download, in the specification's order, TransferLinks and TransferStorages the
// links and the storages this library knows.
var (
	SlowCauses       = []string{SlowNetwork, PaceLimited, PaceBusy, PaceCold, SlowProcessing, SlowStorage}
	TransferLinks    = []string{"wifi", "wired"}
	TransferStorages = []string{"internal", "card"}
)

const (
	// TransferWeeks is the weeks a section `transfers` covers at most.
	TransferWeeks = 4
	// countedBytes and countedTime are what a download gave and lasted, at least, to count in one (L-5.10-60).
	countedBytes = 200_000_000
	countedTime  = time.Minute
)

// Pace is what a server says of the bytes it sends (SPEC.md § 6.7): Word is PaceLimited, PaceBusy or PaceCold. With
// PaceLimited alone, On says whose limit it is (PaceOnAccount, PaceOnDevice, "" for the server's) and EndsIn in how
// many seconds it ends, 0 when it does not say.
type Pace struct {
	Word   string
	On     string
	EndsIn int
}

// Header is the value of Lantern-Pace; an error for what the specification does not have.
func (p Pace) Header() (string, error) {
	known := p.Word == PaceLimited || (p.Word == PaceBusy || p.Word == PaceCold) && p.On == "" && p.EndsIn == 0
	if !known || p.On != "" && p.On != PaceOnAccount && p.On != PaceOnDevice || p.EndsIn < 0 || p.EndsIn > paceLongest {
		return "", fmt.Errorf("lantern: not a pace of SPEC.md § 6.7: %+v", p)
	}
	out := p.Word
	if p.On != "" {
		out += ";on=" + p.On
	}
	if p.EndsIn != 0 {
		out += ";for=" + strconv.Itoa(p.EndsIn)
	}
	return out, nil
}

// ToldToAnyone is the pace without whose limit it is: for a caller who has no account (L-6.7-3), and from a mirror or
// a peer, which know none (L-6.7-6).
func (p Pace) ToldToAnyone() Pace {
	p.On = ""
	return p
}

// An Item of RFC 9651, a token and its parameters.
const (
	sfKey       = `[a-z*][a-z0-9_.*-]*`
	sfToken     = `[A-Za-z*][A-Za-z0-9!#$%&'*+.^_` + "`" + `|~:/-]*`
	sfBare      = `(?:-?[0-9]{1,12}\.[0-9]{1,3}|-?[0-9]{1,15}|` + sfToken + `|"(?:[ !#-\[\]-~]|\\["\\])*"|:[A-Za-z0-9+/=]*:|\?[01]|@-?[0-9]{1,15}|%"(?:[ !#$&-~]|%[0-9a-f]{2})*")`
	sfParameter = `;[ ]*(` + sfKey + `)(?:=(` + sfBare + `))?`
)

var (
	sfItem       = regexp.MustCompile(`^[ ]*(` + sfToken + `)((?:` + sfParameter + `)*)[ ]*$`)
	sfParameters = regexp.MustCompile(sfParameter)
	paceSeconds  = regexp.MustCompile(`^[0-9]{1,15}$`)
)

// ReadPace is what a Lantern-Pace says; nil for an absent header (""), one that cannot be read, one too long, and a
// word this library does not know. A parameter it does not know, or not of its form, is left out (L-6.7-7).
func ReadPace(value string) *Pace {
	if len(value) > paceLimit {
		return nil
	}
	item := sfItem.FindStringSubmatch(value)
	if item == nil {
		return nil
	}
	switch item[1] {
	case PaceBusy, PaceCold:
		return &Pace{Word: item[1]}
	case PaceLimited:
	default:
		return nil
	}
	pace := &Pace{Word: PaceLimited}
	for _, m := range sfParameters.FindAllStringSubmatch(item[2], -1) { // of one given twice, the last holds
		switch m[1] {
		case "on":
			if pace.On = ""; m[2] == PaceOnAccount || m[2] == PaceOnDevice {
				pace.On = m[2]
			}
		case "for":
			pace.EndsIn = 0
			if paceSeconds.MatchString(m[2]) {
				if n, err := strconv.ParseInt(m[2], 10, 64); err == nil && n <= paceLongest {
					pace.EndsIn = int(n)
				}
			}
		}
	}
	return pace
}

// SlowCause is the cause that waiting for bytes counts as while a server says p: its word, SlowNetwork when it says
// nothing (nil).
func (p *Pace) SlowCause() string {
	if p == nil {
		return SlowNetwork
	}
	return p.Word
}

// Download is a download that ended, as its app measured it.
type Download struct {
	// Bytes is what this server and the mirrors it names gave: what a peer gave is not told (L-5.10-59).
	Bytes int64
	// Lasted is without the pauses, the console's sleep and the waits a server asked for (Retry-After).
	Lasted time.Duration
	// Spent is the time spent on each of SlowCauses (Spend).
	Spent map[string]time.Duration
	// Week is the week it ended, in the console's own time zone (WeekOf).
	Week string
	// Link and Storage are of TransferLinks and TransferStorages, "" when they are not known or changed on the way.
	Link, Storage string
	// Bars are the Wi-Fi's, 0 to 3, nil when they are not known.
	Bars *int64
}

// Spend counts time spent on one of SlowCauses.
func (d *Download) Spend(cause string, spent time.Duration) {
	if d.Spent == nil {
		d.Spent = map[string]time.Duration{}
	}
	d.Spent[cause] += spent
}

// Counts is whether it is long enough to say something (L-5.10-60).
func (d *Download) Counts() bool { return d.Bytes >= countedBytes && d.Lasted >= countedTime }

// SlowedBy is the one of SlowCauses that took 70 % of the time or more, "" when none did (L-5.10-62).
func (d *Download) SlowedBy() string {
	for _, cause := range SlowCauses {
		if d.Lasted > 0 && d.Spent[cause].Seconds()*10 >= d.Lasted.Seconds()*7 {
			return cause
		}
	}
	return ""
}

// twoDigits is a number to two significant digits, a half up (L-5.10-61).
func twoDigits(n int64) int64 {
	unit := int64(1)
	for n/unit >= 100 {
		unit *= 10
	}
	return (n + unit/2) / unit * unit
}

// median is the lower of the two in the middle, of a list that is not empty.
func median(values []int64) int64 {
	slices.Sort(values)
	return values[(len(values)-1)/2]
}

// TransfersOf is the section `transfers` of the week of today, in the console's own time zone, and of the three
// before: give it to TelemetryPlan.Document, which leaves it out unless the user agreed to it. An app may forget the
// downloads of earlier weeks, and those that do not count (Download.Counts).
func TransfersOf(downloads []Download, today time.Time) *TelemetryTransfers {
	var weeks []string
	for n := TransferWeeks - 1; n >= 0; n-- {
		weeks = append(weeks, WeekOf(today.AddDate(0, 0, -7*n)))
	}
	out := &TelemetryTransfers{FirstWeek: weeks[0], LastWeek: weeks[len(weeks)-1], Groups: []TelemetryTransferGroup{}}
	type pair struct{ link, storage string }
	var pairs []pair
	groups := map[pair][]Download{}
	for _, d := range downloads {
		if d.Counts() && slices.Contains(weeks, d.Week) {
			of := pair{d.Link, d.Storage}
			if groups[of] == nil {
				pairs = append(pairs, of)
			}
			groups[of] = append(groups[of], d)
		}
	}
	for _, of := range pairs {
		out.Groups = append(out.Groups, transferGroup(of.link, of.storage, groups[of]))
	}
	return out
}

func transferGroup(link, storage string, of []Download) TelemetryTransferGroup {
	group := TelemetryTransferGroup{Downloads: int64(len(of)), SlowedBy: map[string]int64{}}
	var bars, rates []int64
	for _, d := range of {
		if link == "wifi" && d.Bars != nil {
			bars = append(bars, *d.Bars)
		}
		rates = append(rates, max(1, int64(math.Floor(float64(d.Bytes)/d.Lasted.Seconds()))))
		if cause := d.SlowedBy(); cause != "" {
			group.SlowedBy[cause]++
		}
	}
	group.Rate = twoDigits(median(rates))
	if link != "" {
		group.Link = &link
	}
	if storage != "" {
		group.Storage = &storage
	}
	if len(bars) > 0 {
		n := median(bars)
		group.Bars = &n
	}
	return group
}
