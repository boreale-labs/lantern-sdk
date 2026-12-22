// SPDX-License-Identifier: MIT

package lantern

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// The console a package is made for, where a platform has several (SPEC.md § 6.1 `consoles`, § 8.2
// `console_packages`, Annex A.1: `switch1` and `switch2`). Test vectors: vectors/consoles.json.
//
// A client that knows its own console asks before it downloads, and again once it holds the file, which has the
// last word (L-6.1-14, L-6.1-15):
//
//	p := lantern.PickForConsole(entry, "switch2")
//	if lantern.ConsoleCheck(p.Consoles, "switch2", "") == lantern.ConsoleOther {
//		// say so, then refuse or let the user choose
//	}
//	// … once the file is there, head being its first ProgramHead bytes:
//	if lantern.ConsoleCheck(p.Consoles, "switch2", lantern.ProgramConsole(head)) == lantern.ConsoleOther {
//		// say so before it installs
//	}
//
// A package that names no console is one whose console is not known: nothing is said, and it installs as before
// (L-6.1-12). A name this library does not know is another console's (L-6.1-13).

// ConsolePattern is the form of a console's name (SPEC.md § 6.1).
var ConsolePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ProgramHead is how much of a program ProgramConsole needs: all of it is in its first 4 KiB (Annex A.1).
const ProgramHead = 4096

// ConsoleVerdict is what ConsoleCheck says.
type ConsoleVerdict string

// The verdicts of ConsoleCheck.
const (
	ConsoleUnsaid ConsoleVerdict = "unsaid" // nothing to say
	ConsoleListed ConsoleVerdict = "listed" // made for this console
	ConsoleOther  ConsoleVerdict = "other"  // made for another one: say so, then refuse it or leave the choice to the user
)

// ProgramConsole is the console a Switch program (.nro, .ovl) states, from its first ProgramHead bytes: "switch1",
// "switch2", or "" when it states none, as most programs of the first Switch do (Annex A.1): never read "" as
// "switch1".
func ProgramConsole(head []byte) string {
	head = head[:min(len(head), ProgramHead)]
	if len(head) < 0x80 || string(head[0x10:0x14]) != "NRO0" {
		return ""
	}
	mod := int64(binary.LittleEndian.Uint32(head[4:]))
	if mod+4 > int64(len(head)) || string(head[mod:mod+4]) != "MOD0" {
		return ""
	}
	for at := mod + 0x1C; at < mod+0x1C+8*12 && at+12 <= int64(len(head)); at += 12 {
		record := head[at : at+12]
		if string(record[:4]) == "OUN0" {
			switch binary.LittleEndian.Uint32(record[4:]) {
			case 1:
				return "switch1"
			case 2:
				return "switch2"
			}
			return ""
		}
		if string(record[:3]) != "LNY" {
			return ""
		}
	}
	return ""
}

// ArchiveConsole is the console every program of a zip archive states; "" when it holds none, when one states
// nothing, or when they differ (L-8.2-10). It fails when data is not a zip archive.
func ArchiveConsole(data []byte) (string, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("lantern: not a zip archive: %w", err)
	}
	found, first := "", true
	for _, f := range z.File {
		name := strings.ToLower(f.Name)
		if f.FileInfo().IsDir() || !strings.HasSuffix(name, ".nro") && !strings.HasSuffix(name, ".ovl") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return "", err
		}
		head, err := io.ReadAll(io.LimitReader(r, ProgramHead))
		_ = r.Close()
		if err != nil {
			return "", err
		}
		stated := ProgramConsole(head)
		if stated == "" || !first && stated != found {
			return "", nil
		}
		found, first = stated, false
	}
	return found, nil
}

// PackageConsoles is what a server gives as a homebrew package's `consoles`: what its file states, and nothing else
// (L-6.1-10); nil on a platform whose profile names no consoles (L-6.1-11).
func PackageConsoles(platform, format string, data []byte) ([]string, error) {
	prof := ProfileOf(platform)
	if prof == nil || len(prof.Consoles) == 0 {
		return nil, nil
	}
	stated := ""
	switch format {
	case "nro", "ovl":
		stated = ProgramConsole(data)
	case "zip":
		var err error
		if stated, err = ArchiveConsole(data); err != nil {
			return nil, err
		}
	}
	if !slices.Contains(prof.Consoles, stated) {
		return nil, nil
	}
	return []string{stated}, nil
}

// ConsolesOf is the consoles a package gives, or nil when it gives none that a client can read (absent, empty, too
// many, or a name not of its form): not known, never the platform's first console (L-6.1-12).
func ConsolesOf(consoles []string) []string {
	if len(consoles) == 0 || len(consoles) > MaxConsoles {
		return nil
	}
	for _, c := range consoles {
		if !ConsolePattern.MatchString(c) {
			return nil
		}
	}
	return consoles
}

// CheckConsoles is why an app or a package of the platform must not give consoles: only where its profile names
// several, and only those, each once (L-6.1-11); nil when it may.
func CheckConsoles(platform string, consoles []string) error {
	var known []string
	if prof := ProfileOf(platform); prof != nil {
		known = prof.Consoles
	}
	for i, c := range consoles {
		if !slices.Contains(known, c) || slices.Contains(consoles[:i], c) {
			return fmt.Errorf("lantern: consoles: %q on %s, whose consoles are %q", Clip(c, 40), Clip(platform, 40), known)
		}
	}
	return nil
}

// ConsoleCheck is what a client on the console mine says of an app or a homebrew's package that gives consoles
// (its Consoles field). mine "": it cannot tell its own console, and says nothing. stated is what the file it
// received states (ProgramConsole), which holds over the field (L-6.1-15); "" before the download, or when the file
// states nothing.
func ConsoleCheck(consoles []string, mine, stated string) ConsoleVerdict {
	named := ConsolesOf(consoles)
	if stated != "" {
		named = []string{stated}
	}
	switch {
	case mine == "" || named == nil:
		return ConsoleUnsaid
	case slices.Contains(named, mine):
		return ConsoleListed
	}
	return ConsoleOther
}

// PickForConsole is the package of a homebrew that a client on the console mine takes (L-8.2-13): of `package` and
// `console_packages`, the one that lists it, else `package`, which ConsoleCheck then speaks of.
func PickForConsole(entry *Homebrew, mine string) Package {
	if mine != "" {
		for _, p := range slices.Concat([]Package{entry.Package}, entry.ConsolePackages) {
			if slices.Contains(ConsolesOf(p.Consoles), mine) {
				return p
			}
		}
	}
	return entry.Package
}

// PreferVariant is the variant a client installs by default among apps that share an app_id and a version_code
// (Annex B.15): on the device's console ("switch2"; "" when the client cannot tell), one whose consoles list it,
// then one without consoles, then the others (which ConsoleCheck warns of); among those, the fewest `requires`, then
// the smallest `size`, then the smaller `id`, so that two clients agree. ok is false when there is none.
func PreferVariant(variants []App, console string) (app App, ok bool) {
	if len(variants) == 0 {
		return App{}, false
	}
	order := map[ConsoleVerdict]int{ConsoleListed: 0, ConsoleUnsaid: 1, ConsoleOther: 2}
	return slices.MinFunc(variants, func(a, b App) int {
		return cmp.Or(
			cmp.Compare(order[ConsoleCheck(a.Consoles, console, "")], order[ConsoleCheck(b.Consoles, console, "")]),
			cmp.Compare(len(a.Requires), len(b.Requires)),
			cmp.Compare(a.Size, b.Size),
			cmp.Compare(a.ID, b.ID),
		)
	}), true
}
