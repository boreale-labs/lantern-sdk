// SPDX-License-Identifier: MIT

package lantern

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// NupPart is the most bytes a file holds on FAT32: 4 GiB - 1 (SPEC.md Annex A.1, L-A.1-4).
const NupPart int64 = 4294967295

// nupForbidden is what a file system forbids in a name (L-A.1-2): / \ : " * ? < > | and control characters.
var nupForbidden = regexp.MustCompile(`[/\\:"*?<>|\x00-\x1f\x7f]`)

// NupFile is a file a client writes for a nup: its path on the card and its size.
type NupFile struct {
	Path string
	Size int64
}

// fileName is title as a file name of budget bytes at most (L-A.1-2): "game" when nothing is left.
func fileName(title string, budget int) string {
	name := []rune(strings.Trim(nupForbidden.ReplaceAllString(title, ""), " ."))
	for len(name) > 0 && len(string(name)) > budget {
		name = name[:len(name)-1]
	}
	if clean := strings.TrimRight(string(name), " ."); clean != "" {
		return clean
	}
	return "game"
}

// placed is base, or on FAT32 a file over NupPart bytes in parts: base.001, .002…, or base/00, 01… (asFolder).
func placed(base string, size int64, split, asFolder bool) []NupFile {
	if !split {
		return []NupFile{{base, size}}
	}
	var parts []NupFile
	for left, n := size, 0; left > 0; left, n = left-NupPart, n+1 {
		path := fmt.Sprintf("%s.%03d", base, n+1)
		if asFolder {
			path = fmt.Sprintf("%s/%02d", base, n)
		}
		parts = append(parts, NupFile{path, min(left, NupPart)})
	}
	return parts
}

// NupFiles says where a client writes a nup and in which parts (SPEC.md Annex A.1): one file
// /Games/<name> [<app_id>][v<version_code>].nup, or on FAT32 (fat32) a file over NupPart bytes in parts of at
// most that many bytes, ….nup.001, ….nup.002 and so on, in order (L-A.1-2, L-A.1-4). <name> is title without
// the characters the file systems forbid, the spaces and dots at its ends trimmed, and cut so that every name
// stays under 255 bytes ("game" when nothing is left). The file is written as <path>.part first and renamed
// once its SHA-256 is checked (L-A.1-3, not in this list). NupFolderFiles gives the other form of the parts.
func NupFiles(title, appID string, versionCode, size int64, fat32 bool) []NupFile {
	return nupFiles(title, appID, versionCode, size, fat32, false)
}

// NupFolderFiles is NupFiles for a launcher that reads no .001: the parts are ….nup/00, 01 and so on, in a
// folder of that name (L-A.1-4), which keeps .part until the whole is checked.
func NupFolderFiles(title, appID string, versionCode, size int64, fat32 bool) []NupFile {
	return nupFiles(title, appID, versionCode, size, fat32, true)
}

func nupFiles(title, appID string, versionCode, size int64, fat32, asFolder bool) []NupFile {
	suffix := fmt.Sprintf(" [%s][v%d].nup", appID, versionCode)
	split := fat32 && size > NupPart
	budget := 255 - len(suffix)
	if split && asFolder {
		budget -= len(".part")
	} else if split {
		budget -= len(".001")
	}
	return placed("/Games/"+fileName(title, budget)+suffix, size, split, asFolder)
}

// LauncherPlaceable reports whether a client may place app in a launcher's folder instead of installing it
// (SPEC.md Annex A.1, L-A.1-7): only where it cannot install (canInstall false), an nsp, nsz, xci or xcz of
// the first Switch with no requires.
func LauncherPlaceable(app App, canInstall bool) bool {
	return !canInstall && slices.Contains([]string{"nsp", "nsz", "xci", "xcz"}, app.Format) &&
		len(app.Requires) == 0 && strings.HasPrefix(app.AppID, "01") &&
		(len(app.Consoles) == 0 || slices.Contains(app.Consoles, "switch1"))
}

// LauncherPackage is a package LauncherFiles places, and where.
type LauncherPackage struct {
	Folder      string // the folder the launcher reads, which the user agreed to (L-A.1-8)
	Title       string // the title of the base game, for its updates and add-ons too (L-A.1-9)
	AppID       string
	VersionCode int64
	Format      string
	Size        int64
	FAT32       bool // the card is in FAT32
	AsFolder    bool // the launcher reads a folder of parts (00, 01…) rather than .001, .002…
}

// LauncherFiles says where a client places a package for a launcher (SPEC.md Annex A.1, L-A.1-8 to
// L-A.1-11): one file <folder>/<name> [<app_id>][v<version_code>].<format>, or on FAT32 a file over NupPart
// bytes in parts. What is written keeps .part until the SHA-256 of the whole file is checked, which these
// paths do not show.
func LauncherFiles(p LauncherPackage) []NupFile {
	suffix := fmt.Sprintf(" [%s][v%d].%s", p.AppID, p.VersionCode, p.Format)
	split := p.FAT32 && p.Size > NupPart
	budget := 255 - len(suffix) - len(".part")
	if split && !p.AsFolder {
		budget -= len(".001")
	}
	base := strings.TrimRight(p.Folder, "/") + "/" + fileName(p.Title, budget) + suffix
	return placed(base, p.Size, split, p.AsFolder)
}
