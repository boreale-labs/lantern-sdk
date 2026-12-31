// SPDX-License-Identifier: MIT

package lantern_test

import (
	"slices"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type placedFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func placedFiles(files []lantern.NupFile) []placedFile {
	var got []placedFile
	for _, f := range files {
		got = append(got, placedFile{f.Path, f.Size})
	}
	return got
}

// [L-A.1-4] [L-A.1-7] [L-A.1-8] [L-A.1-9] [L-A.1-11] What is placed for a launcher, and where, against the
// specification's vectors.
func TestLauncherPlacementVectors(t *testing.T) {
	type placement struct {
		Name        string       `json:"name"`
		Folder      string       `json:"folder"`
		Title       string       `json:"title"`
		AppID       string       `json:"app_id"`
		VersionCode int64        `json:"version_code"`
		Format      string       `json:"format"`
		Size        int64        `json:"size"`
		FAT32       bool         `json:"fat32"`
		AsFolder    bool         `json:"as_folder"`
		Files       []placedFile `json:"files"`
	}
	var vectors struct {
		Eligibility []struct {
			Name string `json:"name"`
			App  struct {
				Format   string   `json:"format"`
				AppID    string   `json:"app_id"`
				Requires []string `json:"requires"`
				Consoles []string `json:"consoles"`
			} `json:"app"`
			CanInstall bool `json:"can_install"`
			Place      bool `json:"place"`
		} `json:"eligibility"`
		Cases     []placement `json:"cases"`
		NupFolder []placement `json:"nup_folder"`
	}
	testutil.Vectors(t, "launcher-placement", &vectors)
	if len(vectors.Eligibility) == 0 || len(vectors.Cases) == 0 || len(vectors.NupFolder) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Eligibility {
		app := lantern.App{Format: c.App.Format, AppID: c.App.AppID, Requires: c.App.Requires, Consoles: c.App.Consoles}
		if got := lantern.LauncherPlaceable(app, c.CanInstall); got != c.Place {
			t.Errorf("%s: %v, want %v", c.Name, got, c.Place)
		}
	}
	for _, c := range vectors.Cases {
		got := placedFiles(lantern.LauncherFiles(lantern.LauncherPackage{
			Folder: c.Folder, Title: c.Title, AppID: c.AppID, VersionCode: c.VersionCode, Format: c.Format,
			Size: c.Size, FAT32: c.FAT32, AsFolder: c.AsFolder,
		}))
		if !slices.Equal(got, c.Files) {
			t.Errorf("%s: %v, want %v", c.Name, got, c.Files)
		}
	}
	for _, c := range vectors.NupFolder {
		got := placedFiles(lantern.NupFolderFiles(c.Title, c.AppID, c.VersionCode, c.Size, c.FAT32))
		if !slices.Equal(got, c.Files) {
			t.Errorf("%s: %v, want %v", c.Name, got, c.Files)
		}
	}
}
