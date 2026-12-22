// SPDX-License-Identifier: MIT

package static_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

// L-4.2-11: `about` without the page of the accounts, and the icon among the files
func TestAStaticLibrarySaysWhoItIs(t *testing.T) {
	ctx := context.Background()
	src, err := demo.StaticSource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: "Shelf", Generated: when, About: demo.About()}); err != nil {
		t.Fatal(err)
	}
	lib := open(t, out)
	hello, err := lib.Handshake(ctx)
	if err != nil {
		t.Fatal(err)
	}
	about := hello.About
	if about == nil || about.AccountURL != nil || about.Provider == nil || *about.Provider != "Mira" || about.Icon == nil {
		t.Fatalf("about: %+v", about)
	}
	if hello.Features["account"] != 0 || hello.Features["messages"] != 0 {
		t.Errorf("features: %v", hello.Features)
	}
	if icon, err := lib.ServerIcon(ctx); err != nil || lantern.IconProblem(*about.Icon, icon) != "" {
		t.Errorf("the icon: %d bytes, %v", len(icon), err)
	}
	// L-4.2-13: not the image that was announced
	if err := os.WriteFile(filepath.Join(out, filepath.FromSlash(about.Icon.URL)), []byte("\x89PNG"), 0o644); err != nil {
		t.Fatal(err)
	}
	if icon, err := open(t, out).ServerIcon(ctx); icon != nil || err != nil {
		t.Errorf("another image: %d bytes, %v", len(icon), err)
	}
	// none said, none asked for
	plain, _ := export(t, 0)
	if icon, err := open(t, plain).ServerIcon(ctx); icon != nil || err != nil {
		t.Errorf("no icon: %d bytes, %v", len(icon), err)
	}
}

// L-6.1-10
func TestMetadataTakesAboutAndConsoles(t *testing.T) {
	ctx := context.Background()
	doc := strings.Replace(metadata, `"format": "nsz"`, `"format": "nsz", "consoles": ["switch2"]`, 1)
	doc = strings.Replace(doc, `"apps":`, `"about": {"provider": "Lea", "text": "Shelf", "icon": "shelf.png"}, "apps":`, 1)
	dir := folder(t, doc)
	if err := os.WriteFile(filepath.Join(dir, "shelf.png"), demo.Icon(64), 0o644); err != nil {
		t.Fatal(err)
	}
	meta, err := static.ReadMetadata(filepath.Join(dir, static.MetadataFile))
	if err != nil {
		t.Fatal(err)
	}
	src, err := static.FromFolder(dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	about, err := static.AboutFrom(dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: "x", About: about}); err != nil {
		t.Fatal(err)
	}
	lib := open(t, out)
	if icon, err := lib.ServerIcon(ctx); err != nil || !bytes.Equal(icon, demo.Icon(64)) {
		t.Errorf("the icon: %d bytes, %v", len(icon), err)
	}
	n := 0
	for app, err := range lib.Apps(ctx, "switch") {
		if err != nil {
			t.Fatal(err)
		}
		n++
		if len(app.Consoles) != 1 || app.Consoles[0] != "switch2" {
			t.Errorf("consoles: %v", app.Consoles)
		}
	}
	if n != 1 {
		t.Errorf("%d apps", n)
	}
	for _, bad := range []string{"../secret.png", "/etc/passwd", "missing.png", "games/frostline.nsz"} {
		meta.About.Icon = bad
		about, err := static.AboutFrom(dir, meta)
		if err == nil {
			err = about.Check()
		} else if !errors.Is(err, static.ErrMetadata) {
			t.Errorf("%s: %v", bad, err)
		}
		if err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}
