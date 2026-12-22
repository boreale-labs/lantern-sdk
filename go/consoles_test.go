// SPDX-License-Identifier: MIT

package lantern_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type consoleVectors struct {
	Programs []struct {
		Name    string  `json:"name"`
		Head    []byte  `json:"head"`
		Console *string `json:"console"`
	} `json:"programs"`
	Cases []struct {
		Name    string                 `json:"name"`
		Package json.RawMessage        `json:"package"`
		Device  *string                `json:"device"`
		File    *string                `json:"file"`
		Before  lantern.ConsoleVerdict `json:"before"`
		After   lantern.ConsoleVerdict `json:"after"`
	} `json:"cases"`
	Picks []struct {
		Name  string `json:"name"`
		Entry struct {
			Package  json.RawMessage   `json:"package"`
			Consoles []json.RawMessage `json:"console_packages"`
		} `json:"entry"`
		Device *string                `json:"device"`
		Takes  string                 `json:"takes"`
		Says   lantern.ConsoleVerdict `json:"says"`
	} `json:"picks"`
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// packageOf reads a package of the vectors as a client does, the fields they leave out filled in.
func packageOf(t *testing.T, raw json.RawMessage) lantern.Package {
	t.Helper()
	fields := map[string]any{"file": "/f", "format": "zip", "size": 1, "sha256": strings.Repeat("0", 64), "manifest_sha256": strings.Repeat("0", 64)}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	whole, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var p lantern.Package
	if err := p.UnmarshalJSON(whole); err != nil {
		t.Fatal(err)
	}
	return p
}

// L-6.1-10, L-6.1-12, L-6.1-15, L-8.2-13: the console a program states, what is said before and after a download, and
// the package picked.
func TestConsoleVectors(t *testing.T) {
	var v consoleVectors
	testutil.Vectors(t, "consoles", &v)
	if len(v.Programs) == 0 || len(v.Cases) == 0 || len(v.Picks) == 0 {
		t.Fatal("the vectors are empty")
	}
	for _, c := range v.Programs {
		if got := lantern.ProgramConsole(c.Head); got != text(c.Console) {
			t.Errorf("%s: %q, not %q", c.Name, got, text(c.Console))
		}
	}
	for _, c := range v.Cases {
		p := packageOf(t, c.Package)
		if got := lantern.ConsoleCheck(p.Consoles, text(c.Device), ""); got != c.Before {
			t.Errorf("%s, before: %s, not %s", c.Name, got, c.Before)
		}
		if got := lantern.ConsoleCheck(p.Consoles, text(c.Device), text(c.File)); got != c.After {
			t.Errorf("%s, after: %s, not %s", c.Name, got, c.After)
		}
	}
	for _, c := range v.Picks {
		entry := &lantern.Homebrew{Package: packageOf(t, c.Entry.Package)}
		for _, p := range c.Entry.Consoles {
			entry.ConsolePackages = append(entry.ConsolePackages, packageOf(t, p))
		}
		got := lantern.PickForConsole(entry, text(c.Device))
		if got.SHA256 != c.Takes || lantern.ConsoleCheck(got.Consoles, text(c.Device), "") != c.Says {
			t.Errorf("%s: takes %s", c.Name, got.SHA256)
		}
	}
}

// L-4.2-13, L-4.2-15: an icon is checked before it is decoded.
func TestServerIconVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name string `json:"name"`
			Icon struct {
				Type   string `json:"type"`
				Width  int64  `json:"width"`
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			} `json:"icon"`
			Data    []byte  `json:"data"`
			Problem *string `json:"problem"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "server-icon", &v)
	if len(v.Cases) == 0 {
		t.Fatal("the vectors are empty")
	}
	for _, c := range v.Cases {
		icon := lantern.ServerIcon{URL: "/i", Type: c.Icon.Type, Width: c.Icon.Width, Size: c.Icon.Size, SHA256: c.Icon.SHA256}
		if got := lantern.IconProblem(icon, c.Data); got != text(c.Problem) {
			t.Errorf("%s: %q, not %q", c.Name, got, text(c.Problem))
		}
		for cut := range c.Data { // headers cut anywhere are not a panic
			_, _ = lantern.ImageShapeOf(c.Data[:cut])
		}
	}
}

func consoleZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for name, data := range files {
		w, err := z.Create(name)
		if err == nil {
			_, err = w.Write(data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// L-6.1-10, L-6.1-11, L-8.2-10: a server gives what the files state, when they all state the same.
func TestPackageConsoles(t *testing.T) {
	var v consoleVectors
	testutil.Vectors(t, "consoles", &v)
	heads := map[string][]byte{}
	for _, p := range v.Programs {
		heads[text(p.Console)] = p.Head
	}
	one, two, none := heads["switch1"], heads["switch2"], heads[""]
	for _, c := range []struct {
		name, platform, format string
		data                   []byte
		want                   string
	}{
		{"a program", "switch", "nro", two, "switch2"},
		{"a program that states none", "switch", "nro", none, ""},
		{"an archive of one console", "switch", "zip", consoleZip(t, map[string][]byte{"a.nro": two, "b/c.OVL": two, "readme.txt": []byte("x")}), "switch2"},
		{"an archive of two", "switch", "zip", consoleZip(t, map[string][]byte{"a.nro": two, "b.nro": one}), ""},
		{"an archive with a silent program", "switch", "zip", consoleZip(t, map[string][]byte{"a.nro": two, "b.nro": none}), ""},
		{"an archive without programs", "switch", "zip", consoleZip(t, map[string][]byte{"a.txt": two}), ""},
		{"a platform of one console", "linux", "zip", consoleZip(t, map[string][]byte{"a.nro": two}), ""},
	} {
		got, err := lantern.PackageConsoles(c.platform, c.format, c.data)
		if err != nil || strings.Join(got, ",") != c.want {
			t.Errorf("%s: %v %v, not %q", c.name, got, err, c.want)
		}
	}
	if _, err := lantern.PackageConsoles("switch", "zip", []byte("not a zip")); err == nil {
		t.Error("an archive that is not one is read")
	}
}

// L-6.1-11, L-8.2-11: what an entry's consoles may not be.
func TestConsoleProblems(t *testing.T) {
	pkg := func(consoles ...string) lantern.Package { return lantern.Package{Consoles: consoles} }
	entry := func(platform string, p lantern.Package, others ...lantern.Package) *lantern.Homebrew {
		return &lantern.Homebrew{Platform: platform, Package: p, ConsolePackages: others}
	}
	for _, good := range []*lantern.Homebrew{
		entry("switch", pkg()), entry("vita", pkg()), entry("switch", pkg("switch1"), pkg("switch2")),
		entry("switch", pkg(), pkg("switch2")),
	} {
		if p := lantern.ConsoleProblems(good); len(p) != 0 {
			t.Errorf("refused: %v", p)
		}
	}
	for want, bad := range map[string]*lantern.Homebrew{
		"names none":          entry("vita", pkg("switch1")),
		"without consoles":    entry("switch", pkg("switch1"), pkg()),
		"in two packages":     entry("switch", pkg("switch1"), pkg("switch1", "switch2")),
		"more than 8 console": entry("switch", pkg(), make([]lantern.Package, 9)...),
	} {
		if p := strings.Join(lantern.ConsoleProblems(bad), "; "); !strings.Contains(p, want) {
			t.Errorf("%q, without %q", p, want)
		}
	}
}

// L-6.1-12: a console not of its form is not known, and a variant made for the device's console comes first (Annex B.15).
func TestPreferVariant(t *testing.T) {
	if lantern.ConsolesOf([]string{"Switch 2!"}) != nil || lantern.ConsolesOf(make([]string, 9)) != nil {
		t.Error("consoles that are not of their form are read")
	}
	apps := []lantern.App{
		{ID: "other", Consoles: []string{"switch1"}, Size: 1},
		{ID: "unsaid", Size: 2},
		{ID: "needs", Consoles: []string{"switch2"}, Requires: []string{"sigpatch"}, Size: 1},
		{ID: "big", Consoles: []string{"switch2"}, Size: 9},
		{ID: "b", Consoles: []string{"switch2"}, Size: 5},
		{ID: "a", Consoles: []string{"switch2"}, Size: 5},
	}
	for _, want := range []string{"a", "b", "big", "needs", "unsaid", "other"} {
		got, ok := lantern.PreferVariant(apps, "switch2")
		if !ok || got.ID != want {
			t.Fatalf("%s, not %s", got.ID, want)
		}
		for i := range apps {
			if apps[i].ID == want {
				apps = append(apps[:i:i], apps[i+1:]...)
				break
			}
		}
	}
	if _, ok := lantern.PreferVariant(nil, "switch2"); ok {
		t.Error("a variant of none")
	}
}
