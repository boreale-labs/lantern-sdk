// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

type messageVectors struct {
	Rich []struct {
		Name     string                 `json:"name"`
		Rich     []lantern.MessageBlock `json:"rich"`
		Plain    *string                `json:"plain"`
		Readable bool                   `json:"readable"`
	} `json:"rich"`
	Links []struct {
		Name string  `json:"name"`
		URL  string  `json:"url"`
		Host *string `json:"host"`
	} `json:"links"`
	Shown []struct {
		Name    string          `json:"name"`
		Message lantern.Message `json:"message"`
		Client  struct {
			Actions []string `json:"actions"`
			Screens []string `json:"screens"`
			Most    string   `json:"most"`
			Opening bool     `json:"opening"`
			Playing bool     `json:"playing"`
		} `json:"client"`
		Shown struct {
			Level   string `json:"level"`
			Badge   bool   `json:"badge"`
			Display string `json:"display"`
			Text    string `json:"text"`
			Actions []int  `json:"actions"`
			Stop    bool   `json:"stop"`
		} `json:"shown"`
	} `json:"shown"`
	Images []struct {
		Name    string          `json:"name"`
		Image   json.RawMessage `json:"image"`
		Data    []byte          `json:"data"`
		Problem *string         `json:"problem"`
	} `json:"images"`
}

// L-5.9-28, L-5.9-29, L-5.9-30, L-5.9-31, L-5.9-32, L-5.9-34, L-5.9-35, L-5.9-38, L-5.9-42, L-5.9-44, L-5.9-45, L-5.9-50
func TestMessageVectors(t *testing.T) {
	var v messageVectors
	testutil.Vectors(t, "messages", &v)
	if len(v.Rich) == 0 || len(v.Links) == 0 || len(v.Shown) == 0 || len(v.Images) == 0 {
		t.Fatal("no vector")
	}
	for _, c := range v.Rich {
		plain, ok := lantern.PlainRich(c.Rich)
		if ok != c.Readable || ok && c.Plain != nil && plain != *c.Plain {
			t.Errorf("%s: %q %v", c.Name, plain, ok)
		}
	}
	for _, c := range v.Links {
		want := ""
		if c.Host != nil {
			want = *c.Host
		}
		if got := lantern.LinkHost(c.URL); got != want {
			t.Errorf("%s: %q, not %q", c.Name, got, want)
		}
	}
	for _, c := range v.Shown {
		can := lantern.Abilities{Actions: c.Client.Actions, Screens: c.Client.Screens, Most: c.Client.Most, Opening: c.Client.Opening, Playing: c.Client.Playing}
		got := can.Show(&c.Message)
		want := lantern.Shown{Level: c.Shown.Level, Badge: c.Shown.Badge, Display: c.Shown.Display, Rich: c.Shown.Text == "rich", Actions: c.Shown.Actions, Stop: c.Shown.Stop}
		if len(want.Actions) == 0 {
			want.Actions = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, not %+v", c.Name, got, want)
		}
	}
	for _, c := range v.Images {
		want := ""
		if c.Problem != nil {
			want = *c.Problem
		}
		// its address is not theirs to say
		var image lantern.MessageImage
		if err := json.Unmarshal(append([]byte(`{"url":"/i",`), c.Image[1:]...), &image); err != nil {
			t.Fatal(err)
		}
		if got := lantern.MessageImageProblem(image, c.Data); got != want {
			t.Errorf("%s: %q, not %q", c.Name, got, want)
		}
	}
}

// L-5.9-30, L-5.9-35
func TestAMessageThisVersionKnowsInPart(t *testing.T) {
	poster, expires := "poster", "2027-01-05T18:00:00Z"
	m := &lantern.Message{Display: &poster, Expires: &expires}
	for _, most := range []string{"", "hologram"} { // nothing chosen yet, or by a later version
		if got := (lantern.Abilities{Most: most, Opening: true}).Show(m); got.Display != "banner" || got.Rich {
			t.Errorf("most %q: %+v", most, got)
		}
	}
	for name, rich := range map[string]string{
		"no runs":           `[{"kind":"heading"}]`,
		"runs that are not": `[{"kind":"heading","runs":"a"}]`,
		"a run that is not": `[{"kind":"paragraph","runs":["a"]}]`,
		"a text that is no": `[{"kind":"paragraph","runs":[{"text":3}]}]`,
		"another case":      `[{"kind":"paragraph","runs":[{"Text":"a"}]}]`,
		"no items":          `[{"kind":"list"}]`,
		"an item that is":   `[{"kind":"list","items":[{"runs":[{"text":"a"}]},"b"]}]`,
		"a later kind":      `[{"kind":"heading","runs":[{"text":"a"}]},{"kind":"table"}]`,
	} {
		var blocks []lantern.MessageBlock
		if err := json.Unmarshal([]byte(rich), &blocks); err != nil {
			t.Fatal(err)
		}
		if text, ok := lantern.PlainRich(blocks); ok {
			t.Errorf("%s: %q", name, text)
		}
	}
}

func TestBlocksAndButtonsAreReadAsTheyWereWritten(t *testing.T) {
	blocks := []lantern.TextBlock{
		{Kind: "heading", Runs: []lantern.Run{{Text: "<Lumen>"}}},
		{Kind: "paragraph", Runs: []lantern.Run{{Text: "Two\nlines", Bold: true}, {Text: "."}}},
		{Kind: "list", Items: [][]lantern.Run{{{Text: "One"}}, {{Text: "Two"}}}},
	}
	rich := make([]lantern.MessageBlock, 0, len(blocks))
	for _, b := range blocks {
		rich = append(rich, b.MessageBlock())
	}
	back, ok := lantern.ReadRich(rich)
	if !ok || !reflect.DeepEqual(back, blocks) {
		t.Errorf("%+v", back)
	}
	if text, ok := lantern.PlainRich(rich); !ok || text != "<Lumen>\n\nTwo\nlines.\n\n- One\n- Two" {
		t.Errorf("%q", text)
	}
	for _, b := range []lantern.Button{
		{Kind: "get_title", Platform: "switch", TitleID: "0100ABCD00010000", AppID: "0100ABCD00010800", Name: "Frostline Tales"},
		{Kind: "open_homebrew", Platform: "switch", Homebrew: "org.example.starjar"},
		{Kind: "open_screen", Screen: "updates"},
		{Kind: "answer", Choices: []lantern.Choice{{ID: "yes", Label: "Oui"}, {ID: "no", Label: "Non"}}, Chosen: "yes"},
		{Kind: "link", URL: "https://games.example.org/", Label: "Été"},
	} {
		raw, err := json.Marshal(b.MessageAction())
		var action lantern.MessageAction
		if err != nil || json.Unmarshal(raw, &action) != nil || !reflect.DeepEqual(lantern.ReadButton(action), b) {
			t.Errorf("%+v: %s %v", b, raw, err)
		}
	}
	if raw, _ := json.Marshal(rich[2]); !strings.Contains(string(raw), `"items":[{"runs":[{"text":"One"}]}`) {
		t.Errorf("%s", raw)
	}
}
