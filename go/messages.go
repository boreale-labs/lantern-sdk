// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// What a message of a server may hold beyond its text (SPEC.md § 5.9), for the client that shows it: how much to show,
// its text in blocks, its image, its buttons. Nothing here draws or opens anything. Test vectors:
// vectors/messages.json.
//
// Body is always the whole text: a part that is not known, not wanted or not well formed is left out, never the text
// (L-5.9-28). Show Body, Author and every text of Rich as plain text (L-5.9-21).

var (
	// MessageLevels are the levels of a server's message: `quiet` counts in no badge.
	MessageLevels = []string{"quiet", "info", "important"}
	// MessageDisplays are the ways to be shown, from the least to the most.
	MessageDisplays = []string{"list", "brief", "banner", "poster"}
	// MessageButtons are the kinds of buttons.
	MessageButtons = []string{"open_title", "open_homebrew", "get_title", "open_screen", "answer", "link"}
	// MessageScreens are the screens a button `open_screen` opens.
	MessageScreens = []string{"updates", "downloads", "requests", "account", "telemetry"}
)

const (
	// MaxMessageImage is the largest image of a message, in bytes; its width and its height are within the four next, in
	// pixels.
	MaxMessageImage       = 512 << 10
	MinMessageImageWidth  = 64
	MaxMessageImageWidth  = 1280
	MinMessageImageHeight = 64
	MaxMessageImageHeight = 720
	// MaxSeenAtOnce is the most ids one request says were seen.
	MaxSeenAtOnce = 100
	// MaxLink is the longest address of a button `link`, in bytes.
	MaxLink = 512
)

// linkPattern is HTTPS, in ASCII, no user or password, a host that is a name or an address (L-5.9-45).
var linkPattern = regexp.MustCompile(`^https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?$`)

// LinkHost is the host of a link, in lower case and with its port when it has one, to show beside its label before
// anything opens (L-5.9-44). "" for an address of another form: show no button for it (L-5.9-45).
func LinkHost(address string) string {
	if len(address) > MaxLink {
		return ""
	}
	found := linkPattern.FindStringSubmatch(address)
	if found == nil {
		return ""
	}
	return strings.ToLower(found[1]) + found[2]
}

// Run is a piece of text of a block.
type Run struct {
	Text string
	Bold bool
}

// TextBlock is a block of a message's Rich as this version knows it.
type TextBlock struct {
	// Kind is heading, paragraph or list.
	Kind string
	// Runs are the text of a heading or a paragraph.
	Runs []Run
	// Items are those of a list, each its runs.
	Items [][]Run
}

// MessageBlock is the block as a message holds it (AdminMessageOptions.Rich, MessageDraft.Rich).
func (b TextBlock) MessageBlock() MessageBlock {
	runs := func(of []Run) []any {
		out := make([]any, 0, len(of))
		for _, r := range of {
			run := map[string]any{"text": r.Text}
			if r.Bold {
				run["bold"] = true
			}
			out = append(out, run)
		}
		return out
	}
	key, value := "runs", runs(b.Runs)
	if b.Kind == "list" {
		key, value = "items", make([]any, 0, len(b.Items))
		for _, item := range b.Items {
			value = append(value, map[string]any{"runs": runs(item)})
		}
	}
	return MessageBlock{Kind: b.Kind, Extra: map[string]json.RawMessage{key: rawOf(value)}}
}

// rawOf writes texts, booleans, lists and objects, which are always JSON.
func rawOf(value any) json.RawMessage {
	raw, _ := Canonical(value)
	return raw
}

// valueOf reads raw as a T; false when it is of another type, or null.
func valueOf[T any](raw json.RawMessage) (T, bool) {
	var value any
	_ = json.Unmarshal(raw, &value) // what cannot be read is of no type
	out, ok := value.(T)
	return out, ok
}

func readRuns(holder any) ([]Run, bool) {
	object, _ := holder.(map[string]any)
	list, ok := object["runs"].([]any)
	out := make([]Run, 0, len(list))
	for _, item := range list {
		run, _ := item.(map[string]any)
		text, isText := run["text"].(string)
		bold, _ := run["bold"].(bool)
		ok = ok && isText
		out = append(out, Run{text, bold})
	}
	return out, ok
}

// ReadRich reads a message's Rich. False when a block is of a kind that is not known, or not well formed: show Body in
// place of them all (L-5.9-35).
func ReadRich(rich []MessageBlock) ([]TextBlock, bool) {
	out := make([]TextBlock, 0, len(rich))
	for _, b := range rich {
		block, ok := TextBlock{Kind: b.Kind}, false
		switch b.Kind {
		case "heading", "paragraph":
			runs, _ := valueOf[any](b.Extra["runs"])
			block.Runs, ok = readRuns(map[string]any{"runs": runs})
		case "list":
			var items []any
			items, ok = valueOf[[]any](b.Extra["items"])
			for _, item := range items {
				runs, isRuns := readRuns(item)
				block.Items, ok = append(block.Items, runs), ok && isRuns
			}
		}
		if !ok {
			return nil, false
		}
		out = append(out, block)
	}
	return out, true
}

// PlainRich is the plain text of a message's Rich (L-5.9-34): what an administrator's app writes as its body. False as
// ReadRich says.
func PlainRich(rich []MessageBlock) (string, bool) {
	blocks, ok := ReadRich(rich)
	texts := make([]string, 0, len(blocks))
	join := func(runs []Run) (text string) {
		for _, r := range runs {
			text += r.Text
		}
		return text
	}
	for _, b := range blocks {
		text := join(b.Runs)
		if b.Kind == "list" {
			lines := make([]string, 0, len(b.Items))
			for _, item := range b.Items {
				lines = append(lines, "- "+join(item))
			}
			text = strings.Join(lines, "\n")
		}
		texts = append(texts, text)
	}
	return strings.Join(texts, "\n\n"), ok
}

// Choice is one of the choices of a button `answer`.
type Choice struct{ ID, Label string }

// Button is a button of a message as this version knows it: Kind says which fields it has.
type Button struct {
	// Kind is one of MessageButtons.
	Kind string
	// Platform and TitleID are those of open_title and get_title, AppID the one update or add-on of get_title, if any.
	Platform, TitleID, AppID string
	// Homebrew is, with Platform, that of open_homebrew.
	Homebrew string
	// Name is that of the title or the homebrew, which the server gives when it has it.
	Name string
	// Screen is that of open_screen.
	Screen string
	// Choices are those of answer, Chosen the id of the one the account picked, which the server gives.
	Choices []Choice
	Chosen  string
	// URL is the address of link, whose host is always shown (LinkHost), and Label its text, if any.
	URL, Label string
}

// texts are the fields of a button that a message holds beside its kind and its name.
func (b *Button) texts() map[string]*string {
	return map[string]*string{"platform": &b.Platform, "title_id": &b.TitleID, "app_id": &b.AppID, "homebrew": &b.Homebrew,
		"screen": &b.Screen, "url": &b.URL, "label": &b.Label, "chosen": &b.Chosen}
}

// MessageAction is the button as an administrator's message holds it (AdminMessageOptions.Actions,
// MessageDraft.Actions).
func (b Button) MessageAction() MessageAction {
	out := MessageAction{Kind: b.Kind, Extra: map[string]json.RawMessage{}}
	if b.Name != "" {
		out.Name = &b.Name
	}
	for key, value := range b.texts() {
		if *value != "" {
			out.Extra[key] = rawOf(*value)
		}
	}
	if b.Choices != nil {
		choices := make([]any, 0, len(b.Choices))
		for _, c := range b.Choices {
			choices = append(choices, map[string]any{"id": c.ID, "label": c.Label})
		}
		out.Extra["choices"] = rawOf(choices)
	}
	return out
}

// ReadButton reads a button of a message; a field that is not of its form is left empty.
func ReadButton(action MessageAction) Button {
	b := Button{Kind: action.Kind}
	if action.Name != nil {
		b.Name = *action.Name
	}
	for key, value := range b.texts() {
		*value, _ = valueOf[string](action.Extra[key])
	}
	choices, _ := valueOf[[]any](action.Extra["choices"])
	for _, item := range choices {
		choice, _ := item.(map[string]any)
		id, isID := choice["id"].(string)
		if label, isText := choice["label"].(string); isID && isText {
			b.Choices = append(b.Choices, Choice{id, label})
		}
	}
	return b
}

// MessageImageProblem is the first thing wrong with the bytes data of a message's image, before anything decodes them
// (L-5.9-38): "size", "sha256", "type", "animated" or "dimensions"; "" when a client may show it. With a problem it shows
// the message without it, and no error. The client's MessageImage reads and checks it.
func MessageImageProblem(image MessageImage, data []byte) string {
	shape, problem := pictureProblem(data, image.Size, MaxMessageImage, image.SHA256, image.Type)
	if problem == "" && (shape.Width != image.Width || shape.Height != image.Height || !MessageImageSides(shape.Width, shape.Height)) {
		return "dimensions"
	}
	return problem
}

// MessageImageSides is whether a message's image may be of these dimensions.
func MessageImageSides(width, height int64) bool {
	return width >= MinMessageImageWidth && width <= MaxMessageImageWidth && height >= MinMessageImageHeight && height <= MaxMessageImageHeight
}

// Abilities are what an app can do with a message, now.
type Abilities struct {
	// Actions are the kinds of buttons it has, without get_title when it downloads nothing.
	Actions []string
	// Screens are those it has, for this device and this user.
	Screens []string
	// Most is the most its user lets this server show: "" is `banner`, until they allow a poster for it (L-5.9-30).
	Most string
	// Opening is whether the app is opening, the only moment for a poster (L-5.9-31).
	Opening bool
	// Playing is whether a game runs: nothing is shown over it (L-5.9-32).
	Playing bool
}

// Shown is what to show of a message.
type Shown struct {
	// Level is `info` for one that is not known.
	Level string
	// Badge is whether it counts among the unread ones.
	Badge bool
	// Display is how to show it, at most.
	Display string
	// Rich is whether to show its blocks; its Body otherwise.
	Rich bool
	// Actions are the places in Message.Actions of the buttons to show.
	Actions []int
	// Stop is whether to say that telemetry chose it, and lead to stopping that (L-5.9-50).
	Stop bool
}

// Show is what an app shows of a message of the server: never more than the message asks, nor than its user allows
// (L-5.9-29).
func (a Abilities) Show(m *Message) Shown {
	among := func(value *string, known []string, otherwise string) string {
		if value != nil && slices.Contains(known, *value) {
			return *value
		}
		return otherwise
	}
	rank := func(display string) int { return slices.Index(MessageDisplays, display) }
	unread := m.Read == nil || !*m.Read
	out := Shown{Level: among(m.Level, MessageLevels, "info"), Display: "list", Stop: m.Targeted != nil && *m.Targeted}
	out.Badge = unread && out.Level != "quiet"
	if out.Badge && !a.Playing {
		out.Display = among(m.Display, MessageDisplays, "brief")
		if most := among(&a.Most, MessageDisplays, "banner"); rank(most) < rank(out.Display) {
			out.Display = most
		}
	}
	if out.Display == "poster" && !a.Opening {
		out.Display = "banner"
	}
	if rank(out.Display) > rank("brief") && m.Expires == nil {
		out.Display = "brief"
	}
	if m.Rich != nil {
		_, out.Rich = ReadRich(m.Rich)
	}
	for i, action := range m.Actions {
		if a.usable(ReadButton(action)) {
			out.Actions = append(out.Actions, i)
		}
	}
	return out
}

// usable is whether to show a button (L-5.9-42, L-5.9-45).
func (a Abilities) usable(b Button) bool {
	if !slices.Contains(MessageButtons, b.Kind) || !slices.Contains(a.Actions, b.Kind) {
		return false
	}
	switch b.Kind {
	case "open_screen":
		return slices.Contains(MessageScreens, b.Screen) && slices.Contains(a.Screens, b.Screen)
	case "link":
		return LinkHost(b.URL) != ""
	}
	return true
}
