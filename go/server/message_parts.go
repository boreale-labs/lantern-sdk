// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"regexp"
	"slices"
	"strings"
	"unicode"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What an administrator's message may hold beyond a text (SPEC.md § 5.9), on the server's side: what the server's owner
// offers of it, and its readers. Each reader gives back what the text defines, without the rest, or why it refuses it: a
// part is never dropped in silence (L-5.9-26).

const (
	maxButtons = 3
	maxRuns    = 64
	maxItems   = 32
	maxLabel   = 80 // bytes
	minImage   = 64 << 10
)

var choicePattern = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// MessageParts are what a server takes in its administrators' messages beyond a text, each of which its owner may turn
// off (L-5.9-24): what `limits` announces. The zero value is a text alone, with the levels `info` and `important`;
// AllMessageParts gives everything.
type MessageParts struct {
	// Quiet is whether there is the level `quiet`.
	Quiet bool
	// Displays are the ways to be shown, among lantern.MessageDisplays.
	Displays []string
	// Rich is the most blocks of a text in blocks, 1 to 64; 0 takes none.
	Rich int
	// Image is the most bytes of an image, 65536 to 524288; 0 takes none.
	Image int
	// Actions are the kinds of buttons, among lantern.MessageButtons.
	Actions []string
	// Views is whether the accounts that agree may say which messages they saw.
	Views bool
}

// AllMessageParts is every part, with 32 blocks and images of 512 KiB.
func AllMessageParts() MessageParts {
	return MessageParts{Quiet: true, Displays: slices.Clone(lantern.MessageDisplays), Rich: 32, Image: lantern.MaxMessageImage,
		Actions: slices.Clone(lantern.MessageButtons), Views: true}
}

func (p MessageParts) any() bool {
	return p.Quiet || len(p.Displays) > 0 || p.Rich != 0 || p.Image != 0 || len(p.Actions) > 0 || p.Views
}

func (p MessageParts) clone() MessageParts {
	p.Displays, p.Actions = slices.Clone(p.Displays), slices.Clone(p.Actions)
	return p
}

func (p MessageParts) check() error {
	for _, f := range []struct {
		what          string
		values, known []string
	}{{"Displays", p.Displays, lantern.MessageDisplays}, {"Actions", p.Actions, lantern.MessageButtons}} {
		for i, v := range f.values {
			if !slices.Contains(f.known, v) || slices.Contains(f.values[:i], v) {
				return fmt.Errorf("lantern: MessageParts.%s are among %s, each once", f.what, strings.Join(f.known, ", "))
			}
		}
	}
	if p.Rich < 0 || p.Rich > 64 || p.Image != 0 && (p.Image < minImage || p.Image > lantern.MaxMessageImage) {
		return errors.New("lantern: MessageParts: Rich is 1 to 64 and Image 65536 to 524288, or 0 (SPEC.md § 5.9)")
	}
	return nil
}

func (p MessageParts) levels() []string {
	return slices.DeleteFunc(slices.Clone(lantern.MessageLevels), func(level string) bool { return level == "quiet" && !p.Quiet })
}

// level is the level given of a message of the server: `info` for one that is not announced (L-5.9-25).
func (p MessageParts) level(kept string) string {
	if slices.Contains(p.levels(), kept) {
		return kept
	}
	return "info"
}

// announce adds these parts to the handshake's limits: one that is off is absent.
func (p MessageParts) announce(limits *lantern.Limits) {
	if p.Quiet {
		limits.MessageLevels = p.levels()
	}
	if len(p.Displays) > 0 {
		limits.MessageDisplays = p.Displays
	}
	if len(p.Actions) > 0 {
		limits.MessageActions = p.Actions
	}
	if p.Rich > 0 {
		limits.MessageRich = ptr(int64(p.Rich))
	}
	if p.Image > 0 {
		limits.MessageImage = ptr(int64(p.Image))
	}
	if p.Views {
		limits.MessageViews = ptr(true)
	}
}

// read is what an administrator's message holds beyond the text of m, its level and its expires, of what this server
// offers; why, for the rest.
func (p MessageParts) read(doc map[string]any, m *StoredMessage) error {
	for part, on := range map[string]bool{"display": len(p.Displays) > 0, "rich": p.Rich > 0, "image": p.Image > 0, "actions": len(p.Actions) > 0} {
		if doc[part] != nil && !on {
			return refusal("This server takes no " + part + " in a message.")
		}
	}
	if display := doc["display"]; display != nil {
		m.Display, _ = display.(string)
		if !slices.Contains(p.Displays, m.Display) {
			return refusal("display is one of " + strings.Join(p.Displays, ", ") + ".")
		}
		if (m.Display == "banner" || m.Display == "poster") && m.Expires.IsZero() { // L-5.9-33
			return refusal("A banner or a poster needs expires.")
		}
		if m.Level == "quiet" && m.Display != "list" {
			return refusal("A quiet message stays in the list.")
		}
	}
	if image := doc["image"]; image != nil {
		named, _ := image.(map[string]any)
		m.Image, _ = named["sha256"].(string)
		if !lantern.SHA256Pattern.MatchString(m.Image) {
			return refusal("image is {sha256}, that of an image sent before.")
		}
	}
	var err error
	if rich := doc["rich"]; rich != nil {
		if m.Rich, err = readRich(rich, p.Rich, m.Body); err != nil {
			return err
		}
	}
	if actions := doc["actions"]; actions != nil {
		m.Actions, err = readActions(actions, p.Actions)
	}
	return err
}

// refusal is why a part is refused, a sentence of the problem's detail.
type refusal string

func (r refusal) Error() string { return string(r) }

// clean is whether text has no control character, but for line feeds with lines.
func clean(text string, lines bool) bool {
	return !strings.ContainsFunc(text, func(c rune) bool { return unicode.IsControl(c) && !(lines && c == '\n') })
}

func objectsOf(value any, what string, least, most int) ([]map[string]any, error) {
	list, ok := value.([]any)
	if !ok || len(list) < least || len(list) > most {
		return nil, refusal(fmt.Sprintf("%s is a list of %d to %d.", what, least, most))
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, refusal(what + " is a list of objects.")
		}
		out = append(out, object)
	}
	return out, nil
}

func runsOf(holder map[string]any, lines bool) ([]lantern.Run, error) {
	runs, err := objectsOf(holder["runs"], "runs", 1, maxRuns)
	if err != nil {
		return nil, err
	}
	out, blank := make([]lantern.Run, 0, len(runs)), true
	for _, run := range runs {
		text, _ := run["text"].(string)
		if text == "" || !clean(text, lines) {
			return nil, refusal("A run has a text, not empty, without control characters; a line feed is for a paragraph.")
		}
		bold, ok := run["bold"].(bool)
		if _, said := run["bold"]; said && !ok {
			return nil, refusal("bold is true or false.")
		}
		out = append(out, lantern.Run{Text: text, Bold: bold})
		blank = blank && strings.TrimSpace(text) == ""
	}
	if blank {
		return nil, refusal("The runs are blank together.")
	}
	return out, nil
}

// readRich are the blocks of `rich`, most at most, whose plain text is body (L-5.9-34).
func readRich(value any, most int, body string) ([]lantern.MessageBlock, error) {
	blocks, err := objectsOf(value, "rich", 1, most)
	if err != nil {
		return nil, err
	}
	out := make([]lantern.MessageBlock, 0, len(blocks))
	for _, block := range blocks {
		kind, _ := block["kind"].(string)
		read := lantern.TextBlock{Kind: kind}
		switch kind {
		case "heading", "paragraph":
			if read.Runs, err = runsOf(block, kind == "paragraph"); err != nil {
				return nil, err
			}
		case "list":
			items, err := objectsOf(block["items"], "items", 1, maxItems)
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				runs, err := runsOf(item, false)
				if err != nil {
					return nil, err
				}
				read.Items = append(read.Items, runs)
			}
		default:
			return nil, refusal("A block is a heading, a paragraph or a list.")
		}
		out = append(out, read.MessageBlock())
	}
	if plain, _ := lantern.PlainRich(out); plain != body {
		return nil, refusal("The plain text of rich is not body.")
	}
	return out, nil
}

func labelOf(value any) (string, error) {
	label, _ := value.(string)
	if strings.TrimSpace(label) == "" || !clean(label, false) || len(label) > maxLabel {
		return "", refusal(fmt.Sprintf("A label is one line of %d bytes at most, not blank.", maxLabel))
	}
	return label, nil
}

func readAction(action map[string]any) (b lantern.Button, err error) {
	text := func(key string) string { value, _ := action[key].(string); return value }
	b.Kind = text("kind")
	platform := text("platform")
	known := lantern.IsPlatform(platform)
	switch b.Kind {
	case "open_title", "get_title":
		b.Platform, b.TitleID = platform, text("title_id")
		if !known || !titleIDOK(platform, b.TitleID) {
			return b, refusal(b.Kind + " needs a platform and a title_id.")
		}
		if b.Kind == "get_title" && action["app_id"] != nil {
			if b.AppID = text("app_id"); !appIDOK(platform, b.AppID) {
				return b, refusal("app_id is an app's id.")
			}
		}
	case "open_homebrew":
		b.Platform, b.Homebrew = platform, text("homebrew")
		if !known || !lantern.IsHomebrewID(b.Homebrew) {
			return b, refusal("open_homebrew needs a platform and a homebrew's id.")
		}
	case "open_screen":
		if b.Screen = text("screen"); !slices.Contains(lantern.MessageScreens, b.Screen) {
			return b, refusal("screen is " + strings.Join(lantern.MessageScreens, ", ") + ".")
		}
	case "answer":
		choices, err := objectsOf(action["choices"], "choices", 2, 4)
		if err != nil {
			return b, err
		}
		for _, choice := range choices {
			id, _ := choice["id"].(string)
			if !choicePattern.MatchString(id) || slices.ContainsFunc(b.Choices, func(c lantern.Choice) bool { return c.ID == id }) {
				return b, refusal("Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.")
			}
			label, err := labelOf(choice["label"])
			if err != nil {
				return b, err
			}
			b.Choices = append(b.Choices, lantern.Choice{ID: id, Label: label})
		}
	case "link":
		if b.URL = text("url"); lantern.LinkHost(b.URL) == "" { // L-5.9-45
			return b, refusal(fmt.Sprintf("url is an HTTPS address, in ASCII, of %d bytes at most, without a user or a password.", lantern.MaxLink))
		}
		if action["label"] != nil {
			b.Label, err = labelOf(action["label"])
		}
	}
	return b, err
}

// readActions are 1 to 3 buttons of kinds, an answer once at most (L-5.9-46).
func readActions(value any, kinds []string) ([]lantern.MessageAction, error) {
	actions, err := objectsOf(value, "actions", 1, maxButtons)
	if err != nil {
		return nil, err
	}
	out := make([]lantern.MessageAction, 0, len(actions))
	answers := 0
	for _, action := range actions {
		if kind, _ := action["kind"].(string); !slices.Contains(kinds, kind) {
			return nil, refusal("This server takes these buttons: " + strings.Join(kinds, ", ") + ".")
		}
		b, err := readAction(action)
		if err != nil {
			return nil, err
		}
		if b.Kind == "answer" {
			answers++
		}
		out = append(out, b.MessageAction())
	}
	if answers > 1 {
		return nil, refusal("A message asks for one answer at most.")
	}
	return out, nil
}

// asJSON is value as a document read from the network has it.
func asJSON(value any) (out any, err error) {
	raw, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

// sameJSON is whether both are the same JSON, whatever the order of their fields.
func sameJSON[T any](a, b []T) bool {
	canonical := func(of []T) []byte {
		if len(of) == 0 {
			return nil
		}
		value, err := asJSON(of)
		if err != nil {
			return []byte(err.Error())
		}
		out, _ := lantern.Canonical(value)
		return out
	}
	return bytes.Equal(canonical(a), canonical(b))
}

// An image, read from its structure without decoding a pixel.

// pngSides are the width and the height of a whole, still PNG: its chunks, their CRC, IEND last.
func pngSides(data []byte) (width, height int64, err error) {
	pixels, header := false, false
	for at := 8; ; {
		if len(data)-at < 12 {
			return 0, 0, errors.New("a PNG cut short")
		}
		length, kind := int64(binary.BigEndian.Uint32(data[at:])), string(data[at+4:at+8])
		if length > int64(len(data)-at-12) {
			return 0, 0, errors.New("a PNG cut short")
		}
		end := at + 12 + int(length)
		body := data[at+8 : end-4]
		if crc32.ChecksumIEEE(data[at+4:end-4]) != binary.BigEndian.Uint32(data[end-4:]) {
			return 0, 0, errors.New("a PNG chunk whose CRC is wrong")
		}
		if header == (kind == "IHDR") {
			return 0, 0, errors.New("a PNG has one IHDR, its first chunk")
		}
		switch kind {
		case "IHDR":
			if length != 13 {
				return 0, 0, errors.New("an IHDR is 13 bytes")
			}
			header, width, height = true, int64(binary.BigEndian.Uint32(body)), int64(binary.BigEndian.Uint32(body[4:]))
		case "acTL":
			return 0, 0, errors.New("an animated PNG")
		case "IDAT":
			pixels = true
		case "IEND":
			if !pixels {
				return 0, 0, errors.New("a PNG without pixels")
			}
			return width, height, nil
		}
		at = end
	}
}

// jpegSides are the width and the height of a JPEG, from its frame header; its scan and its end marker must be there.
func jpegSides(data []byte) (width, height int64, err error) {
	cut := errors.New("a JPEG cut short")
	framed := false
	for at := 2; ; {
		for at+1 < len(data) && data[at] == 0xFF && data[at+1] == 0xFF { // fill bytes
			at++
		}
		if len(data)-at < 4 || data[at] != 0xFF {
			return 0, 0, cut
		}
		marker, length := data[at+1], int(binary.BigEndian.Uint16(data[at+2:]))
		end := at + 2 + length
		if length < 2 || end > len(data) {
			return 0, 0, cut
		}
		switch {
		case marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC:
			if length < 8 || framed {
				return 0, 0, errors.New("a JPEG has one frame header")
			}
			framed, width, height = true, int64(binary.BigEndian.Uint16(data[at+7:])), int64(binary.BigEndian.Uint16(data[at+5:]))
		case marker == 0xDA: // the scan: what follows is pixels, up to the end marker
			if !framed || !bytes.Contains(data[end:], []byte{0xFF, 0xD9}) {
				return 0, 0, cut
			}
			return width, height, nil
		}
		at = end
	}
}

// readImage is what is kept of an image a message may hold (L-5.9-36): a whole PNG or JPEG, not animated, of 64x64 to
// 1280x720 pixels; why, for another.
func readImage(data []byte) (StoredImage, error) {
	image := StoredImage{SHA256: lantern.SHA256Hex(data), Size: int64(len(data))}
	var err error
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		image.Type = "image/png"
		image.Width, image.Height, err = pngSides(data)
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		image.Type = "image/jpeg"
		image.Width, image.Height, err = jpegSides(data)
	default:
		err = errors.New("neither a PNG nor a JPEG")
	}
	if err == nil && !lantern.MessageImageSides(image.Width, image.Height) {
		err = fmt.Errorf("%dx%d: a message's image is %dx%d to %dx%d pixels", image.Width, image.Height, lantern.MinMessageImageWidth,
			lantern.MinMessageImageHeight, lantern.MaxMessageImageWidth, lantern.MaxMessageImageHeight)
	}
	return image, err
}
