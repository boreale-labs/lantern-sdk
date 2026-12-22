// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a server says of itself in its handshake (SPEC.md § 4.2, `about`), and its icon.

// ServerAbout is the server's `about`: who provides it, a text, an icon, its website and the page where a person
// signs in to their account; each field may be left out. It is public, with or without a token (L-4.2-11): put in it
// only what the server's owner chose to publish (L-4.2-12).
type ServerAbout struct {
	// Provider is who runs the server, a name for people: 512 bytes at most, on one line.
	Provider string
	// Text is a few words about it, in Options.Language; TextIn the same by language (`en`, `fr`…), which holds over
	// Text.
	Text   string
	TextIn map[string]string
	// Icon is the bytes of a PNG or a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at most
	// (L-4.2-13).
	Icon []byte
	// Website and AccountURL are HTTPS addresses.
	Website, AccountURL string
}

// localized is a text for people: one, in the server's language, or one by language.
type localized struct {
	one  string
	many map[string]string
}

func (l localized) empty() bool { return l.one == "" && len(l.many) == 0 }

func (l localized) tags() []string { return slices.Sorted(maps.Keys(l.many)) }

// language is the language the text is given in to a caller that accepts wanted, the best first (L-2.2-1): one it
// has, the same tag or the same first part (`fr` for `fr-CA`), else English, else def, else its first.
func (l localized) language(wanted []string, def string) string {
	if len(l.many) == 0 {
		return def
	}
	primary := func(tag string) string {
		first, _, _ := strings.Cut(strings.ToLower(tag), "-")
		return first
	}
	tags := l.tags()
	for _, want := range wanted {
		for _, tag := range tags {
			if strings.EqualFold(tag, want) {
				return tag
			}
		}
		for _, tag := range tags {
			if primary(tag) == primary(want) {
				return tag
			}
		}
	}
	for _, tag := range []string{"en", def} {
		if _, ok := l.many[tag]; ok {
			return tag
		}
	}
	return tags[0]
}

// in is the text in language, or in the first it has when it lacks it.
func (l localized) in(language string) string {
	if len(l.many) == 0 {
		return l.one
	}
	if text, ok := l.many[language]; ok {
		return text
	}
	return l.many[l.tags()[0]]
}

func (a *ServerAbout) localized() localized { return localized{a.Text, a.TextIn} }

func httpsAddress(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(address) <= lantern.MaxString
}

// Check is why no client would read the `about` (SPEC.md § 4.2); nil when it is as asked.
func (a *ServerAbout) Check() error {
	if a.Provider != "" && !oneLine(a.Provider) {
		return fmt.Errorf("lantern: About.Provider is %d bytes at most, without control characters", lantern.MaxName)
	}
	texts := slices.Collect(maps.Values(a.TextIn))
	if a.Text != "" {
		texts = append(texts, a.Text)
	}
	for _, text := range texts {
		if text == "" || lantern.Printable(text, lantern.MaxString) != text {
			return fmt.Errorf("lantern: About.Text is %d bytes at most in each language, without control characters", lantern.MaxString)
		}
	}
	for _, address := range []string{a.Website, a.AccountURL} {
		if address != "" && !httpsAddress(address) {
			return errors.New("lantern: About.Website and About.AccountURL are HTTPS addresses")
		}
	}
	if a.Icon != nil {
		if icon := a.IconDocument(""); icon == nil || lantern.IconProblem(*icon, a.Icon) != "" {
			return fmt.Errorf("lantern: About.Icon is a PNG or a JPEG, not animated, square, of %d to %d pixels a side and %d bytes at most",
				lantern.MinIconSide, lantern.MaxIconSide, lantern.MaxIcon)
		}
	}
	return nil
}

// IconDocument is `about.icon`, at the address url; nil without an icon, or with one that is not an image a client
// reads.
func (a *ServerAbout) IconDocument(url string) *lantern.ServerIcon {
	shape, ok := lantern.ImageShapeOf(a.Icon)
	if !ok {
		return nil
	}
	return &lantern.ServerIcon{URL: url, SHA256: lantern.SHA256Hex(a.Icon), Type: shape.Type, Width: shape.Width, Size: int64(len(a.Icon))}
}

// Document is the handshake's `about`, its icon at iconURL and its text in language.
func (a *ServerAbout) Document(iconURL, language string) *lantern.About {
	doc := &lantern.About{Icon: a.IconDocument(iconURL)}
	if a.Provider != "" {
		doc.Provider = ptr(a.Provider)
	}
	if text := a.localized(); !text.empty() {
		doc.Text = ptr(text.in(language))
	}
	if a.Website != "" {
		doc.Website = &lantern.Website{URL: a.Website, External: true}
	}
	if a.AccountURL != "" {
		doc.AccountURL = ptr(a.AccountURL)
	}
	return doc
}

// Language is the language of the text for a reader that accepts wanted, the best first, def being that of Text
// (SPEC.md § 2.2); "" without a text.
func (a *ServerAbout) Language(wanted []string, def string) string {
	text := a.localized()
	if text.empty() {
		return ""
	}
	return text.language(wanted, def)
}

// servedIcon is the icon as the server gives it: its name, which holds its SHA-256 (L-4.2-14), and its file.
type servedIcon struct {
	name string
	file File
}

func (s *Server) setupAbout(opts Options) error {
	for _, text := range opts.MotdIn {
		if text == "" {
			return errors.New("lantern: MotdIn is a text in each language")
		}
	}
	if opts.About == nil {
		return nil
	}
	if err := opts.About.Check(); err != nil {
		return err
	}
	about := *opts.About
	s.about = &about
	if icon := about.IconDocument(""); icon != nil {
		file := FileOfBytes(about.Icon)
		file.ContentType, file.Immutable = icon.Type, true
		extension := map[string]string{"image/png": ".png", "image/jpeg": ".jpg"}[icon.Type]
		s.icon = &servedIcon{name: icon.SHA256 + extension, file: file}
	}
	return nil
}

func (s *Server) iconURL() string {
	if s.icon == nil {
		return ""
	}
	return s.base + "/v1/server/icon/" + s.icon.name
}

// handleServerIcon is GET <base>/v1/server/icon/{name}: the icon, for whoever reaches the server, whatever token it
// sends (L-4.2-14). Its address holds its SHA-256: it never changes, and is the same for every caller (L-14-5).
func (s *Server) handleServerIcon(w http.ResponseWriter, r *http.Request, name string) *Problem {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return methodNotAllowed([]string{"GET", "HEAD"})
	}
	if name != s.icon.name {
		return NotFound("No such image.")
	}
	anyone := r.Clone(r.Context())
	anyone.Header.Del("Authorization")
	if etagMatches(r.Header.Get("If-None-Match"), s.icon.file.ETag()) {
		h := w.Header()
		h.Set("ETag", s.icon.file.ETag())
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	return s.serveFile(&noting{ResponseWriter: w, note: func() { w.Header().Del("Vary") }}, anyone, s.icon.file)
}

// noting calls note once, as an answer that is not an error begins.
type noting struct {
	http.ResponseWriter
	note  func()
	noted bool
}

func (n *noting) WriteHeader(status int) {
	if !n.noted && status < 400 {
		n.noted = true
		n.note()
	}
	n.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (n *noting) Unwrap() http.ResponseWriter { return n.ResponseWriter }
