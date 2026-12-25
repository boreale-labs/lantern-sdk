// SPDX-License-Identifier: MIT

package lantern

import (
	"bytes"
	"encoding/binary"
)

// A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes without decoding it, by the server that
// gives it (L-4.2-13) and by the client that shows it (L-4.2-15). Test vectors: vectors/server-icon.json. The
// client's ServerIcon reads and checks it. An icon proves nothing about the server: a client never shows it as a
// verification (L-4.2-16).

// The largest icon, in bytes, and its smallest and largest side, in pixels.
const (
	MaxIcon     = 256 << 10
	MinIconSide = 64
	MaxIconSide = 512
)

// ImageShape is what an image's first bytes say of it.
type ImageShape struct {
	Type          string // image/png or image/jpeg
	Width, Height int64
	Animated      bool
}

// ImageShapeOf is the type and size of an image, read from its headers; ok is false when it is neither a PNG nor a
// JPEG.
func ImageShapeOf(data []byte) (shape ImageShape, ok bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return pngShape(data)
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return jpegShape(data)
	}
	return ImageShape{}, false
}

func pngShape(data []byte) (ImageShape, bool) {
	if len(data) < 24 || string(data[8:16]) != "\x00\x00\x00\rIHDR" {
		return ImageShape{}, false
	}
	shape := ImageShape{
		Type:  "image/png",
		Width: int64(binary.BigEndian.Uint32(data[16:])), Height: int64(binary.BigEndian.Uint32(data[20:])),
	}
	for at := int64(8); at+8 <= int64(len(data)); at += 12 + int64(binary.BigEndian.Uint32(data[at:])) {
		kind := string(data[at+4 : at+8])
		if kind == "IDAT" || kind == "IEND" { // an APNG's acTL comes before its pixels
			break
		}
		shape.Animated = shape.Animated || kind == "acTL"
	}
	return shape, true
}

func jpegShape(data []byte) (ImageShape, bool) {
	for at := 2; at+9 <= len(data) && data[at] == 0xFF; {
		marker := data[at+1]
		if marker == 0xFF { // a fill byte
			at++
			continue
		}
		if marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC { // the frame's header
			return ImageShape{
				Type:  "image/jpeg",
				Width: int64(binary.BigEndian.Uint16(data[at+7:])), Height: int64(binary.BigEndian.Uint16(data[at+5:])),
			}, true
		}
		at += 2 + int(binary.BigEndian.Uint16(data[at+2:]))
	}
	return ImageShape{}, false
}

// IconProblem is the first thing wrong with the bytes data an icon's address gave, before anything decodes them:
// "size", "sha256", "type", "animated" or "dimensions", in the order a client looks; "" when a client may show it.
// With a problem it shows something of its own, and no error.
func IconProblem(icon ServerIcon, data []byte) string {
	shape, problem := pictureProblem(data, icon.Size, MaxIcon, icon.SHA256, icon.Type)
	if problem == "" && (shape.Width != shape.Height || shape.Width != icon.Width || shape.Width < MinIconSide || shape.Width > MaxIconSide) {
		return "dimensions"
	}
	return problem
}

// pictureProblem is the first thing wrong with the bytes of an image said to be of size bytes, most at most, of this
// SHA-256 and this type; its shape when there is none, whose dimensions are left to check.
func pictureProblem(data []byte, size, most int64, digest, kind string) (ImageShape, string) {
	if int64(len(data)) != size || size > most {
		return ImageShape{}, "size"
	}
	if SHA256Hex(data) != digest {
		return ImageShape{}, "sha256"
	}
	shape, ok := ImageShapeOf(data)
	switch {
	case !ok || shape.Type != kind:
		return shape, "type"
	case shape.Animated:
		return shape, "animated"
	}
	return shape, ""
}
