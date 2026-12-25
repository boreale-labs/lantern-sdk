"""What an administrator's message may hold beyond a text (SPEC.md § 5.9), on the server's side: what the server's owner
offers of it, and its readers. Each reader gives back what the text defines, without the rest, or raises ValueError
with why: a part is refused, never dropped in silence (L-5.9-26)."""

from __future__ import annotations

import re
import unicodedata
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from lantern._base import JSONObject, JSONValue
from lantern.messages import (
    ACTION_KINDS,
    DISPLAYS,
    IMAGE_LIMIT,
    IMAGE_SIDES,
    LEVELS,
    LINK_LIMIT,
    SCREENS,
    link_host,
    plain_rich,
)
from lantern.profiles import app_id_ok, title_id_ok
from lantern.vocabulary import HOMEBREW_ID, PLATFORM, SHA256

#: The displays that need an `expires` (L-5.9-33).
ENDED = ("banner", "poster")
BLOCKS, BUTTONS, CHOICES, RUNS, ITEMS, LABEL = 32, 3, (2, 4), 64, 32, 80
CHOICE = re.compile(r"^[a-z0-9_-]{1,32}\Z")
#: A JPEG's frame headers; DHT, JPG and DAC are not.
_FRAMES = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}
_PNG = b"\x89PNG\r\n\x1a\n"


@dataclass(frozen=True)
class MessageParts:
    """What a server takes in its administrators' messages beyond a text, each part of which its owner may turn off
    (L-5.9-24): what `limits` announces. All of it by default; `MessageParts.none()` is a text alone.

    `quiet`: the level `quiet` (`message_levels`); `displays`: the ways to be shown; `rich`: the most blocks of a text
    in blocks, 1 to 64, or 0; `image`: the most bytes of an image, 65536 to 524288, or 0; `actions`: the kinds of
    buttons; `views`: whether the accounts that agree may say which messages they saw."""

    quiet: bool = True
    displays: tuple[str, ...] = DISPLAYS
    rich: int = BLOCKS
    image: int = IMAGE_LIMIT
    actions: tuple[str, ...] = ACTION_KINDS
    views: bool = True

    def __post_init__(self) -> None:
        for values, known, what in ((self.displays, DISPLAYS, "displays"), (self.actions, ACTION_KINDS, "actions")):
            if len(set(values)) != len(values) or not set(values) <= set(known):
                raise ValueError(f"message parts: {what} are among {', '.join(known)}, each once")
        if not (0 <= self.rich <= 64 and (self.image == 0 or 65536 <= self.image <= IMAGE_LIMIT)):
            raise ValueError("message parts: rich 1 to 64 and image 65536 to 524288, or 0 (SPEC.md § 5.9)")

    @classmethod
    def none(cls) -> MessageParts:
        """A text alone, with the levels `info` and `important`."""
        return cls(quiet=False, displays=(), rich=0, image=0, actions=(), views=False)

    @property
    def levels(self) -> tuple[str, ...]:
        return LEVELS if self.quiet else tuple(x for x in LEVELS if x != "quiet")

    def limits(self) -> JSONObject:
        """The handshake's limits of these parts: a part that is off is absent."""
        out: JSONObject = {}
        if self.quiet:
            out["message_levels"] = [*self.levels]
        if self.displays:
            out["message_displays"] = [*self.displays]
        if self.actions:
            out["message_actions"] = [*self.actions]
        if self.rich:
            out["message_rich"] = self.rich
        if self.image:
            out["message_image"] = self.image
        if self.views:
            out["message_views"] = True
        return out


def _clean(value: JSONValue, *, lines: bool = False) -> bool:
    """Whether `value` is a text without a control character, but for line feeds with `lines`."""
    return isinstance(value, str) and not any(
        unicodedata.category(c) == "Cc" and not (lines and c == "\n") for c in value
    )


def _objects(value: JSONValue, what: str, least: int, most: int) -> list[JSONObject]:
    if not isinstance(value, list) or not least <= len(value) <= most:
        raise ValueError(f"{what} is a list of {least} to {most}.")
    found = [v for v in value if isinstance(v, dict)]
    if len(found) != len(value):
        raise ValueError(f"{what} is a list of objects.")
    return found


def _read_runs(holder: JSONObject, *, lines: bool = False) -> list[JSONValue]:
    out: list[JSONValue] = []
    whole = ""
    for run in _objects(holder.get("runs"), "runs", 1, RUNS):
        text, bold = run.get("text"), run.get("bold", False)
        if not isinstance(text, str) or not text or not _clean(text, lines=lines):
            raise ValueError("A run has a text, not empty, without control characters; a line feed is for a paragraph.")
        if not isinstance(bold, bool):
            raise ValueError("bold is true or false.")
        out.append({"text": text, "bold": True} if bold else {"text": text})
        whole += text
    if not whole.strip():
        raise ValueError("The runs are blank together.")
    return out


def read_rich(value: JSONValue, blocks: int, body: str) -> list[JSONObject]:
    """The blocks of `rich`, `blocks` at most, whose plain text is `body` (L-5.9-34)."""
    out: list[JSONObject] = []
    for block in _objects(value, "rich", 1, blocks):
        kind = block.get("kind")
        if kind in ("heading", "paragraph"):
            out.append({"kind": kind, "runs": _read_runs(block, lines=kind == "paragraph")})
        elif kind == "list":
            items: list[JSONValue] = [{"runs": _read_runs(i)} for i in _objects(block.get("items"), "items", 1, ITEMS)]
            out.append({"kind": kind, "items": items})
        else:
            raise ValueError("A block is a heading, a paragraph or a list.")
    if plain_rich(out) != body:
        raise ValueError("The plain text of rich is not body.")
    return out


def _read_label(value: JSONValue) -> str:
    if not isinstance(value, str) or not _clean(value) or not value.strip() or len(value.encode()) > LABEL:
        raise ValueError(f"A label is one line of {LABEL} bytes at most, not blank.")
    return value


def _named(platform: JSONValue, ident: JSONValue, ok: Callable[[str, str], object]) -> bool:
    return (
        isinstance(platform, str) and isinstance(ident, str) and bool(PLATFORM.match(platform) and ok(platform, ident))
    )


def _read_action(action: JSONObject) -> JSONObject:
    kind, platform = action.get("kind"), action.get("platform")
    if kind in ("open_title", "get_title"):
        title_id, app_id = action.get("title_id"), action.get("app_id")
        if not _named(platform, title_id, title_id_ok):
            raise ValueError(f"{kind} needs a platform and a title_id.")
        out: JSONObject = {"kind": kind, "platform": platform, "title_id": title_id}
        if kind == "get_title" and app_id is not None:
            if not _named(platform, app_id, app_id_ok):
                raise ValueError("app_id is an app's id.")
            out["app_id"] = app_id
        return out
    if kind == "open_homebrew":
        homebrew = action.get("homebrew")
        if not _named(platform, homebrew, lambda _, i: HOMEBREW_ID.match(i)):
            raise ValueError("open_homebrew needs a platform and a homebrew's id.")
        return {"kind": kind, "platform": platform, "homebrew": homebrew}
    if kind == "open_screen":
        if action.get("screen") not in SCREENS:
            raise ValueError("screen is " + ", ".join(SCREENS) + ".")
        return {"kind": kind, "screen": action["screen"]}
    if kind == "answer":
        choices: list[JSONValue] = []
        ids: set[str] = set()
        for choice in _objects(action.get("choices"), "choices", *CHOICES):
            ident = choice.get("id")
            if not isinstance(ident, str) or not CHOICE.match(ident) or ident in ids:
                raise ValueError("Each choice has an id of its own: 1 to 32 lower-case letters, digits, _ and -.")
            ids.add(ident)
            choices.append({"id": ident, "label": _read_label(choice.get("label"))})
        return {"kind": kind, "choices": choices}
    url, label = action.get("url"), action.get("label")  # a link
    if link_host(url) is None:
        raise ValueError(
            f"url is an HTTPS address, in ASCII, of {LINK_LIMIT} bytes at most, without a user or a password."
        )
    return {"kind": kind, "url": url} if label is None else {"kind": kind, "url": url, "label": _read_label(label)}


def read_actions(value: JSONValue, kinds: tuple[str, ...]) -> list[JSONObject]:
    """1 to 3 buttons of `kinds`, an answer once at most (L-5.9-46)."""
    out: list[JSONObject] = []
    for action in _objects(value, "actions", 1, BUTTONS):
        if action.get("kind") not in kinds:
            raise ValueError("This server takes these buttons: " + ", ".join(kinds) + ".")
        out.append(_read_action(action))
    if sum(a["kind"] == "answer" for a in out) > 1:
        raise ValueError("A message asks for one answer at most.")
    return out


@dataclass(frozen=True)
class ReadParts:
    """The parts of a message, read."""

    display: str | None = None
    rich: list[JSONObject] | None = None
    image: str | None = None
    actions: list[JSONObject] | None = None


def read_parts(doc: JSONObject, offered: MessageParts, *, body: str, level: str, expires: str | None) -> ReadParts:
    """What an administrator's message holds beyond its text, of what this server offers; ValueError for the rest."""
    display, rich, image, actions = (doc.get(k) for k in ("display", "rich", "image", "actions"))
    for part, value, on in (
        ("display", display, offered.displays),
        ("rich", rich, offered.rich),
        ("image", image, offered.image),
        ("actions", actions, offered.actions),
    ):
        if value is not None and not on:
            raise ValueError(f"This server takes no {part} in a message.")
    if display is not None and (not isinstance(display, str) or display not in offered.displays):
        raise ValueError("display is one of " + ", ".join(offered.displays) + ".")
    if display in ENDED and expires is None:
        raise ValueError("A banner or a poster needs expires.")
    if level == "quiet" and display not in (None, "list"):
        raise ValueError("A quiet message stays in the list.")
    sha256 = image.get("sha256") if isinstance(image, dict) else None
    if image is not None and not (isinstance(sha256, str) and SHA256.match(sha256)):
        raise ValueError("image is {sha256}, that of an image sent before.")
    return ReadParts(
        display=display if isinstance(display, str) else None,
        rich=read_rich(rich, offered.rich, body) if rich is not None else None,
        image=sha256 if isinstance(sha256, str) else None,
        actions=read_actions(actions, offered.actions) if actions is not None else None,
    )


# An image, read from its structure without decoding a pixel.


def _png_size(data: bytes) -> tuple[int, int]:
    """(width, height) of a whole, still PNG: its chunks, their CRC, IEND last."""
    at, size, pixels = len(_PNG), None, False
    while True:
        length = int.from_bytes(data[at : at + 4], "big")
        kind, end = data[at + 4 : at + 8], at + 12 + length
        if len(kind) < 4 or end > len(data):
            raise ValueError("a PNG cut short")
        body = data[at + 8 : end - 4]
        if zlib.crc32(kind + body) != int.from_bytes(data[end - 4 : end], "big"):
            raise ValueError("a PNG chunk whose CRC is wrong")
        if (size is None) != (kind == b"IHDR"):
            raise ValueError("a PNG has one IHDR, its first chunk")
        if kind == b"IHDR":
            if length != 13:
                raise ValueError("an IHDR is 13 bytes")
            size = int.from_bytes(body[:4], "big"), int.from_bytes(body[4:8], "big")
        if kind == b"acTL":
            raise ValueError("an animated PNG")
        pixels = pixels or kind == b"IDAT"
        if kind == b"IEND":
            if not pixels or size is None:
                raise ValueError("a PNG without pixels")
            return size
        at = end


def _jpeg_size(data: bytes) -> tuple[int, int]:
    """(width, height) of a JPEG, from its frame header; its scan and its end marker must be there."""
    at, size = 2, None
    while True:
        if data[at : at + 1] != b"\xff":
            raise ValueError("a JPEG cut short, or not one")
        while data[at + 1 : at + 2] == b"\xff":  # fill bytes
            at += 1
        marker, length = data[at + 1 : at + 2], int.from_bytes(data[at + 2 : at + 4], "big")
        if not marker or length < 2 or at + 2 + length > len(data):
            raise ValueError("a JPEG cut short")
        if marker[0] in _FRAMES:
            if length < 8 or size is not None:
                raise ValueError("a JPEG has one frame header")
            size = int.from_bytes(data[at + 7 : at + 9], "big"), int.from_bytes(data[at + 5 : at + 7], "big")
        if marker[0] == 0xDA:  # the scan: what follows is pixels, up to the end marker
            if size is None or b"\xff\xd9" not in data[at + 2 + length :]:
                raise ValueError("a JPEG cut short")
            return size
        at += 2 + length


def read_image(data: bytes) -> tuple[str, int, int]:
    """(type, width, height) of an image a message may hold (L-5.9-36): a whole PNG or JPEG, not animated, 64x64 to
    1280x720 pixels; ValueError for another."""
    if data.startswith(_PNG):
        kind, (width, height) = "image/png", _png_size(data)
    elif data.startswith(b"\xff\xd8\xff"):
        kind, (width, height) = "image/jpeg", _jpeg_size(data)
    else:
        raise ValueError("neither a PNG nor a JPEG")
    (narrow, wide), (low, high) = IMAGE_SIDES
    if not (narrow <= width <= wide and low <= height <= high):
        raise ValueError(f"{width}x{height}: a message's image is {narrow}x{low} to {wide}x{high} pixels")
    return kind, width, height


__all__ = ["MessageParts", "ReadParts", "read_actions", "read_image", "read_parts", "read_rich"]
