"""A server's icon (SPEC.md § 4.2, `about.icon`), checked from its bytes without decoding it, by the server that
gives it (L-4.2-13) and by the client that shows it (L-4.2-15). Test vectors: `vectors/server-icon.json`.

`LanternClient.server_icon()` reads and checks it. An icon proves nothing about the server: a client never shows
it as a verification (L-4.2-16)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from lantern._generated.models import MessageImage, ServerIcon
from lantern.digest import sha256_hex

__all__ = ["ICON_LIMIT", "ICON_SIDES", "IconProblem", "ImageShape", "icon_problem", "image_shape", "picture_problem"]

#: The largest icon, in bytes, and its smallest and largest side, in pixels.
ICON_LIMIT = 256 * 1024
ICON_SIDES = (64, 512)

#: The first thing wrong with an icon, in the order a client looks.
IconProblem = Literal["size", "sha256", "type", "animated", "dimensions"]


@dataclass(frozen=True)
class ImageShape:
    """What an image's first bytes say of it."""

    type: str
    width: int
    height: int
    animated: bool


def _png(data: bytes) -> ImageShape | None:
    if data[8:16] != b"\0\0\0\rIHDR" or len(data) < 24:
        return None
    at, animated = 8, False
    while data[at + 4 : at + 8] not in (b"", b"IDAT", b"IEND"):  # an APNG's acTL comes before its pixels
        animated = animated or data[at + 4 : at + 8] == b"acTL"
        at += 12 + int.from_bytes(data[at : at + 4], "big")
    return ImageShape("image/png", int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big"), animated)


def _jpeg(data: bytes) -> ImageShape | None:
    at = 2
    while at + 9 <= len(data) and data[at] == 0xFF:
        marker = data[at + 1]
        if marker == 0xFF:  # a fill byte
            at += 1
            continue
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):  # the frame's header
            height, width = int.from_bytes(data[at + 5 : at + 7], "big"), int.from_bytes(data[at + 7 : at + 9], "big")
            return ImageShape("image/jpeg", width, height, False)
        at += 2 + int.from_bytes(data[at + 2 : at + 4], "big")
    return None


def image_shape(data: bytes) -> ImageShape | None:
    """The type and size of an image, read from its headers; None when it is neither a PNG nor a JPEG."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return _png(data)
    if data[:3] == b"\xff\xd8\xff":
        return _jpeg(data)
    return None


def picture_problem(said: ServerIcon | MessageImage, data: bytes, limit: int) -> IconProblem | ImageShape:
    """The first thing wrong with the bytes `data` of an image a document describes, its dimensions apart; its shape
    when nothing is."""
    if len(data) != said.size or len(data) > limit:
        return "size"
    if sha256_hex(data) != said.sha256:
        return "sha256"
    shape = image_shape(data)
    if shape is None or shape.type != said.type:
        return "type"
    return "animated" if shape.animated else shape


def icon_problem(icon: ServerIcon, data: bytes) -> IconProblem | None:
    """The first thing wrong with the bytes `data` an icon's address gave, before anything decodes them; None when
    a client may show it. With a problem it shows something of its own, and no error."""
    found = picture_problem(icon, data, ICON_LIMIT)
    if not isinstance(found, ImageShape):
        return found
    if not (found.width == found.height == icon.width and ICON_SIDES[0] <= found.width <= ICON_SIDES[1]):
        return "dimensions"
    return None
