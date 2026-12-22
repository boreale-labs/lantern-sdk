"""What a message of a server may hold beyond its text (SPEC.md § 5.9), for the client that shows it: how much to show,
its text in blocks, its image, its buttons. Nothing here draws or opens anything. Test vectors: `vectors/messages.json`.

    seen = shown(message, Abilities(actions=("open_title", "answer", "link"), screens=("downloads",), most="banner"))
    if seen.display == "banner":
        ...

`body` is always the whole text: a part that is not known, not wanted or not well formed is left out, never the text
(L-5.9-28). Show `body`, `author` and every text of `rich` as plain text (L-5.9-21)."""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Literal

from lantern._base import JSONObject, JSONValue
from lantern._generated.models import Message, MessageAction, MessageBlock, MessageImage
from lantern.icon import IconProblem, ImageShape, picture_problem

__all__ = [
    "ACTION_KINDS",
    "DISPLAYS",
    "IMAGE_LIMIT",
    "IMAGE_SIDES",
    "LEVELS",
    "LINK_LIMIT",
    "SCREENS",
    "SEEN_AT_ONCE",
    "Abilities",
    "Shown",
    "link_host",
    "message_image_problem",
    "plain_rich",
    "shown",
]

#: The levels of a server's message: `quiet` counts in no badge.
LEVELS = ("quiet", "info", "important")
#: The ways to be shown, from the least to the most.
DISPLAYS = ("list", "brief", "banner", "poster")
#: The kinds of buttons, and the screens `open_screen` opens.
ACTION_KINDS = ("open_title", "open_homebrew", "get_title", "open_screen", "answer", "link")
SCREENS = ("updates", "downloads", "requests", "account", "telemetry")
#: The largest image, in bytes, and the smallest and largest width and height, in pixels.
IMAGE_LIMIT = 512 * 1024
IMAGE_SIDES = ((64, 1280), (64, 720))
#: The most ids one request says were seen.
SEEN_AT_ONCE = 100
#: The longest address of a link, in bytes.
LINK_LIMIT = 512
#: HTTPS, in ASCII, no user or password, a host that is a name or an address (L-5.9-45).
_LINK = re.compile(r"https://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?")


def link_host(url: object) -> str | None:
    """The host of a link, in lower case and with its port when it has one, to show beside its label before anything
    opens (L-5.9-44). None for an address of another form: show no button for it (L-5.9-45)."""
    found = _LINK.fullmatch(url) if isinstance(url, str) and len(url) <= LINK_LIMIT else None
    return found[1].lower() + (found[2] or "") if found is not None else None


def _runs(holder: JSONValue) -> str | None:
    """The texts of a block's runs, one after another; None when they are not runs."""
    runs = holder.get("runs") if isinstance(holder, dict) else None
    if not isinstance(runs, list):
        return None
    texts = [run.get("text") if isinstance(run, dict) else None for run in runs]
    return "".join(t for t in texts if isinstance(t, str)) if all(isinstance(t, str) for t in texts) else None


def plain_rich(rich: Sequence[MessageBlock | JSONObject]) -> str | None:
    """The plain text of a message's blocks (L-5.9-34): what an administrator's app writes as `body`. None when a block
    is of a kind that is not known, or not well formed: show `body` in place of them all (L-5.9-35)."""
    out: list[str] = []
    for block in rich:
        doc = block.to_json() if isinstance(block, MessageBlock) else block
        kind, items = doc.get("kind"), doc.get("items")
        if kind in ("heading", "paragraph"):
            lines = [_runs(doc)]
        elif kind == "list" and isinstance(items, list):
            lines = [None if (text := _runs(item)) is None else "- " + text for item in items]
        else:
            return None
        known = [line for line in lines if line is not None]
        if len(known) != len(lines):
            return None
        out.append("\n".join(known))
    return "\n\n".join(out)


def message_image_problem(image: MessageImage, data: bytes) -> IconProblem | None:
    """The first thing wrong with the bytes `data` of a message's image, before anything decodes them (L-5.9-38); None
    when a client may show it. With a problem it shows the message without it, and no error.
    `LanternClient.message_image()` reads and checks it."""
    found = picture_problem(image, data, IMAGE_LIMIT)
    if not isinstance(found, ImageShape):
        return found
    (narrow, wide), (low, high) = IMAGE_SIDES
    size = (found.width, found.height)
    if size != (image.width, image.height) or not (narrow <= size[0] <= wide and low <= size[1] <= high):
        return "dimensions"
    return None


@dataclass(frozen=True)
class Abilities:
    """What an app can do with a message, now. `actions`: the kinds of buttons it has, without `get_title` when it
    downloads nothing; `screens`: those it has, for this device and this user; `most`: the most its user lets this
    server show, `banner` until they allow a poster for it (L-5.9-30); `opening`: whether the app is opening, the only
    moment for a poster; `playing`: whether a game runs, and nothing is shown over it (L-5.9-32)."""

    actions: Collection[str] = ()
    screens: Collection[str] = ()
    most: str = "banner"
    opening: bool = False
    playing: bool = False


@dataclass(frozen=True)
class Shown:
    """What to show of a message. `level`: `info` for one that is not known; `badge`: whether it counts among the
    unread ones; `display`: how, at most; `text`: whether to show its blocks or its `body`; `actions`: the places in
    `message.actions` of the buttons to show; `stop`: whether to say that telemetry chose it, and lead to stopping
    that (L-5.9-50)."""

    level: str
    badge: bool
    display: str
    text: Literal["rich", "body"]
    actions: tuple[int, ...]
    stop: bool


def shown(message: Message, abilities: Abilities) -> Shown:
    """What an app shows of a message of the server: never more than the message asks, nor than its user allows
    (L-5.9-29)."""
    level = message.level if message.level in LEVELS and message.level is not None else "info"
    unread, rank = not message.read, DISPLAYS.index
    if level == "quiet" or not unread or abilities.playing:
        display = "list"
    else:
        asked = message.display if message.display in DISPLAYS and message.display is not None else "brief"
        display = min(asked, abilities.most if abilities.most in DISPLAYS else "banner", key=rank)
    if display == "poster" and not abilities.opening:
        display = "banner"
    if rank(display) > rank("brief") and message.expires is None:
        display = "brief"
    return Shown(
        level=level,
        badge=unread and level != "quiet",
        display=display,
        text="rich" if message.rich is not None and plain_rich(message.rich) is not None else "body",
        actions=tuple(n for n, a in enumerate(message.actions or ()) if _usable(a, abilities)),
        stop=message.targeted is True,
    )


def _usable(action: MessageAction, abilities: Abilities) -> bool:
    """Whether to show a button (L-5.9-42, L-5.9-45)."""
    if action.kind not in ACTION_KINDS or action.kind not in abilities.actions:
        return False
    if action.kind == "open_screen":
        screen = action.extra.get("screen")
        return screen in SCREENS and screen in abilities.screens
    return action.kind != "link" or link_host(action.extra.get("url")) is not None
