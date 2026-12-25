"""Links from a web site (SPEC.md § 24): the two pages a site may open on a person's own server, without an account, a
token or a request to it.

A server that has them reads their address with `read_title_link()` and `read_share_link()`, and shares with the
origins its owner allows alone, `shared_titles()` being the one message it sends:

    LanternApp(…, pages=("title",))                     # says so in the handshake; the server's own site has the page
    asked = read_title_link(query)                      # None: a 400 that repeats nothing of the query

What those pages owe (nothing changed by being opened, a value of the session in each form, `frame-ancestors 'none'`,
no Access-Control-Allow-Origin, half a second before a button works) is in SPEC.md § 24.1 and § 24.2: they have the
session of the server's own pages, which this library does not.

A site keeps `server_address()` of what a person types, opens `title_link()` or `share_link()` on a click, and takes
from the window's message what `read_shared_titles()` gives. Test vectors: `vectors/links.json`."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote

from lantern._base import SCHEMA, JSONObject, JSONValue
from lantern.pickups import TITLES_LIMIT
from lantern.profiles import served, title_id_ok
from lantern.vocabulary import PLATFORM

__all__ = [
    "PAGES",
    "SHARED_LIMIT",
    "SHARE_PATH",
    "TITLE_PATH",
    "ShareLink",
    "SharedTitles",
    "TitleLink",
    "read_share_link",
    "read_shared_titles",
    "read_title_link",
    "server_address",
    "share_link",
    "shared_titles",
    "site_origin_ok",
    "title_link",
]

#: The pages a site may link to, as the handshake's `pages` names them, and their paths at the origin's root.
PAGES: tuple[str, ...] = ("title", "share")
TITLE_PATH, SHARE_PATH = "/.well-known/lantern-title", "/.well-known/lantern-share"
#: The title ids of a shared list, at most.
SHARED_LIMIT = 50_000

_STATE = re.compile(r"[A-Za-z0-9_-]{22,64}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = rf"{_LABEL}(?:\.{_LABEL})*|\[[0-9a-f:.]+\]"
_ORIGIN = re.compile(rf"(https?)://({_HOST})(?::([1-9][0-9]{{0,4}}))?")
_TYPED = re.compile(r"([A-Za-z]+)://([^/?#\\@\s]+)/?")
_LOOPBACK = ("127.0.0.1", "localhost", "[::1]")


@dataclass(frozen=True)
class TitleLink:
    """What a server takes of the address of a game's page: the platform and its ids, 1 to 8, and nothing else."""

    platform: str
    title_ids: tuple[str, ...]


@dataclass(frozen=True)
class ShareLink:
    """What a server takes of the address of the page that shares the list of games."""

    platform: str
    origin: str
    state: str


@dataclass(frozen=True)
class SharedTitles:
    """The list a site was sent: a memory of what the person's server had, not an answer (L-24.3-8)."""

    title_ids: tuple[str, ...]
    complete: bool


def _origin_ok(text: str, *, loopback: bool) -> bool:
    """An https origin as a browser writes it; with `loopback`, one of http on this machine too, for tests."""
    m = _ORIGIN.fullmatch(text)
    if m is None or (m[3] is not None and (int(m[3]) > 65535 or m[3] == {"https": "443", "http": "80"}[m[1]])):
        return False
    return m[1] == "https" or (loopback and m[2] in _LOOPBACK)


def site_origin_ok(origin: str) -> bool:
    """Whether `origin` is a web site's, as a browser writes it (`https://games.example.org`): what a server's owner may
    put in the list of those it shares with (L-24.2-1). `http` for this machine alone, for tests."""
    return _origin_ok(origin, loopback=True)


# A server's side.


def _fields(query: str) -> dict[str, str]:
    """The parameters of a query as the browser sent it; none when one is given twice or cannot be read."""
    try:
        pairs = parse_qsl(query, keep_blank_values=True, errors="strict", max_num_fields=32)
    except ValueError:
        return {}
    found = dict(pairs)
    return found if len(found) == len(pairs) else {}


def read_title_link(query: str) -> TitleLink | None:
    """The platform and the ids of `/.well-known/lantern-title?<query>`; None for a 400 (L-24.1-1). The query is the
    one received, before any decoding."""
    given = _fields(query)
    platform, ids = given.get("platform", ""), given.get("title_id", "").split(",")
    if not PLATFORM.match(platform) or not served(platform) or len(ids) > TITLES_LIMIT or len(set(ids)) != len(ids):
        return None
    return TitleLink(platform, tuple(ids)) if all(title_id_ok(platform, i) for i in ids) else None


def read_share_link(query: str) -> ShareLink | None:
    """What `/.well-known/lantern-share?<query>` asks; None for a 400. Whether the server shares with that origin is
    its owner's list, to compare it with whole."""
    given = _fields(query)
    platform, origin, state = given.get("platform", ""), given.get("origin", ""), given.get("state", "")
    if not PLATFORM.match(platform) or not served(platform) or not site_origin_ok(origin):
        return None
    return ShareLink(platform, origin, state) if _STATE.fullmatch(state) else None


def shared_titles(link: ShareLink, title_ids: Sequence[str]) -> JSONObject:
    """The one message of the page that shares (L-24.2-4), to post to `link.origin` as its exact target once the person
    pressed the button. `title_ids`: the games this person may see, the last added first; the first 50,000 are sent."""
    ids: list[JSONValue] = [*dict.fromkeys(title_ids)]
    return {
        "schema": SCHEMA,
        "lantern": "titles",
        "state": link.state,
        "platform": link.platform,
        "title_ids": ids[:SHARED_LIMIT],
        "complete": len(ids) <= SHARED_LIMIT,
    }


# A site's side.


def server_address(typed: str) -> str | None:
    """The origin a site keeps of the address a person types (L-24.3-2): `https`, a host, a port if need be; None for
    another scheme, a user, a path, a query or a fragment. A name of other letters than ASCII's is refused: write its
    `xn--` form, as a browser does."""
    text = typed.strip()
    m = _TYPED.fullmatch(text if "://" in text else "https://" + text)
    if m is None or not text.isascii() or m[1].lower() != "https":
        return None
    origin = "https://" + m[2].lower().removesuffix(":443")
    return origin if _origin_ok(origin, loopback=False) else None


def title_link(server: str, platform: str, title_ids: Sequence[str]) -> str:
    """The address of a game's page on `server` (what server_address() gave), for a link with
    `rel="noopener noreferrer"`. `title_ids`: the game's, 1 to 8, one per region."""
    if not (0 < len(title_ids) <= TITLES_LIMIT and all(title_id_ok(platform, i) for i in title_ids)):
        raise ValueError(f"title_ids are 1 to {TITLES_LIMIT} title ids of {platform}")
    return f"{server}{TITLE_PATH}?platform={quote(platform, safe='')}&title_id={','.join(title_ids)}"


def share_link(server: str, platform: str, origin: str, state: str) -> str:
    """The address of the page that shares the list with the site `origin`. `state`: 22 to 64 letters, digits, `_` and
    `-`, drawn at random for this time (`secrets.token_urlsafe(16)`)."""
    if not _STATE.fullmatch(state):
        raise ValueError("state is 22 to 64 letters, digits, '_' and '-', drawn at random")
    return f"{server}{SHARE_PATH}?platform={quote(platform, safe='')}&origin={quote(origin, safe='')}&state={state}"


def read_shared_titles(
    data: JSONValue, origin: str, from_window: bool, *, server: str, platform: str, state: str
) -> SharedTitles | None:
    """What a site takes of a window's message, or None when it drops it whole (L-24.3-4, L-24.3-5). `origin` is the
    message's, `from_window` whether its source is the window the site opened; `server`, `platform` and `state` are
    those it opened it with."""
    if not from_window or origin != server or not isinstance(data, dict):
        return None
    schema, ids, complete = data.get("schema"), data.get("title_ids"), data.get("complete")
    said = (data.get("lantern"), data.get("state"), data.get("platform"))
    if isinstance(schema, bool) or schema != SCHEMA or said != ("titles", state, platform):
        return None
    if not isinstance(complete, bool) or not isinstance(ids, list) or len(ids) > SHARED_LIMIT or not served(platform):
        return None
    found = [i for i in ids if isinstance(i, str) and title_id_ok(platform, i)]
    if len(found) != len(ids) or len(set(found)) != len(found):
        return None
    return SharedTitles(tuple(found), complete)
