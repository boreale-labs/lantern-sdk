"""The sources of a grant: mirrors that ask for one (SPEC.md § 19.7).

A server names them in the answer to a grant, in the order to try them, for
this caller at this moment. What a client decides about them is here, without
any I/O: which it may try, over which connection it sends the grant, what it
does of an answer, and which it takes when it measures several. A source is
trusted for nothing: the size, the SHA-256 and the chunk index are the
server's, and the server is always the last source.

`LanternClient.download_from()` does all of it; `LanternApp(sources=…)` names
them. Test vectors: vectors/sources.json.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Literal, Protocol

from lantern._base import JSONObject, JSONValue
from lantern.grants import MIRRORS_LIMIT, mirror_ok
from lantern.vocabulary import SHA256

#: The sources of a grant at most (SPEC.md § 13), and those a client measures at most (§ 19.7, L-19.7-20).
SOURCES_LIMIT = MIRRORS_LIMIT
MEASURED_LIMIT = 3
#: How busy a mirror is, as its server says it.
LOADS: tuple[str, ...] = ("low", "medium", "high")
#: A source that lied is not tried again for another file before this many seconds (L-19.7-10).
LIAR_SECONDS = 3600
#: A client changes for a faster source at most once in this many seconds (L-19.7-22).
CHANGE_SECONDS = 60

After = Literal["keep", "drop", "grant", "next"]


class _Source(Protocol):
    url: str
    spki: str | None
    load: str | None


def usable_sources(value: JSONValue) -> list[JSONObject]:
    """Of a grant answer's `sources`, those a client may try, in their order (L-19.7-5): an address of a mirror's
    form (§ 19.2) and an `spki`, when there is one, of 64 digits of lower-case hex, with HTTPS. The others are
    skipped, one with a wrong `spki` never read as one without; [] for anything that is not a list. A `load` this
    library does not know is dropped, and its source kept."""
    out: list[JSONObject] = []
    for s in value[:SOURCES_LIMIT] if isinstance(value, list) else []:
        if not isinstance(s, dict):
            continue
        url = s.get("url")
        if not isinstance(url, str) or not mirror_ok(url):
            continue
        if "spki" in s:
            spki = s["spki"]
            if not (isinstance(spki, str) and SHA256.match(spki) and url.lower().startswith("https:")):
                continue
        out.append({k: v for k, v in s.items() if k != "load" or v in LOADS})
    return out


def source_trusted(source: _Source, presented: str | None, vouched: bool) -> bool:
    """Whether the grant may go to `source` over this connection (L-19.7-6): `presented` is the fingerprint of
    the certificate it shows (None over plain HTTP), `vouched` whether the CA store accepts it for that name. An
    `spki` stands in for the CA store; without one, the store alone decides, and nobody is asked (L-19.7-18)."""
    if source.url.lower().startswith("http:"):
        return True
    return presented == source.spki if source.spki is not None else vouched


def after_source(status: int | None, intact: bool | None = None) -> After:
    """What a client does of a source's answer: "keep" the bytes; "drop" them and the source (L-19.7-9); ask its
    server once for a new "grant", which may have expired; or go on with the "next" one, the server last
    (L-19.7-11). `status` is None when it did not answer or stopped, `intact` whether the chunk or the file
    matched its SHA-256."""
    if status in (200, 206):
        return "keep" if intact else "drop"
    return "grant" if status == 403 else "next"


def choose_source(loads: Sequence[str | None], rates: Sequence[float | None]) -> int | None:
    """The place of the source a client that measures reads from (L-19.7-21): `rates` are the bytes per second of
    the first ones (three at most), None for one that failed, `loads` what the server says of each. The first
    that answers, unless others are at least twice as fast and not under a high load: then the fastest. None when
    all failed."""
    answered = {i: rate for i, rate in enumerate(rates[:MEASURED_LIMIT]) if rate is not None}
    if not answered:
        return None
    first = min(answered)
    faster = [i for i, rate in answered.items() if i != first and rate >= 2 * answered[first] and loads[i] != "high"]
    return max(faster, key=lambda i: answered[i], default=first)


def grant_header(grant: str) -> Mapping[str, str]:
    """All a source or a peer gets of the client's server: the grant, alone (L-19.1-2, L-19.7-7)."""
    return {"Lantern-Grant": grant}


__all__ = [
    "CHANGE_SECONDS",
    "LIAR_SECONDS",
    "LOADS",
    "MEASURED_LIMIT",
    "SOURCES_LIMIT",
    "After",
    "after_source",
    "choose_source",
    "grant_header",
    "source_trusted",
    "usable_sources",
]
