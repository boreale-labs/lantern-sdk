"""What a server says of itself in its handshake (SPEC.md § 4.2, `about`): its provider, a text, an icon, its
website and the page where a person signs in to their account.

    LanternApp(…, about=ServerAbout(provider="Camille", text={"en": "The family's shelf.", "fr": "L'étagère."},
                                    icon=Path("shelf.png").read_bytes()))

It is public, with or without a token (L-4.2-11): put in it only what the server's owner chose to publish
(L-4.2-12)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from urllib.parse import urlsplit

from lantern._generated.models import About, ServerIcon, Website
from lantern.icon import ICON_LIMIT, ICON_SIDES, icon_problem, image_shape
from lantern.limits import NAME, STRING, printable
from lantern.server.files import FileRef

__all__ = ["ICON_EXTENSIONS", "ServerAbout", "Text", "in_language", "language_of"]

ICON_EXTENSIONS = {"image/png": "png", "image/jpeg": "jpg"}

#: A text of the server's: one string, in the server's `language`, or one by language.
Text = str | Mapping[str, str]


def _https(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme == "https" and bool(parts.hostname) and parts.username is None and len(url) <= STRING
    except ValueError:
        return False


def language_of(text: Text, wanted: Sequence[str], default: str) -> str:
    """The language a text is given in to a caller that accepts `wanted`, the best first (L-2.2-1): one it has, the
    same tag or the same first part (`fr` for `fr-CA`), else English, else `default`, else its first."""
    if isinstance(text, str):
        return default
    have = {tag.lower(): tag for tag in text}
    for tag in (t.lower() for t in wanted):
        found = have.get(tag) or next((v for k, v in have.items() if k.split("-")[0] == tag.split("-")[0]), None)
        if found is not None:
            return found
    return next((tag for tag in ("en", default) if tag in text), next(iter(text)))


def in_language(text: Text, language: str) -> str:
    """The text in `language`, or in the first it has when it lacks it."""
    if isinstance(text, str):
        return text
    return text.get(language) or next(iter(text.values()))


@dataclass(frozen=True)
class ServerAbout:
    """The server's `about`; ValueError for a field that is not as SPEC.md § 4.2 asks. `icon` is the bytes of a PNG or
    a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at most (L-4.2-13); `website` and
    `account_url` are HTTPS."""

    provider: str | None = None
    text: Text | None = None
    icon: bytes | None = None
    website: str | None = None
    account_url: str | None = None

    def __post_init__(self) -> None:
        if self.provider is not None and (
            not self.provider.strip() or "\n" in self.provider or printable(self.provider, NAME) != self.provider
        ):
            raise ValueError(f"about.provider: {NAME} bytes at most, without control characters")
        texts = [self.text] if isinstance(self.text, str) else list((self.text or {}).values())
        if self.text is not None and (not texts or any(not t or printable(t, STRING) != t for t in texts)):
            raise ValueError(f"about.text: {STRING} bytes at most in each language, without control characters")
        for name, url in (("website", self.website), ("account_url", self.account_url)):
            if url is not None and not _https(url):
                raise ValueError(f"about.{name} is an HTTPS address")
        if self.icon is not None:
            described = self.icon_document("")
            if described is None or icon_problem(described, self.icon) is not None:
                raise ValueError(
                    f"about.icon is a PNG or a JPEG, not animated, square, of {ICON_SIDES[0]} to {ICON_SIDES[1]} "
                    f"pixels a side and {ICON_LIMIT} bytes at most"
                )

    @cached_property
    def icon_file(self) -> FileRef | None:
        """The icon as served."""
        shape = image_shape(self.icon) if self.icon is not None else None
        return FileRef.of_bytes(self.icon, shape.type) if self.icon is not None and shape is not None else None

    def icon_document(self, url: str) -> ServerIcon | None:
        """`about.icon`, at the address `url`."""
        file = self.icon_file
        shape = image_shape(self.icon) if self.icon is not None else None
        if file is None or shape is None:
            return None
        return ServerIcon(url=url, sha256=file.sha256, type=shape.type, width=shape.width, size=file.size)

    def icon_name(self) -> str | None:
        """The icon's name in its address: its SHA-256 and its extension (L-4.2-14)."""
        file = self.icon_file
        return f"{file.sha256}.{ICON_EXTENSIONS[file.content_type]}" if file is not None else None

    def document(self, icon_url: str, language: str) -> About:
        """The handshake's `about`, its text in `language`."""
        return About(
            provider=self.provider,
            text=in_language(self.text, language) if self.text is not None else None,
            icon=self.icon_document(icon_url),
            website=Website(url=self.website, external=True) if self.website is not None else None,
            account_url=self.account_url,
        )
