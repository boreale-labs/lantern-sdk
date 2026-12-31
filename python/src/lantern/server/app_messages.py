"""Messages between an account and the administrators (SPEC.md § 5.9): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import dataclasses
import re
import secrets
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime

from lantern import ratings
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import MessageAnswer, MessageRead
from lantern.digest import sha256_hex
from lantern.http import Headers
from lantern.limits import NAME, STRING_CAPS, printable
from lantern.messages import SEEN_AT_ONCE
from lantern.profiles import title_id_ok
from lantern.server.accounts import parse_time, utc
from lantern.server.app_base import AppBase
from lantern.server.app_common import IMMUTABLE, _no_content
from lantern.server.files import FileRef, file_response
from lantern.server.http import (
    BODY_LIMIT,
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    read_document,
)
from lantern.server.library import Account
from lantern.server.message_parts import read_image, read_parts
from lantern.server.messages import (
    CLIENT_ID,
    Recipient,
    StoredImage,
    StoredMessage,
    Subject,
    Target,
    new_message_id,
)
from lantern.server.pairing import slow_down
from lantern.server.telemetry import StoredTelemetry
from lantern.vocabulary import HOMEBREW_ID, PLATFORM, SHA256, WORD

_LANGUAGE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*\Z")
#: A body above `limits.message_size` answers 413, not § 13's 400: its size is read here, not there.
_CAPS = {**STRING_CAPS, "body": BODY_LIMIT}


def _subject(value: JSONValue) -> Subject | None:
    """The subject a message is given: its form alone is checked, never whether the library has it (L-5.9-12). None
    for a kind of a later version, left out while the message goes; 400 for one not of its form."""
    if value is None:
        return None
    if isinstance(value, dict):
        kind, platform = value.get("kind"), value.get("platform")
        if isinstance(platform, str) and PLATFORM.match(platform):
            title_id, homebrew = value.get("title_id"), value.get("homebrew")
            if kind == "title" and isinstance(title_id, str) and title_id_ok(platform, title_id):
                return Subject(kind, platform, title_id)
            if kind == "homebrew" and isinstance(homebrew, str) and HOMEBREW_ID.match(homebrew):
                return Subject(kind, platform, homebrew)
        if isinstance(kind, str) and WORD.match(kind) and kind not in ("title", "homebrew"):
            return None
    raise bad_request("subject is {kind: title, platform, title_id} or {kind: homebrew, platform, homebrew}.")


def _text(doc: JSONObject, key: str) -> str | None:
    value = doc.get(key)
    if value is not None and not isinstance(value, str):
        raise bad_request(f"{key} is a text.")
    return value


#: The most consoles a message names, the most its document may.
_TARGETS = 64


def _this_minute() -> str:
    """When an answer or a view came: to the minute."""
    return utc(datetime.now(UTC).replace(second=0))


def _administered_doc(
    body: str,
    *,
    language: str | None,
    subject: Subject | None,
    level: str,
    expires: str | None,
    author: str | None,
    display: str | None,
    rich: Sequence[JSONObject] | None,
    image: str | None,
    actions: Sequence[JSONObject] | None,
) -> JSONObject:
    """What an administrator's message says, as their request would give it, without whom it is for."""
    doc: JSONObject = {"body": body, "level": level}
    for key, value in (("language", language), ("expires", expires), ("author", author)):
        if value is not None:
            doc[key] = value
    doc.update(display=display, image={"sha256": image} if image is not None else None)
    doc.update(rich=[*rich] if rich is not None else None, actions=[*actions] if actions is not None else None)
    if subject is not None:
        key = "title_id" if subject.kind == "title" else "homebrew"
        doc["subject"] = {"kind": subject.kind, "platform": subject.platform, key: subject.ident}
    return doc


class MessageRoutes(AppBase):
    """The routes of messages (SPEC.md § 5.9)."""

    # What is written.

    def _draft(self, doc: JSONObject, *, sender: str, by: str, user: str | None) -> StoredMessage:
        """A message as its writer gives it, what the administrators alone may say left out; 400 or 413 when its
        text is not one (L-5.9-6)."""
        client_id, body, language = _text(doc, "client_id"), _text(doc, "body"), _text(doc, "language")
        if client_id is None or not CLIENT_ID.match(client_id):
            raise bad_request("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.")
        if body is None or not body.strip() or any(unicodedata.category(c) == "Cc" and c != "\n" for c in body):
            raise bad_request("body is a plain text, not blank, its only control character the line feed.")
        size = self.message_limits.size
        if len(body.encode()) > size:
            raise ProblemError(413, "too_large", f"A message is {size} bytes of UTF-8 at most.")
        if language is not None and not _LANGUAGE.match(language):
            raise bad_request("language is a language tag, such as fr or pt-BR.")
        return StoredMessage(
            id=new_message_id(),
            sender=sender,
            by=by,
            user=user,
            client_id=client_id,
            created=utc(),
            body=body,
            language=language,
            reply_to=_text(doc, "reply_to"),
            subject=_subject(doc.get("subject")),
        )

    def _keep_message(
        self,
        draft: StoredMessage,
        *,
        view: Callable[[], Iterable[StoredMessage]],
        to: Sequence[str] = (),
        targets: Sequence[Target] | None = None,
    ) -> tuple[StoredMessage, bool]:
        """(the message kept, whether it is new). The same `client_id` again gives the one already kept, and counts
        for nothing (L-5.9-9); with another content, 409 (L-5.9-10)."""
        store = self._message_store()

        def replayed(old: StoredMessage) -> tuple[StoredMessage, bool]:
            if not old.same_content(draft):
                raise ProblemError(409, "conflict", "This client_id is another message's (SPEC.md § 5.9).")
            return old, False

        with self._messages_lock:
            self._purge_messages(now=True)
            old = store.find(draft.sender, draft.by, draft.client_id)
            if old is not None:
                return replayed(old)
            if draft.reply_to is not None and all(m.id != draft.reply_to for m in view()):
                raise bad_request("reply_to is a message of this conversation (SPEC.md § 5.9).")
            if draft.sender == "account":  # all its devices together (L-5.9-13)
                wait = max(self._message_minute.wait(draft.by), self._message_day.wait(draft.by))
                if wait:
                    limits = self.message_limits
                    raise slow_down(wait, f"At most {limits.per_minute} messages a minute and {limits.per_day} a day.")
                self._message_minute.record(draft.by)
                self._message_day.record(draft.by)
            try:
                kept = store.add(draft, to, targets)
            except LookupError:
                raise bad_request("image names an image sent before: send its bytes first (SPEC.md § 5.9).") from None
            if kept.id != draft.id:  # another process kept it meanwhile
                return replayed(kept)
            store.trim(draft.user, self.message_limits.kept)
            self._sweep_message_images()
        return kept, True

    def write_message(
        self,
        body: str,
        *,
        user: str | None = None,
        everyone: bool = False,
        by: str = "",
        client_id: str | None = None,
        language: str | None = None,
        reply_to: str | None = None,
        subject: Subject | None = None,
        level: str = "info",
        expires: str | None = None,
        author: str | None = None,
        display: str | None = None,
        rich: Sequence[JSONObject] | None = None,
        image: str | None = None,
        actions: Sequence[JSONObject] | None = None,
    ) -> StoredMessage:
        """Writes as the administrators do, for a server's own pages: to the account `user`, or to `everyone`. `by` is
        the administrator's account when there is one: it is never shown; `author` is the name they sign with. The
        account's devices and the admins' get the event (§ 18.2). `display`, `rich`, `image` and `actions` are of the
        text's form, `image` being what keep_message_image() gave, and only of what `message_parts` offers.
        ProblemError as the route answers."""
        doc = _administered_doc(
            body,
            language=language,
            subject=subject,
            level=level,
            expires=expires,
            author=author,
            display=display,
            rich=rich,
            image=image,
            actions=actions,
        )
        doc.update(client_id=client_id or secrets.token_urlsafe(18), user=user, everyone=True if everyone else None)
        if reply_to is not None:
            doc["reply_to"] = reply_to
        return self._write_as_server(doc, by)[0]

    def write_to_consoles(
        self,
        body: str,
        consoles: Iterable[StoredTelemetry],
        *,
        by: str = "",
        client_id: str | None = None,
        language: str | None = None,
        subject: Subject | None = None,
        level: str = "info",
        expires: str | None = None,
        author: str | None = None,
        display: str | None = None,
        rich: Sequence[JSONObject] | None = None,
        image: str | None = None,
        actions: Sequence[JSONObject] | None = None,
    ) -> list[StoredMessage]:
        """Writes to the accounts of the `consoles` chosen by their telemetry, as write_message() does, for a server's
        own pages: one message for each account, by name, that says it was chosen and for which consoles (L-5.9-48).

        `consoles` are entries that `telemetry.entries(use="messages")` gave: that use is the only agreement to be
        chosen. One that stopped it since, or agreed anew, is left out, and an account with none left gets nothing
        (L-5.9-51): count what is given back. The same `client_id` again gives the same messages, and writes those that
        a cut kept from being written."""
        if self.telemetry is None:
            raise ValueError("write_to_consoles() needs telemetry, a store")
        assert self.accounts is not None
        send, by_user = client_id or secrets.token_urlsafe(18), dict[str, list[StoredTelemetry]]()
        if not CLIENT_ID.match(send):
            raise bad_request("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.")
        for e in consoles:
            by_user.setdefault(e.user, []).append(e)
        out: list[StoredMessage] = []
        for user, asked in sorted(by_user.items()):
            doc = _administered_doc(
                body,
                language=language,
                subject=subject,
                level=level,
                expires=expires,
                author=author,
                display=display,
                rich=rich,
                image=image,
                actions=actions,
            )
            doc.update(client_id=sha256_hex(f"{send}\n{user}".encode()), user=user)
            with self.telemetry.chosen(user, asked) as chosen:
                if chosen and self.accounts.user(user) is not None:
                    targets = [Target(e.console, e.homebrew, e.device) for e in chosen]
                    out.append(self._write_as_server(doc, by, targets)[0])
        return out

    def _write_as_server(
        self, doc: JSONObject, by: str, targets: Sequence[Target] | None = None
    ) -> tuple[StoredMessage, bool]:
        with self._underway.work():
            return self._write_message(doc, by, targets)

    def _write_message(self, doc: JSONObject, by: str, targets: Sequence[Target] | None) -> tuple[StoredMessage, bool]:
        assert self.accounts is not None
        if "targeted" in doc or "targets" in doc:  # L-5.9-49
            raise bad_request("A message says that telemetry chose it when this server chose by it (SPEC.md § 5.9).")
        user, everyone, level = _text(doc, "user"), doc.get("everyone"), doc.get("level") or "info"
        if everyone not in (None, True) or (user is None) != (everyone is True):
            raise bad_request("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).")
        if user is not None and self.accounts.user(user) is None:
            raise bad_request(f"No account named {user[:64]}.")
        levels = self.message_parts.levels
        if not isinstance(level, str) or level not in levels:
            raise bad_request("level is one of " + ", ".join(levels) + ".")
        author, expires = _text(doc, "author"), _text(doc, "expires")
        if author is not None:
            author = author.strip()
            if not author or "\n" in author or printable(author, NAME) != author:
                raise bad_request("author is the name to sign with, 512 bytes at most, without control characters.")
        if expires is not None:
            when = parse_time(expires)
            if when is None or when <= datetime.now(UTC):
                raise bad_request("expires is an RFC 3339 time in the future.")
            expires = utc(when)
        draft = self._draft(doc, sender="server", by=by, user=user)
        if user is None and draft.reply_to is not None:
            raise bad_request("An announcement answers no one: no reply_to with everyone (SPEC.md § 5.9).")
        try:
            parts = read_parts(doc, self.message_parts, body=draft.body, level=level, expires=expires)
        except ValueError as e:
            raise bad_request(f"{e} (SPEC.md § 5.9)") from None
        draft = dataclasses.replace(
            draft.administered(level, expires, author),
            display=parts.display,
            rich=parts.rich,
            image=parts.image,
            actions=parts.actions,
        )
        to = [u.name for u in self.accounts.users()] if user is None else [user]
        kept, new = self._keep_message(
            draft, view=lambda: self._message_store().every(user), to=to if user is None else (), targets=targets
        )
        if new:
            self._message_event(to, kept)
        return kept, new

    def keep_message_image(self, data: bytes) -> str:
        """Keeps an image for the messages to come, for a day at least, and gives its SHA-256, by which a message names
        it (L-5.9-36). ProblemError 413 above `message_parts.image` bytes, 400 for what is not a PNG or a JPEG, whole,
        not animated, of 64x64 to 1280x720 pixels, 404 when no image is offered."""
        most = self.message_parts.image
        if self.messages is None or not most:
            raise not_found("This server takes no image in a message.")
        if len(data) > most:
            raise ProblemError(413, "too_large", f"An image is {most} bytes at most here.")
        try:
            kind, width, height = read_image(data)
        except ValueError as e:
            raise bad_request(f"Not an image a message may hold: {e}.") from None
        image = StoredImage(sha256_hex(data), kind, width, height, len(data))
        with self._messages_lock:
            self.messages.keep_image(image, data, utc())
        return image.sha256

    def message_recipients(self, message_id: str) -> list[Recipient]:
        """Whom a message of the server was written to, of the accounts there still are, by name: their answers, and
        what those that agreed say they saw. ProblemError 404 for another message. For a server's own pages: never show
        as "not seen" an account that does not share its views (L-5.9-59)."""
        assert self.accounts is not None
        with self._messages_lock:
            if not any(m.id == message_id and m.sender == "server" for m in self.every_message()):
                raise not_found("No such message of the server.")
            found = self._message_store().recipients(message_id)
        return [r for r in found if self.accounts.user(r.user) is not None]

    # What is read.

    def _message_event(self, users: Sequence[str], message: StoredMessage | None = None) -> None:
        """The event `message` (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each
        account's own count, which visible() gives to it alone. Never the text."""
        data: JSONObject = {"schema": SCHEMA}
        if message is not None:
            data.update({"id": message.id, "from": message.sender})
            if message.sender == "server":
                data["level"] = self._level(message)
        totals = {u: self._message_totals(u) for u in users}
        data["unread"] = {u: unread for u, (_, unread, _) in totals.items()}
        if self.message_parts.quiet:
            data["unread_quiet"] = {u: quiet for u, (_, _, quiet) in totals.items()}
        self.emit("message", data, user=message.user if message is not None else None)

    def _subject_doc(self, account: Account, subject: Subject) -> JSONObject | None:
        """A subject as this caller sees it: with its name when the library has it and the caller may read it
        (L-5.9-12); None when a rating cap would hide it, or would if the library had it (L-5.9-20)."""
        if subject.kind == "title":
            name = self.title_name(subject.platform, subject.ident)
            hidden, view = self.caps(account)(subject.platform, subject.ident), self.view_of(account)
            if view is not None and not view.title(subject.platform, subject.ident):
                name = None  # as of a game the library does not have
            doc: JSONObject = {"kind": "title", "platform": subject.platform, "title_id": subject.ident}
        else:
            entry, view = self.homebrew_named(subject.platform, subject.ident), self.view_of(account)
            if entry is not None and view is not None and not view.homebrew(entry):
                entry = None
            name = entry.name if entry is not None else None
            hidden = ratings.hidden(entry.ratings if entry is not None else None, account.rating_cap)
            doc = {"kind": "homebrew", "platform": subject.platform, "homebrew": subject.ident}
        if account.rating_cap is not None and (hidden or name is None):
            return None
        # A suspended access reads its messages as one without the scope library (L-5.11-10).
        if name is not None and "library" in account.scopes and account.state != "frozen":
            doc["name"] = name
        return doc

    def _level(self, m: StoredMessage) -> str:
        """The level given of a message of the server: `info` for one that is not announced (L-5.9-25)."""
        return m.level if m.level is not None and m.level in self.message_parts.levels else "info"

    def _action_doc(self, account: Account, action: JSONObject) -> JSONObject | None:
        """A button as this caller sees it, with the name of what it opens; None when a rating cap hides that
        (L-5.9-20)."""
        ident = action.get("homebrew", action.get("title_id"))
        if ident is None:
            return dict(action)
        kind = "homebrew" if "homebrew" in action else "title"
        found = self._subject_doc(account, Subject(kind, str(action["platform"]), str(ident)))
        if found is None:
            return None
        return {**action, "name": found["name"]} if "name" in found else dict(action)

    def _parts_doc(self, account: Account, m: StoredMessage, chosen: str | None) -> JSONObject:
        """What a message holds beyond its text, of what this server announces now (L-5.9-25)."""
        offered = self.message_parts
        out: JSONObject = {}
        if m.display is not None and m.display in offered.displays:
            out["display"] = m.display
        if m.rich is not None and len(m.rich) <= offered.rich:
            out["rich"] = [*m.rich]
        image = self._message_store().image(m.image) if m.image is not None and offered.image else None
        if image is not None:
            out["image"] = {
                "url": f"{self.base}/v1/messages/images/{image.sha256}",
                "sha256": image.sha256,
                "type": image.type,
                "width": image.width,
                "height": image.height,
                "size": image.size,
            }
        actions: list[JSONValue] = []
        for action in m.actions or ():
            if account.state == "frozen" and action["kind"] not in ("answer", "link"):  # L-5.11-10
                continue
            doc = self._action_doc(account, action) if action["kind"] in offered.actions else None
            if doc is not None:
                if doc["kind"] == "answer" and chosen is not None:
                    doc["chosen"] = chosen
                actions.append(doc)
        if actions:
            out["actions"] = actions
        return out

    def _message_doc(
        self,
        account: Account,
        m: StoredMessage,
        *,
        admin: bool,
        read: int = 0,
        chosen: str | None = None,
        targets: Sequence[Target] | None = None,
    ) -> JSONObject:
        """A message as its account sees it, or, `admin`, as the administrators do: with whose conversation it is,
        and without what the account read. `chosen`: the account's own answer; `targets`: the consoles it was chosen
        for by telemetry, None when it was not."""
        doc: JSONObject = {"id": m.id, "from": m.sender, "created": m.created, "body": m.body}
        for key, value in (
            ("author", m.author),
            ("language", m.language),
            ("reply_to", m.reply_to),
            ("expires", m.expires),
            ("device", m.device),
        ):
            if value is not None:
                doc[key] = value
        if m.user is None:
            doc["announcement"] = True
        elif admin:
            doc["user"] = m.user
        if m.sender == "server":
            doc["level"] = self._level(m)
            if not admin:
                doc["read"] = m.seq <= read
            doc.update(self._parts_doc(account, m, chosen))
            if targets is not None:  # each console once, whichever of its apps it was chosen by
                doc["targeted"] = True
                devices: dict[str, str] = {}
                for t in targets:
                    devices.setdefault(t.console, t.device)
                if devices:
                    doc["targets"] = [{"console": c, "device": d} for c, d in [*devices.items()][:_TARGETS]]
        subject = self._subject_doc(account, m.subject) if m.subject is not None else None
        if subject is not None:
            doc["subject"] = subject
        return doc

    def _message_page(
        self, request: ServerRequest, account: Account, found: Sequence[StoredMessage], scope: str, *, admin: bool
    ) -> JSONObject:
        """The newest first."""
        page = self.cursors.page(
            found, lambda m: (-m.seq,), size=self._size(request), cursor=request.query.get("cursor"), scope=scope
        )
        store, user = self._message_store(), self.owner(account)
        read = 0 if admin else store.read_up_to(user)
        chosen: Mapping[str, str] = {} if admin else store.answers(user)
        targets = store.targets(None if admin else user)
        items: list[JSONValue] = [
            self._message_doc(account, m, admin=admin, read=read, chosen=chosen.get(m.id), targets=targets.get(m.id))
            for m in page.items
        ]
        return {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next}

    def h_messages(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        user = self.owner(account)
        if request.method != "POST":
            if self.telemetry is not None:  # before the lock: see _unchosen()
                self.telemetry.settle(user)
            with self._messages_lock:
                doc = self._message_page(
                    request, account, self.messages_of(user), self.cursors.scope("messages", user), admin=False
                )
                _, doc["unread"], quiet = self._message_totals(user)
                if quiet is not None:
                    doc["unread_quiet"] = quiet
            return json_response(request, doc)
        # level, expires, author, announcement, device and the parts beyond a text are not the account's to give
        # (L-5.9-4, L-5.9-11).
        draft = self._draft(read_document(request, caps=_CAPS), sender="account", by=user, user=user)
        kept, new = self._keep_message(draft.sent_from(account.device_name), view=lambda: self.messages_of(user))
        if new:
            self._message_event([user], kept)
        return json_response(
            request, {"schema": SCHEMA, **self._message_doc(account, kept, admin=False)}, 201 if new else 200
        )

    def _message_in_view(self, user: str, message_id: str) -> StoredMessage:
        found = next((m for m in self.messages_of(user) if m.id == message_id), None)
        if found is None:
            raise not_found("No such message.")
        return found

    def h_messages_read(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        try:
            doc = MessageRead.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"up_to is the id of the last message read, seen the ids of those seen: {e}") from None
        if doc.up_to is None and doc.seen is None:
            raise bad_request("Give up_to, the id of the last message read, seen, the ids of those seen, or both.")
        if doc.seen is not None and not 1 <= len(doc.seen) <= SEEN_AT_ONCE:
            raise bad_request(f"seen lists 1 to {SEEN_AT_ONCE} ids of messages.")
        user, store, changed = self.owner(account), self._message_store(), False
        with self._messages_lock:
            if doc.up_to is not None:
                changed = store.mark_read(user, self._message_in_view(user, doc.up_to).seq)
            # An id that is not of a message of the server in the view is ignored: it may have gone since (L-5.9-57)
            if doc.seen is not None and self.message_parts.views and store.shares_views(user):
                mine = {m.id for m in self.messages_of(user) if m.sender == "server"}
                store.saw(user, mine & set(doc.seen), _this_minute())
        if changed:
            self._message_event([user])
        return _no_content(request)

    def h_message_answer(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The account's answer, the last one for all its devices (L-5.9-46)."""
        try:
            choice = MessageAnswer.from_json(read_document(request), "the body").choice
        except DocumentError as e:
            raise bad_request(f"choice is the id of one of the message's choices: {e}") from None
        user = self.owner(account)
        with self._messages_lock:
            m = self._message_in_view(user, args[0])
            asked = next((a for a in m.actions or () if a["kind"] == "answer"), None)
            if asked is None or "answer" not in self.message_parts.actions:
                raise bad_request("This message asks for no answer.")
            choices = asked["choices"]
            if not isinstance(choices, list) or all(isinstance(c, dict) and c["id"] != choice for c in choices):
                raise bad_request("choice is the id of one of the message's choices.")
            changed = self._message_store().answer(user, m.id, choice, _this_minute())
        if changed:
            self._message_event([user])  # `chosen` changed for its other devices
        return _no_content(request)

    def h_message_image(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """A message's image, for an account whose view holds a message with it, and for an admin (L-5.9-37). Reading
        it is no view, and nothing is kept of it (L-5.9-39)."""
        store, sha256 = self._message_store(), args[0]
        with self._messages_lock:
            seen = "admin" in account.scopes or any(m.image == sha256 for m in self.messages_of(self.owner(account)))
            image = store.image(sha256) if seen else None
            data = store.image_data(sha256) if image is not None else None
        if image is None or data is None:
            raise not_found("No such image.")
        file = FileRef("", image.size, image.sha256, image.type, data)
        if file.etag in [t.strip().removeprefix("W/") for t in (request.header("If-None-Match") or "").split(",")]:
            response = ServerResponse(304, Headers({"ETag": file.etag}))
        else:
            response = file_response(request, file)
        response.headers["Cache-Control"] = "private, " + IMMUTABLE
        return response

    def h_admin_message_image(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if not SHA256.match(args[0]):
            raise not_found("Not a SHA-256.")
        if len(request.body) <= self.message_parts.image and sha256_hex(request.body) != args[0]:
            raise bad_request("These bytes have another SHA-256.")
        self.keep_message_image(request.body)
        return _no_content(request)

    def h_admin_message_recipients(
        self, request: ServerRequest, account: Account, args: Sequence[str]
    ) -> ServerResponse:
        docs: list[JSONObject] = []
        for r in self.message_recipients(args[0]):
            doc: JSONObject = {"user": r.user}
            if self.message_parts.views:
                doc["views"] = r.views  # and never "not seen" for who does not share them (L-5.9-59)
                if r.views and r.seen is not None:
                    doc["seen"] = r.seen
            if r.choice is not None and r.answered is not None:
                doc["answer"] = {"choice": r.choice, "time": r.answered}
            docs.append(doc)
        return self._admin_page(
            request, docs, self.cursors.scope("admin-message-recipients", args[0]), lambda d: (str(d["user"]),)
        )

    def h_message_delete(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        user = self.owner(account)
        with self._messages_lock:
            self._message_store().hide(user, self._message_in_view(user, args[0]).id)
        self._message_event([user])
        return _no_content(request)

    def h_admin_messages(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if request.method != "POST":
            user = request.query.get("user")
            if self.telemetry is not None:
                self.telemetry.settle()
            with self._messages_lock:
                scope = self.cursors.scope("admin-messages", user)
                doc = self._message_page(request, account, self.every_message(user), scope, admin=True)
            return json_response(request, doc)
        kept, new = self._write_as_server(read_document(request, caps=_CAPS), self.owner(account))
        return json_response(
            request, {"schema": SCHEMA, **self._message_doc(account, kept, admin=True)}, 201 if new else 200
        )
