"""Messages between an account and the administrators (SPEC.md § 5.9): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import re
import secrets
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime

from lantern import ratings
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import MessageRead
from lantern.limits import NAME, STRING_CAPS, printable
from lantern.profiles import title_id_ok
from lantern.server.accounts import parse_time, utc
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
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
from lantern.server.messages import CLIENT_ID, LEVELS, StoredMessage, Subject, new_message_id
from lantern.server.pairing import slow_down
from lantern.vocabulary import HOMEBREW_ID, PLATFORM, WORD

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


#: The parts of an administrator's message that this toolkit does not take yet, so does not announce, and what no
#: administrator writes (L-5.9-49): refused, never dropped in silence (L-5.9-26).
UNTAKEN = ("display", "rich", "image", "actions", "targeted", "targets")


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
        self, draft: StoredMessage, *, view: Callable[[], Iterable[StoredMessage]], to: Sequence[str] = ()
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
            kept = store.add(draft, to)
            if kept.id != draft.id:  # another process kept it meanwhile
                return replayed(kept)
            store.trim(draft.user, self.message_limits.kept)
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
    ) -> StoredMessage:
        """Writes as the administrators do, for a server's own pages: to the account `user`, or to `everyone`. `by` is
        the administrator's account when there is one: it is never shown; `author` is the name they sign with. The
        account's devices and the admins' get the event (§ 18.2). ProblemError as the route answers."""
        doc: JSONObject = {
            "client_id": client_id or secrets.token_urlsafe(18),
            "body": body,
            "user": user,
            "everyone": True if everyone else None,
            "level": level,
        }
        for key, value in (("language", language), ("reply_to", reply_to), ("expires", expires), ("author", author)):
            if value is not None:
                doc[key] = value
        if subject is not None:
            key = "title_id" if subject.kind == "title" else "homebrew"
            doc["subject"] = {"kind": subject.kind, "platform": subject.platform, key: subject.ident}
        return self._write_as_server(doc, by)[0]

    def _write_as_server(self, doc: JSONObject, by: str) -> tuple[StoredMessage, bool]:
        assert self.accounts is not None
        if other := next((k for k in UNTAKEN if doc.get(k) is not None), None):
            raise bad_request(f"This server takes no {other} in a message (SPEC.md § 5.9).")
        user, everyone, level = _text(doc, "user"), doc.get("everyone"), doc.get("level") or "info"
        if everyone not in (None, True) or (user is None) != (everyone is True):
            raise bad_request("Give user, an account's name, or everyone: true, and not both (SPEC.md § 5.9).")
        if user is not None and self.accounts.user(user) is None:
            raise bad_request(f"No account named {user[:64]}.")
        if level not in LEVELS:
            raise bad_request("level is info or important.")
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
        draft = draft.administered(str(level), expires, author)
        to = [u.name for u in self.accounts.users()] if user is None else [user]
        kept, new = self._keep_message(
            draft, view=lambda: self._message_store().every(user), to=to if user is None else ()
        )
        if new:
            self._message_event(to, kept)
        return kept, new

    # What is read.

    def _message_event(self, users: Sequence[str], message: StoredMessage | None = None) -> None:
        """The event `message` (SPEC.md § 18.2): of a new one, or of what is read or removed alone; with each
        account's own count, which visible() gives to it alone. Never the text."""
        data: JSONObject = {"schema": SCHEMA}
        if message is not None:
            data.update({"id": message.id, "from": message.sender})
        data["unread"] = {u: self.message_counts(u)[1] for u in users}
        self.emit("message", data, user=message.user if message is not None else None)

    def _subject_doc(self, account: Account, subject: Subject) -> JSONObject | None:
        """A subject as this caller sees it: with its name when the library has it and the caller may read it
        (L-5.9-12); None when a rating cap would hide it, or would if the library had it (L-5.9-20)."""
        if subject.kind == "title":
            name = self.title_name(subject.platform, subject.ident)
            hidden = self.hides(account)(subject.platform, subject.ident)
            doc: JSONObject = {"kind": "title", "platform": subject.platform, "title_id": subject.ident}
        else:
            entry = self.homebrew_named(subject.platform, subject.ident)
            name = entry.name if entry is not None else None
            hidden = ratings.hidden(entry.ratings if entry is not None else None, account.rating_cap)
            doc = {"kind": "homebrew", "platform": subject.platform, "homebrew": subject.ident}
        if account.rating_cap is not None and (hidden or name is None):
            return None
        if name is not None and "library" in account.scopes:
            doc["name"] = name
        return doc

    def _message_doc(self, account: Account, m: StoredMessage, *, admin: bool, read: int = 0) -> JSONObject:
        """A message as its account sees it, or, `admin`, as the administrators do: with whose conversation it is,
        and without what the account read."""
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
            doc["level"] = m.level or "info"
            if not admin:
                doc["read"] = m.seq <= read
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
        read = 0 if admin else self._message_store().read_up_to(self.owner(account))
        items: list[JSONValue] = [self._message_doc(account, m, admin=admin, read=read) for m in page.items]
        return {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next}

    def h_messages(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        user = self.owner(account)
        if request.method != "POST":
            with self._messages_lock:
                doc = self._message_page(
                    request, account, self.messages_of(user), self.cursors.scope("messages", user), admin=False
                )
                doc["unread"] = self.message_counts(user)[1]
            return json_response(request, doc)
        # level, expires, author, announcement and device are not the account's to give (L-5.9-4, L-5.9-11).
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
            raise bad_request(f"up_to is the id of the last message read: {e}") from None
        if doc.up_to is None:
            raise bad_request("up_to is the id of the last message read.")
        user = self.owner(account)
        with self._messages_lock:
            changed = self._message_store().mark_read(user, self._message_in_view(user, doc.up_to).seq)
        if changed:
            self._message_event([user])
        return _no_content(request)

    def h_message_delete(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        user = self.owner(account)
        with self._messages_lock:
            self._message_store().hide(user, self._message_in_view(user, args[0]).id)
        self._message_event([user])
        return _no_content(request)

    def h_admin_messages(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if request.method != "POST":
            user = request.query.get("user")
            with self._messages_lock:
                scope = self.cursors.scope("admin-messages", user)
                doc = self._message_page(request, account, self.every_message(user), scope, admin=True)
            return json_response(request, doc)
        kept, new = self._write_as_server(read_document(request, caps=_CAPS), self.owner(account))
        return json_response(
            request, {"schema": SCHEMA, **self._message_doc(account, kept, admin=True)}, 201 if new else 200
        )
