"""One's own account and its activity (SPEC.md § 5.8), and messages with the administrators (§ 5.9): the toolkit
called directly, then the synchronous and the asynchronous clients over HTTP."""

from __future__ import annotations

import asyncio
import dataclasses
import itertools
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import lantern
from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport, doc, hello
from lantern import schema
from lantern.client import LanternClient, new_client_id
from lantern.models import ClientApp, MessageSubject, RatingCap
from lantern.server import (
    LanternApp,
    MemoryActivity,
    MemoryLibrary,
    MemoryMessages,
    MemoryRequests,
    MessageLimits,
    ServerRequest,
    SqliteActivity,
    SqliteMessages,
    Subject,
)
from lantern.server.activity import StoredActivity
from lantern.server.events import Recorded
from lantern.server.http import ProblemError
from test_server_auth import BASE, call, code
from test_server_auth import doc as read

ALL = ("library", "saves", "requests", "account", "messages")
GAME = "0100AB1200010000"
_ids = itertools.count(1)


def cid() -> str:
    return f"client-id-{next(_ids):010d}"


class Shelf:
    """A server with two accounts, `lea` and `noa`, each with a device, and an administrator, `ada`."""

    def __init__(self, library: MemoryLibrary | None = None, **options: Any) -> None:
        self.accounts = demo_accounts()
        self.app = make_lantern(library or build_library(), accounts=self.accounts, **options)
        self.tokens: dict[str, str] = {}
        self.ids: dict[str, str] = {}
        for name, scopes in (("lea", ALL), ("noa", ALL), ("ada", ("library", "admin"))):
            self.accounts.create_user(name, scopes)
            self.pair(name, f"{name}-console", scopes)

    def pair(self, user: str, device: str, scopes: Any = ALL, **more: Any) -> None:
        token, made = self.accounts.issue(user, device, scopes, **more)
        self.tokens[device] = token
        self.ids[device] = made.id

    def __call__(self, who: str, method: str, path: str, body: Any = None, **headers: Any) -> Any:
        token = self.tokens.get(who) or self.tokens[f"{who}-console"]
        return call(self.app, method, BASE + path, body=body, token=token, **headers)

    def write(self, who: str = "lea", text: str = "Hello", **more: Any) -> Any:
        return self(who, "POST", "/messages", {"schema": 1, "client_id": cid(), "body": text, **more})

    def answer(self, text: str = "Hello back", **more: Any) -> Any:
        return self("ada", "POST", "/admin/messages", {"schema": 1, "client_id": cid(), "body": text, **more})


# The account (SPEC.md § 5.8).


def test_the_account_and_what_each_scope_reads_of_it() -> None:
    """L-5.8-1, L-5.8-2"""
    shelf = Shelf()
    shelf.pair("lea", "phone", ("library",))
    whole = read(shelf("lea", "GET", "/account"))
    assert schema.validate("account", whole) == []
    assert whole["name"] == "lea" and whole["state"] == "active" and whole["scopes"] == list(ALL)
    assert whole["device"]["current"] is True and whole["device"]["device"] == "lea-console"
    assert whole["totals"] == {
        "devices": 2,
        "saves": 0,
        "requests": 0,
        "messages": 0,
        "unread": 0,
        "unread_quiet": 0,
        "telemetry": 0,
    }
    little = read(shelf("phone", "GET", "/account"))
    assert "scopes" not in little and little["totals"] == {} and little["device"]["scopes"] == ["library"]
    features = read(shelf("phone", "GET", ""))["features"]
    assert features["account"] == 1 and features["messages"] == 0
    assert code(shelf("phone", "GET", "/account/devices")) == "forbidden"
    assert code(shelf("phone", "GET", "/account/activity")) == "forbidden"
    assert code(call(shelf.app, "GET", BASE + "/account")) == "unauthorized"


def test_the_devices_are_the_accounts_own() -> None:
    """L-5.8-3, L-5.8-4: with when each came, to the minute, and the stricter of two rating caps."""
    shelf = Shelf()
    app = ClientApp(name="Paper Shelf", version="2.1.0")
    shelf.pair("lea", "phone", app=app, rating_cap=RatingCap(age=12))
    shelf.accounts.update_user("lea", rating_cap=RatingCap(age=7))
    page = read(shelf("lea", "GET", "/account/devices"))
    assert schema.validate("account-devices", page) == []
    assert {d["device"] for d in page["items"]} == {"lea-console", "phone"} and page["total"] == 2
    by_name = {d["device"]: d for d in page["items"]}
    assert "current" not in by_name["phone"] and by_name["lea-console"]["current"] is True
    assert by_name["phone"]["app"] == {"name": "Paper Shelf", "version": "2.1.0"}
    assert by_name["phone"]["rating_cap"]["age"] == 7 and "last_used" not in by_name["phone"]
    assert by_name["lea-console"]["last_used"].endswith(":00Z")
    assert not {"key", "remote", "address", "user"} & set(by_name["phone"])


@pytest.mark.parametrize(
    "bad", [{}, {"device": ""}, {"device": "  "}, {"device": "a\nb"}, {"device": "é" * 257}, {"device": 3}]
)
def test_a_name_that_is_not_one(bad: dict[str, Any]) -> None:
    """L-5.8-5"""
    assert code(Shelf()("lea", "PATCH", "/account/devices/current", {"schema": 1, **bad})) == "bad_request"


def test_renaming_the_device() -> None:
    shelf = Shelf()
    body = {"schema": 1, "device": "Living room", "app": {"name": "Paper Shelf", "version": "3"}}
    r = shelf("lea", "PATCH", "/account/devices/current", body)
    assert r.status == 200 and schema.validate("account-device", read(r)) == []
    assert read(r)["device"] == "Living room" and read(r)["app"]["version"] == "3" and read(r)["current"] is True
    assert read(r)["id"] == shelf.ids["lea-console"]
    assert read(shelf("lea", "GET", "/account"))["device"]["device"] == "Living room"


@pytest.mark.parametrize("frozen", [False, True])
def test_signing_out(frozen: bool) -> None:
    """L-5.8-6, L-5.8-7: the token at once, a frozen account's too; nothing else."""
    shelf = Shelf()
    shelf.pair("lea", "phone")
    if frozen:
        shelf.accounts.update_user("lea", state="frozen")
        assert code(shelf("lea", "GET", "/account")) == "account_frozen"
    assert shelf("lea", "DELETE", "/account/devices/current").status == 204
    assert code(shelf("lea", "DELETE", "/account/devices/current")) == "unauthorized"
    assert [d.device for d in shelf.accounts.devices("lea")] == ["phone"]
    assert code(call(shelf.app, "DELETE", BASE + "/account/devices/current")) == "unauthorized"


def test_the_activity_of_every_device() -> None:
    """L-5.8-10, L-5.8-11, L-5.8-14: a file read in two ranges once, a HEAD never, newest first."""
    shelf = Shelf()
    shelf.pair("lea", "phone")
    app = next(a for a in shelf.app.library.apps() if a.platform == "switch")
    file = app.file.split(BASE)[1]
    assert shelf("lea", "HEAD", file).status == 200
    assert read(shelf("lea", "GET", "/account/activity"))["items"] == []
    for part in ("bytes=0-3", "bytes=4-7"):
        assert shelf("lea", "GET", file, Range=part).status == 206
    asked = shelf("lea", "POST", "/requests", {"schema": 1, "platform": "switch", "title_id": "0500ABCDEF120000"})
    assert asked.status == 201
    shelf.app.revoke_device(shelf.ids["phone"])
    page = read(shelf("lea", "GET", "/account/activity"))
    assert schema.validate("account-activity", page) == []
    assert [i["kind"] for i in page["items"]] == ["signed_out", "request", "download"]
    assert page["items"][2]["title_id"] == app.title_id and page["items"][0]["device"] == "phone"
    assert read(shelf("noa", "GET", "/account/activity"))["items"] == []
    assert shelf("lea", "DELETE", "/account/activity").status == 204
    assert read(shelf("lea", "GET", "/account/activity"))["total"] == 0


def test_the_activity_goes_in_time_and_with_the_account() -> None:
    """L-5.8-12, L-5.8-13"""
    store = MemoryActivity()
    shelf = Shelf(activity=store, activity_days=2)
    assert read(shelf("lea", "GET", ""))["limits"]["activity_days"] == 2

    def add(days: int, **more: str) -> None:
        when = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        item = StoredActivity(id=f"a_{days}", user="lea", kind="download", time=when, device="x", device_id="d_x")
        store.add(dataclasses.replace(item, platform="switch", **more), "")  # type: ignore[arg-type]

    add(3, title_id=GAME)
    add(1, title_id="0500ABCDEF120000")
    assert [i["id"] for i in read(shelf("lea", "GET", "/account/activity"))["items"]] == ["a_1"]
    shelf.pair("lea", "child", rating_cap=RatingCap(age=3, unrated="hide"))
    assert read(shelf("child", "GET", "/account/activity"))["items"] == []  # what the cap hides stays hidden
    shelf.app.delete_account("lea")
    assert store.activity("lea", "") == []


def test_no_activity_is_kept_without_a_store() -> None:
    """L-5.8-12: the family is there, 0 days, an empty list."""
    app = LanternApp(build_library(), uid="6f1c2a8e-2b1d-4c3e-9f00-112233445566", name="n", accounts=demo_accounts())
    from test_server_auth import mira

    hello_doc = read(mira(app, "GET", BASE))
    assert hello_doc["limits"]["activity_days"] == 0 and hello_doc["features"]["account"] == 1
    assert hello_doc["features"]["messages"] == 0 and "message_size" not in hello_doc["limits"]
    assert call(app, "GET", BASE + "/messages").status == 404
    with pytest.raises(ValueError, match="accounts"):
        LanternApp(build_library(), uid=app.uid, name="n", messages=MemoryMessages())
    with pytest.raises(ValueError, match="activity_days"):
        LanternApp(build_library(), uid=app.uid, name="n", accounts=demo_accounts(), activity_days=91)


# Messages (SPEC.md § 5.9).


def test_a_conversation() -> None:
    """L-5.9-1, L-5.9-4, L-5.9-5, L-5.9-7, L-5.9-14: what each side sees of it."""
    shelf = Shelf()
    text = "Is Frostline Tales coming?\n<b>Thanks</b> \u202e!"
    sent = shelf.write(text=text, language="en", level="important", author="Ada", device="forged", announcement=True)
    assert sent.status == 201 and schema.validate("message", read(sent)) == []
    mine = read(sent)
    assert mine["body"] == text and mine["device"] == "lea-console" and mine["from"] == "account"
    assert not {"level", "author", "announcement", "read", "user"} & set(mine)
    back = read(shelf.answer("Next week.", user="lea", reply_to=mine["id"], author="Ada"))
    assert back["user"] == "lea" and back["level"] == "info" and "read" not in back
    page = read(shelf("lea", "GET", "/messages"))
    assert schema.validate("messages", page) == []
    assert [m["id"] for m in page["items"]] == [back["id"], mine["id"]] and page["unread"] == 1
    assert page["items"][0]["read"] is False and "user" not in page["items"][0]
    assert code(shelf("lea", "POST", "/messages/read", {"schema": 1})) == "bad_request"
    assert shelf("lea", "POST", "/messages/read", {"schema": 1, "up_to": back["id"]}).status == 204
    assert shelf("lea", "POST", "/messages/read", {"schema": 1, "up_to": mine["id"]}).status == 204  # never back
    assert read(shelf("lea", "GET", "/messages"))["unread"] == 0
    admin = read(shelf("ada", "GET", "/admin/messages"))
    assert schema.validate("admin-messages", admin) == []
    assert [m["user"] for m in admin["items"]] == ["lea", "lea"]
    assert read(shelf("ada", "GET", "/admin/messages?user=nobody"))["items"] == []
    assert read(shelf("noa", "GET", "/messages"))["items"] == []
    assert code(shelf("noa", "DELETE", f"/messages/{mine['id']}")) == "not_found"
    assert code(shelf("noa", "GET", "/admin/messages")) == "forbidden"
    assert code(shelf("ada", "GET", "/messages")) == "forbidden"


@pytest.mark.parametrize(
    ("change", "status", "word"),
    [
        ({"client_id": "short"}, 400, "bad_request"),
        ({"client_id": None}, 400, "bad_request"),
        ({"body": " \n "}, 400, "bad_request"),
        ({"body": "a\tb"}, 400, "bad_request"),
        ({"body": "a\x85b"}, 400, "bad_request"),
        ({"body": 3}, 400, "bad_request"),
        ({"body": "é" * 1025}, 413, "too_large"),
        ({"body": "a" * 5000}, 413, "too_large"),
        ({"language": "not a tag"}, 400, "bad_request"),
        ({"reply_to": "m_unknown"}, 400, "bad_request"),
        ({"subject": {"kind": "title", "platform": "switch"}}, 400, "bad_request"),
        ({"subject": {"kind": "title", "platform": "switch", "title_id": "zz"}}, 400, "bad_request"),
        ({"subject": "a game"}, 400, "bad_request"),
    ],
)
def test_a_message_refused(change: dict[str, Any], status: int, word: str) -> None:
    """L-5.9-6: its size in bytes of UTF-8, its form, what it names."""
    r = Shelf().write(**{"text": "Hello", **change} if "body" not in change else {"text": "", **change})
    assert (r.status, code(r)) == (status, word)


def test_the_longest_message() -> None:
    shelf = Shelf()
    assert read(shelf("lea", "GET", ""))["limits"]["message_size"] == 2048
    assert shelf.write(text="é" * 1024).status == 201


def test_a_message_sent_again() -> None:
    """L-5.9-9, L-5.9-10: one message, nothing counted; another content is a conflict."""
    shelf = Shelf(message_limits=MessageLimits(per_minute=2))
    again = {"client_id": cid()}
    first = shelf.write(**again)
    for _ in range(3):
        r = shelf.write(**again)
        assert r.status == 200 and read(r) == read(first)
    assert code(shelf.write(text="Else", **again)) == "conflict"
    assert shelf.write("noa", **again).status == 201  # another account's own
    assert shelf.write().status == 201
    late = shelf.write()
    assert late.status == 429 and code(late) == "slow_down" and int(late.headers["Retry-After"]) > 0  # L-5.9-13
    assert shelf.write(**again).status == 200


def test_an_announcement() -> None:
    """L-5.9-16, L-5.9-17: to those there are, removed by each for itself."""
    shelf = Shelf()
    soon = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    said = read(shelf.answer("Maintenance tonight", everyone=True, level="important", expires=soon))
    assert said["announcement"] is True and "user" not in said and said["expires"] == soon
    shelf.accounts.create_user("late", ALL)
    shelf.pair("late", "late-console")
    assert read(shelf("late", "GET", "/messages"))["items"] == []
    assert [m["id"] for m in read(shelf("noa", "GET", "/messages"))["items"]] == [said["id"]]
    assert shelf("lea", "DELETE", f"/messages/{said['id']}").status == 204
    assert code(shelf("lea", "DELETE", f"/messages/{said['id']}")) == "not_found"
    assert read(shelf("noa", "GET", "/messages"))["total"] == 1
    assert read(shelf("ada", "GET", "/admin/messages?user=noa"))["total"] == 0


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"user": "lea", "everyone": True},
        {"everyone": False},
        {"user": "nobody"},
        {"user": "lea", "level": "urgent"},
        {"user": "lea", "expires": "2020-01-01T00:00:00Z"},
        {"user": "lea", "expires": "tomorrow"},
        {"user": "lea", "author": "a\nb"},
        {"user": "lea", "author": "é" * 257},
        {"everyone": True, "reply_to": "m_x"},
        {"user": "lea", "display": "popup"},
        {"user": "lea", "image": {"url": "https://example.org/a.png"}},
        {"everyone": True, "targets": {}},
        {"user": "lea", "targeted": True},
    ],
)
def test_an_administrators_message_refused(bad: dict[str, Any]) -> None:
    assert code(Shelf().answer(**bad)) == "bad_request"


def test_a_subject_and_a_rating_cap() -> None:
    """L-5.9-12, L-5.9-20: a name for who may read it; nothing of a game the cap hides, in the library or not."""
    shelf = Shelf()
    shelf.pair("lea", "child", rating_cap=RatingCap(age=3, unrated="hide"))
    shelf.pair("lea", "mail", ("messages",))
    known = {"kind": "title", "platform": "switch", "title_id": GAME}
    unknown = {**known, "title_id": "0500ABCDEF120000"}
    named = read(shelf.write(subject=known))["subject"]
    assert named["name"] and {k: named[k] for k in known} == known
    assert read(shelf.write(subject=unknown))["subject"] == unknown
    later = shelf.write(subject={"kind": "album", "id": "x"})
    assert later.status == 201 and "subject" not in read(later)
    assert [m.get("subject") for m in read(shelf("child", "GET", "/messages"))["items"]] == [None, None, None]
    assert read(shelf("mail", "GET", "/messages"))["items"][2]["subject"] == known


def test_messages_are_erased_in_time_and_in_number() -> None:
    """L-5.9-19"""
    store = MemoryMessages()
    shelf = Shelf(messages=store, message_limits=MessageLimits(kept=2, days=1))
    for text in ("one", "two", "three"):
        shelf.write(text=text)
    assert [m["body"] for m in read(shelf("lea", "GET", "/messages"))["items"]] == ["three", "two"]
    old = dataclasses.replace(store.every()[0], id="m_old", client_id=cid(), created="2026-01-01T00:00:00Z")
    store.add(old)
    assert "m_old" not in {m["id"] for m in read(shelf("lea", "GET", "/messages"))["items"]}
    shelf.write()
    assert "m_old" not in {m.id for m in store.every()}
    shelf.app.delete_account("lea")
    assert list(store.every()) == []


def test_the_limits_go_to_who_writes_and_to_the_administrators() -> None:
    """L-5.9-18"""
    shelf = Shelf()
    shelf.pair("lea", "phone", ("library",))
    names = {"message_size", "messages_per_minute", "messages_per_day", "messages_kept", "message_days"}
    assert names <= set(read(shelf("lea", "GET", ""))["limits"])
    admin = read(shelf("ada", "GET", ""))
    assert names <= set(admin["limits"]) and admin["features"]["messages"] == 0
    assert not names & set(read(shelf("phone", "GET", ""))["limits"])
    for bad in ({"size": 500}, {"size": 5000}, {"per_minute": 0}, {"kept": 0}, {"days": 366}):
        with pytest.raises(ValueError, match="message limits"):
            MessageLimits(**bad)


def test_the_event_tells_each_only_what_it_may_know() -> None:
    """§ 18.2: never the text; one's own count; whose conversation, for the administrators alone."""
    shelf = Shelf()
    seen: list[Recorded] = []

    def events(who: str) -> list[dict[str, Any]]:
        request = ServerRequest("GET", BASE + "/events", {}, lantern.http.Headers({}), b"")
        request.headers["Authorization"] = f"Bearer {shelf.tokens[f'{who}-console']}"
        account = shelf.app.account(request)
        found = [shelf.app.visible(account, None, rec) for rec in seen]
        return [d for d in found if d is not None]

    emit = shelf.app.emit

    def spy(event: str, data: Any, **more: Any) -> Recorded | None:
        rec = emit(event, data, **more)
        assert rec is not None and event == "message"
        seen.append(rec)
        return rec

    shelf.app.emit = spy  # type: ignore[method-assign]
    wrote = read(shelf.write())
    assert events("lea") == [{"schema": 1, "id": wrote["id"], "from": "account", "unread": 0, "unread_quiet": 0}]
    assert events("ada") == [{"schema": 1, "id": wrote["id"], "from": "account", "user": "lea"}]
    assert events("noa") == []
    seen.clear()
    said = read(shelf.answer(everyone=True))
    assert events("noa") == [
        {"schema": 1, "id": said["id"], "from": "server", "level": "info", "unread": 1, "unread_quiet": 0}
    ]
    assert events("ada") == [{"schema": 1, "id": said["id"], "from": "server", "level": "info"}]
    seen.clear()
    shelf("lea", "POST", "/messages/read", {"schema": 1, "up_to": said["id"]})
    assert (
        events("lea") == [{"schema": 1, "unread": 0, "unread_quiet": 0}] and events("ada") == [] and events("noa") == []
    )


def test_a_servers_own_pages_write() -> None:
    shelf = Shelf()
    subject = Subject("title", "switch", GAME)
    made = shelf.app.write_message("Here it is", user="lea", subject=subject, author="Ada", by="ada")
    assert shelf.app.every_message("lea") == [made] and shelf.app.message_counts("lea") == (1, 1)
    with pytest.raises(ProblemError):
        shelf.app.write_message("To whom?")


def test_stores_in_files_survive(tmp_path: Path) -> None:
    for _ in range(2):
        with SqliteMessages(tmp_path / "m.db") as messages, SqliteActivity(tmp_path / "a.db") as activity:
            shelf = Shelf(messages=messages, activity=activity)
            shelf.write()
            shelf.app.revoke_device(shelf.ids["lea-console"])
            counts = shelf.app.message_counts("lea")[0], len(shelf.app.activity_of("lea"))
    assert counts == (2, 2)


# The clients.


def live(kind: str, use: Callable[[str, LanternApp], None], **options: Any) -> None:
    pytest.importorskip(kind)
    if kind == "fastapi":
        pytest.importorskip("uvicorn")
    app = make_lantern(build_library(), accounts=demo_accounts(), requests=MemoryRequests(), **options)
    with serve(kind, app) as url:
        use(url, app)


@pytest.mark.parametrize("kind", ["flask", "fastapi"])
def test_the_client(kind: str) -> None:
    """L-5.8-8, L-5.9-8"""

    def use(url: str, app: LanternApp) -> None:
        with LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            me = c.account()
            assert me.name == "mira" and me.device.current is True
            app_now = ClientApp(name="Paper Shelf", version="2")
            assert c.update_current_device(device="Den", app=app_now).app == app_now
            assert [d.device for d in c.iter_account_devices(page_size=1) if d.current] == ["Den"]
            c.request_title("0500ABCDEF120000")
            assert [i.kind for i in c.iter_account_activity()] == ["request"]
            assert c.account_activity().total == 1
            c.erase_activity()
            assert c.account_activity().items == []
            draft = new_client_id()
            subject = MessageSubject(kind="title", platform="switch", title_id=GAME)
            sent = c.send_message("Hello", client_id=draft, language="en", subject=subject)
            assert c.send_message("Hello", client_id=draft, language="en", subject=subject) == sent
            with pytest.raises(lantern.Conflict):
                c.send_message("Else", client_id=draft)
            answer = c.send_admin_message("Hi", client_id=new_client_id(), user="mira", reply_to=sent.id, author="Ada")
            assert [m.id for m in c.iter_messages(page_size=1)] == [answer.id, sent.id]
            assert c.messages().unread == 1
            c.mark_messages_read(answer.id)
            assert c.messages().unread == 0
            c.remove_message(sent.id)
            assert [m.id for m in c.messages().items] == [answer.id]
            assert len(list(c.iter_admin_messages(user="mira"))) == 2 and c.admin_messages().total == 2
            assert c.server_icon() is not None
            assert c.sign_out() is True
            assert c.core.pipeline.credentials is None and c.core.pipeline.signer is None
            with pytest.raises(lantern.Unauthorized):
                c.account()

    live(kind, use)


def test_the_asynchronous_client() -> None:
    pytest.importorskip("httpx")
    from lantern.client import AsyncLanternClient

    async def run(url: str) -> None:
        async with AsyncLanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            assert (await c.account()).name == "mira"
            assert (await c.update_current_device(device="Den")).device == "Den"
            assert [d.current async for d in c.iter_account_devices() if d.device == "Den"] == [True]
            assert (await c.account_devices()).total >= 1  # type: ignore[operator]
            await c.request_title("0500ABCDEF120000")
            assert [i.kind async for i in c.iter_account_activity()] == ["request"]
            await c.erase_activity()
            assert (await c.account_activity()).items == []
            sent = await c.send_message("Hello", client_id=new_client_id())
            said = await c.send_admin_message("Hi all", client_id=new_client_id(), everyone=True, level="important")
            assert [m.id async for m in c.iter_messages()] == [said.id, sent.id]
            await c.mark_messages_read(said.id)
            assert (await c.messages()).unread == 0
            await c.remove_message(said.id)
            assert (await c.admin_messages(user="mira")).total == 1
            assert len([m async for m in c.iter_admin_messages()]) == 2
            assert await c.server_icon() is not None
            assert await c.sign_out() is True
            assert c.core.pipeline.credentials is None

    live("flask", lambda url, app: asyncio.run(run(url)))


@pytest.mark.parametrize(
    ("answer", "gone"),
    [
        (doc(204), True),
        (doc(401, {"schema": 1, "status": 401, "code": "unauthorized", "title": "t", "type": "x"}), True),
        (doc(401, {"schema": 1, "status": 401, "code": "signature_expired", "title": "t", "type": "x"}), False),
        (doc(404, {"schema": 1, "status": 404, "code": "not_found", "title": "t", "type": "x"}), False),
        (None, False),
    ],
)
def test_signing_out_forgets_whatever_the_answer(answer: Any, gone: bool) -> None:
    """L-5.8-8, L-5.8-9: the server is asked even at `features.account` 0; True only when no access is left."""

    def server(request: Any) -> Any:
        if request.url.endswith("/.well-known/lantern"):
            return doc(200, hello())
        assert request.method == "DELETE" and request.url.endswith("/v1/account/devices/current")
        assert request.headers["Authorization"] == "Bearer et_secret"
        if answer is None:
            raise lantern.TransportError("cut")
        return answer if answer[0] != 204 else (204, {}, b"")

    c = LanternClient("https://lantern.example.org/", transport=FakeTransport(server), token="et_secret")
    assert c.sign_out() is gone
    assert c.core.pipeline.credentials is None


def test_what_a_client_refuses_before_it_sends() -> None:
    def server(request: Any) -> Any:
        assert request.url.endswith("/.well-known/lantern")
        return doc(200, hello(limits={"message_size": 512}))

    c = LanternClient("https://lantern.example.org/", transport=FakeTransport(server), token="et_secret")
    c.handshake()
    fine = new_client_id()
    calls: list[Callable[[], object]] = [
        lambda: c.send_message(" ", client_id=fine),
        lambda: c.send_message("a\tb", client_id=fine),
        lambda: c.send_message("é" * 257, client_id=fine),
        lambda: c.send_message("a", client_id="short"),
        lambda: c.send_admin_message("a", client_id=fine),
        lambda: c.send_admin_message("a", client_id=fine, user="lea", everyone=True),
        lambda: c.send_admin_message("a", client_id=fine, everyone=True, reply_to="m_1"),
        c.update_current_device,
        lambda: c.update_current_device(device="a\nb"),
    ]
    for one in calls:
        with pytest.raises(ValueError):
            one()


def test_an_activity_of_a_later_version_is_skipped() -> None:
    """L-5.8-10"""
    items = [{"id": f"a_{k}", "kind": k, "time": "2026-12-22T09:00:00Z", "device": "Den"} for k in ("played", "save")]

    def server(request: Any) -> Any:
        if request.url.endswith("/.well-known/lantern"):
            return doc(200, hello())
        return doc(200, {"schema": 1, "items": items, "next": None})

    c = LanternClient("https://lantern.example.org/", transport=FakeTransport(server), token="et_secret")
    assert [i.kind for i in c.iter_account_activity()] == ["save"]
