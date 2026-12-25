"""What a message holds beyond its text (SPEC.md § 5.9): its level, its blocks, its image, its buttons, its answers and
what was seen of it. The specification's vectors, the toolkit called directly, then the clients over HTTP."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import lantern
from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport, doc, hello
from lantern import messages as shown_by
from lantern import schema
from lantern.client import AsyncLanternClient, LanternClient, new_client_id
from lantern.digest import sha256_hex
from lantern.models import Message, MessageAction, MessageBlock, MessageImage, RatingCap
from lantern.server import MessageParts, SqliteMessages, sqlite_messages
from lantern.server.http import ProblemError
from lantern.server.message_parts import read_actions, read_image, read_rich
from test_account_messages import GAME, Shelf, cid
from test_server_auth import code
from test_server_auth import doc as read

VECTORS = json.loads((SPEC / "vectors" / "messages.json").read_text(encoding="utf-8"))
PICTURES = {v["name"]: base64.b64decode(v["data"]) for v in VECTORS["images"]}
PICTURE = PICTURES["A PNG"]
PNG = sha256_hex(PICTURE)
SOON = (datetime.now(UTC) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
YES_NO: dict[str, Any] = {
    "kind": "answer",
    "choices": [{"id": "yes", "label": "It works"}, {"id": "no", "label": "Still broken"}],
}
OPEN: dict[str, Any] = {"kind": "open_title", "platform": "switch", "title_id": GAME}
BLOCKS: list[Any] = [
    {"kind": "heading", "runs": [{"text": "Hello"}]},
    {"kind": "list", "items": [{"runs": [{"text": "One "}, {"text": "two", "bold": True}]}, {"runs": [{"text": "x"}]}]},
]
PLAIN = "Hello\n\n- One two\n- x"


def named(cases: list[dict[str, Any]]) -> pytest.MarkDecorator:
    return pytest.mark.parametrize("case", cases, ids=lambda c: c["name"])


# The specification's vectors.


@named(VECTORS["rich"])
def test_the_plain_text_of_blocks(case: dict[str, Any]) -> None:
    """L-5.9-34, L-5.9-35"""
    text = shown_by.plain_rich(case["rich"])
    assert (text is not None) is case["readable"]
    assert shown_by.plain_rich([MessageBlock.from_json(b) for b in case["rich"]]) == text
    body = case["plain"] if case["plain"] is not None else text or "Hello"
    assert Shelf().answer(body, user="lea", rich=case["rich"]).status == case["status"]
    if case["status"] == 201:
        assert text == case["plain"] and read_rich(case["rich"], 32, body) == case["rich"]
        assert code(Shelf().answer(body + " ", user="lea", rich=case["rich"])) == "bad_request"


@named(VECTORS["links"])
def test_the_host_of_a_link(case: dict[str, Any]) -> None:
    """L-5.9-44, L-5.9-45"""
    assert shown_by.link_host(case["url"]) == case["host"]
    link: list[Any] = [{"kind": "link", "url": case["url"]}]
    if case["host"] is None:
        with pytest.raises(ValueError, match="HTTPS"):
            read_actions(link, ("link",))
    else:
        assert read_actions(link, ("link",)) == link


@named(VECTORS["shown"])
def test_what_is_shown_of_a_message(case: dict[str, Any]) -> None:
    """L-5.9-28 to L-5.9-31, L-5.9-32, L-5.9-42, L-5.9-50"""
    got = dataclasses.asdict(shown_by.shown(Message.from_json(case["message"]), shown_by.Abilities(**case["client"])))
    assert {**got, "actions": list(got["actions"])} == case["shown"]


@named(VECTORS["images"])
def test_the_image_of_a_message(case: dict[str, Any]) -> None:
    """L-5.9-36, L-5.9-38"""
    data = PICTURES[case["name"]]
    image = MessageImage(url="/x", **case["image"])
    assert shown_by.message_image_problem(image, data) == case["problem"]
    if case["problem"] is None:
        assert read_image(data) == (image.type, image.width, image.height)
    elif case["problem"] == "animated":
        with pytest.raises(ValueError, match="animated"):
            read_image(data)


def test_a_client_never_fails_on_a_part_it_cannot_read() -> None:
    """L-5.9-28, L-5.9-35"""
    odd: list[Any] = [
        {"kind": "paragraph"},
        {"kind": "paragraph", "runs": [3]},
        {"kind": "paragraph", "runs": [{"text": 3}]},
        {"kind": "list", "items": 3},
        {"kind": "list", "items": ["x"]},
    ]
    assert [shown_by.plain_rich([b]) for b in odd] == [None] * 5
    message = Message.from_json(
        {
            "id": "m_1",
            "from": "server",
            "created": SOON,
            "body": "Hello",
            "rich": [odd[0]],
            "actions": [{"kind": "link"}, {"kind": "link", "url": 3}, {"kind": "open_screen", "screen": ["updates"]}],
        }
    )
    every = shown_by.Abilities(shown_by.ACTION_KINDS, shown_by.SCREENS, "unknown")
    got = shown_by.shown(message, every)
    assert (got.text, got.actions, got.level, got.display) == ("body", (), "info", "brief")


# The server.


def test_a_whole_message() -> None:
    """L-5.9-24: as announced, taken and given."""
    shelf = Shelf()
    limits = read(shelf("lea", "GET", ""))["limits"]
    assert schema.validate("handshake", read(shelf("lea", "GET", ""))) == []
    assert limits["message_levels"] == ["quiet", "info", "important"] and limits["message_views"] is True
    assert limits["message_displays"] == ["list", "brief", "banner", "poster"] and limits["message_rich"] == 32
    assert limits["message_image"] == 512 << 10 and len(limits["message_actions"]) == 6
    assert shelf("ada", "PUT", f"/admin/messages/images/{PNG}", raw=PICTURE).status == 204
    parts: dict[str, Any] = {"display": "poster", "rich": BLOCKS, "image": {"sha256": PNG}, "actions": [OPEN, YES_NO]}
    made = shelf.answer(PLAIN, user="lea", level="important", expires=SOON, **parts)
    assert made.status == 201 and schema.validate("message", read(made)) == []
    page = read(shelf("lea", "GET", "/messages"))
    assert schema.validate("messages", page) == []
    mine = page["items"][0]
    assert mine["rich"] == BLOCKS and mine["display"] == "poster" and mine["level"] == "important"
    assert mine["image"] == {
        "url": f"/api/lantern/v1/messages/images/{PNG}",
        "sha256": PNG,
        "type": "image/png",
        "width": 128,
        "height": 72,
        "size": len(PICTURE),
    }
    assert mine["actions"][0]["name"] and {k: mine["actions"][0][k] for k in OPEN} == OPEN
    assert mine["actions"][1] == YES_NO
    # Nothing beyond a text is an account's to write: ignored.
    own = read(shelf.write(level="quiet", **parts))
    assert not {"level", "display", "rich", "image", "actions"} & set(own)


@pytest.mark.parametrize(
    "bad",
    [
        {"display": "popup"},
        {"display": ["list"]},
        {"display": "banner"},
        {"display": "poster"},
        {"level": "quiet", "display": "brief"},
        {"level": "quiet", "display": "banner", "expires": SOON},
        {"level": ["quiet"]},
        {"rich": "Hello"},
        {"rich": [{"kind": "heading", "runs": [{"text": "Hello", "bold": 1}]}]},
        {"rich": [{"kind": "heading", "runs": [{"text": "He\tllo"}]}]},
        {"rich": [{"kind": "paragraph", "runs": [{"text": "Another"}]}]},
        {"image": {"sha256": "0" * 64}},
        {"image": {"sha256": "zz"}},
        {"image": PNG},
        {"actions": []},
        {"actions": [OPEN] * 4},
        {"actions": [YES_NO, YES_NO]},
        {"actions": [{"kind": "run", "command": "reboot"}]},
        {"actions": [{"kind": "open_title", "platform": "switch", "title_id": "zz"}]},
        {"actions": [{"kind": "get_title", "platform": "switch", "title_id": GAME, "app_id": "zz"}]},
        {"actions": [{"kind": "open_homebrew", "platform": "switch", "homebrew": "../x"}]},
        {"actions": [{"kind": "open_screen", "screen": "store"}]},
        {"actions": [{"kind": "link", "url": "https://example.org/", "label": "é" * 41}]},
        {"actions": [{"kind": "link", "url": "https://example.org/", "label": "a\nb"}]},
        {"actions": [{"kind": "answer", "choices": YES_NO["choices"][:1]}]},
        {"actions": [{"kind": "answer", "choices": [YES_NO["choices"][0]] * 2}]},
        {"actions": [{"kind": "answer", "choices": [{"id": "Yes", "label": "x"}, {"id": "no", "label": "y"}]}]},
        {"targeted": True},
        {"targets": []},
        {"targeted": None},
    ],
)
def test_a_part_refused(bad: dict[str, Any]) -> None:
    """L-5.9-26, L-5.9-33, L-5.9-45, L-5.9-46, L-5.9-49: 400, and nothing is written."""
    shelf = Shelf()
    assert code(shelf.answer("Hello", user="lea", **bad)) == "bad_request"
    assert read(shelf("lea", "GET", "/messages"))["total"] == 0


def test_a_part_turned_off() -> None:
    """L-5.9-24, L-5.9-25: refused, and left out of what was written before."""
    shelf = Shelf()
    image = shelf.app.keep_message_image(PICTURE)
    shelf.app.write_message(
        PLAIN, user="lea", display="brief", rich=BLOCKS, image=image, actions=[YES_NO, OPEN], expires=SOON
    )
    shelf.app.write_message("Later", user="lea", level="quiet")
    asked = read(shelf("lea", "GET", "/messages"))["items"][1]["id"]
    shelf.app.message_parts = MessageParts(rich=1, actions=("open_title",), image=0, displays=("list",), views=False)
    quiet, whole = read(shelf("lea", "GET", "/messages"))["items"]
    assert quiet["level"] == "quiet" and [a["kind"] for a in whole["actions"]] == ["open_title"]
    assert not {"display", "rich", "image"} & set(whole)
    answered = shelf("lea", "PUT", f"/messages/{asked}/answer", {"schema": 1, "choice": "yes"})
    assert code(answered) == "bad_request"
    shelf.app.message_parts = MessageParts.none()
    page = read(shelf("lea", "GET", "/messages"))
    quiet, whole = page["items"]
    assert quiet["level"] == "info" and "actions" not in whole and "unread_quiet" not in page
    assert not [k for k in read(shelf("lea", "GET", ""))["limits"] if k in ("message_levels", "message_views")]
    assert shelf("lea", "GET", f"/messages/images/{image}").status == 404
    assert shelf("ada", "PUT", f"/admin/messages/images/{image}", raw=PICTURE).status == 404
    for part in ({"level": "quiet"}, {"display": "list"}, {"rich": BLOCKS}, {"image": {"sha256": image}}):
        assert code(shelf.answer(PLAIN, user="lea", **part)) == "bad_request"
    account = read(shelf("lea", "GET", "/account"))
    assert "views" not in account and "unread_quiet" not in account["totals"]
    with pytest.raises(ProblemError):
        shelf.app.keep_message_image(PICTURE)
    for bad in ({"rich": 65}, {"image": 1}, {"displays": ("popup",)}, {"actions": ("link", "link")}):
        with pytest.raises(ValueError, match="message parts"):
            MessageParts(**bad)


def test_a_message_with_parts_sent_again() -> None:
    """L-5.9-9, L-5.9-10"""
    shelf = Shelf()
    again = {"user": "lea", "client_id": cid()}
    made = read(shelf.answer("Hello", actions=[YES_NO], **again))
    assert read(shelf.answer("Hello", actions=[{**YES_NO, "unknown": 1}], **again))["id"] == made["id"]
    assert code(shelf.answer("Hello", actions=[OPEN], **again)) == "conflict"
    assert code(shelf.answer("Hello", **again)) == "conflict"


def test_a_quiet_message() -> None:
    shelf = Shelf()
    shelf.answer("Loud", user="lea")
    shelf.answer("Quiet", user="lea", level="quiet")
    page = read(shelf("lea", "GET", "/messages"))
    assert (page["unread"], page["unread_quiet"]) == (2, 1)
    totals = read(shelf("lea", "GET", "/account"))["totals"]
    assert (totals["unread"], totals["unread_quiet"]) == (2, 1)
    assert shelf.app.message_counts("lea") == (2, 2)


def test_a_rating_cap_hides_the_buttons_of_a_game() -> None:
    """L-5.9-20: of one in the library or not alike; the text and the other buttons stay."""
    shelf = Shelf()
    shelf.pair("lea", "child", rating_cap=RatingCap(age=3, unrated="hide"))
    unknown = {"kind": "get_title", "platform": "switch", "title_id": "0500ABCDEF120000"}
    shelf.answer("Hello", user="lea", actions=[OPEN, unknown, {"kind": "open_screen", "screen": "updates"}])
    shelf.answer("Alone", user="lea", actions=[OPEN])
    alone, several = read(shelf("child", "GET", "/messages"))["items"]
    assert [a["kind"] for a in several["actions"]] == ["open_screen"]
    assert "actions" not in alone and alone["body"] == "Alone"
    assert len(read(shelf("lea", "GET", "/messages"))["items"][1]["actions"]) == 3


def test_an_image_is_for_who_sees_a_message_with_it() -> None:
    """L-5.9-36, L-5.9-37, L-5.9-39"""
    shelf = Shelf()
    path = f"/messages/images/{PNG}"
    put = "/admin/messages/images/"
    assert code(shelf("lea", "PUT", put + PNG, raw=PICTURE)) == "forbidden"
    assert code(shelf("ada", "PUT", put + "0" * 64, raw=PICTURE)) == "bad_request"
    for name in ("An animated PNG", "Cut short"):
        data = PICTURES[name]
        assert code(shelf("ada", "PUT", put + sha256_hex(data), raw=data)) == "bad_request"
    large = PICTURE + bytes(512 << 10)
    refused = shelf("ada", "PUT", put + sha256_hex(large), raw=large)
    assert (refused.status, code(refused)) == (413, "too_large")
    assert shelf("ada", "PUT", put + PNG, raw=PICTURE).status == 204
    assert shelf("ada", "GET", path).status == 200 and shelf("lea", "GET", path).status == 404
    said = read(shelf.answer("Hello", user="lea", image={"sha256": PNG}))
    shelf("lea", "PATCH", "/account", {"schema": 1, "views": True})
    got = shelf("lea", "GET", path)
    assert got.status == 200 and got.body == PICTURE and got.headers["Content-Type"] == "image/png"
    assert got.headers["Cache-Control"] == "private, max-age=31536000, immutable"
    assert shelf("lea", "GET", path, **{"If-None-Match": got.headers["ETag"]}).status == 304
    assert shelf("lea", "HEAD", path).headers["Content-Length"] == str(len(PICTURE))
    assert shelf("noa", "GET", path).status == 404  # not of its view
    shelf.pair("noa", "phone", ("library",))
    assert code(shelf("phone", "GET", path)) == "forbidden"
    whom = read(shelf("ada", "GET", f"/admin/messages/{said['id']}/recipients"))
    assert whom["items"] == [{"user": "lea", "views": True}]  # reading an image is no view
    shelf("lea", "DELETE", f"/messages/{said['id']}")
    assert shelf("lea", "GET", path).status == 404 and shelf("ada", "GET", path).status == 200
    shelf.app.delete_account("lea")
    assert shelf("ada", "GET", path).status == 404  # erased with its last message


def test_an_answer() -> None:
    """L-5.9-46"""
    shelf = Shelf()
    shelf.pair("lea", "phone")
    said = read(shelf.answer("Does it work?", everyone=True, actions=[YES_NO]))
    plain = read(shelf.answer("Hello", user="lea"))
    path = f"/messages/{said['id']}/answer"

    def choose(who: str, choice: Any, at: str = path) -> Any:
        return shelf(who, "PUT", at, {"schema": 1, "choice": choice})

    assert choose("lea", "yes").status == 204 and choose("phone", "no").status == 204
    for who in ("lea", "phone"):
        assert read(shelf(who, "GET", "/messages"))["items"][1]["actions"][0]["chosen"] == "no"
    assert "chosen" not in read(shelf("noa", "GET", "/messages"))["items"][0]["actions"][0]
    assert code(choose("lea", "maybe")) == code(choose("lea", 3)) == "bad_request"
    assert code(choose("lea", "yes", f"/messages/{plain['id']}/answer")) == "bad_request"
    assert code(choose("noa", "yes", f"/messages/{plain['id']}/answer")) == "not_found"
    listed = read(shelf("ada", "GET", "/admin/messages"))["items"]
    assert "chosen" not in listed[1]["actions"][0]
    whom = read(shelf("ada", "GET", f"/admin/messages/{said['id']}/recipients"))
    assert schema.validate("admin-message-recipients", whom) == []
    answers = {r["user"]: r.get("answer") for r in whom["items"]}
    assert answers["lea"]["choice"] == "no" and answers["lea"]["time"].endswith(":00Z") and answers["noa"] is None


def test_what_was_seen_is_for_who_agrees() -> None:
    """L-5.9-53, L-5.9-57 to L-5.9-59"""
    shelf = Shelf()
    said = read(shelf.answer("Hello", everyone=True))["id"]
    mine = read(shelf.write())["id"]
    path = f"/admin/messages/{said}/recipients"

    def seen(*ids: str, **more: Any) -> int:
        status: int = shelf("lea", "POST", "/messages/read", {"schema": 1, "seen": [*ids], **more}).status
        return status

    def lea() -> dict[str, Any]:
        found: dict[str, Any] = {r["user"]: r for r in read(shelf("ada", "GET", path))["items"]}["lea"]
        return found

    assert read(shelf("lea", "GET", "/account"))["views"] is False and seen(said) == 204
    assert lea() == {"user": "lea", "views": False}
    agreed = shelf("lea", "PATCH", "/account", {"schema": 1, "views": True})
    assert agreed.status == 200 and read(agreed)["views"] is True and schema.validate("account", read(agreed)) == []
    assert lea() == {"user": "lea", "views": True}  # nothing of before
    assert seen(said, mine, "m_gone") == 204 and lea()["seen"].endswith(":00Z")
    assert read(shelf("lea", "GET", "/messages"))["unread"] == 1  # seen is not read
    assert seen() == 400 and seen(*["m"] * 101) == 400 and seen(said, up_to="m_gone") == 404
    assert seen(said, up_to=said) == 204 and read(shelf("lea", "GET", "/messages"))["unread"] == 0
    for bad in ({}, {"views": "yes"}, {"views": None}):
        assert code(shelf("lea", "PATCH", "/account", {"schema": 1, **bad})) == "bad_request"
    shelf("lea", "PATCH", "/account", {"schema": 1, "views": False})
    shelf("lea", "PATCH", "/account", {"schema": 1, "views": True})
    assert "seen" not in lea()
    seen(said)
    shelf.app.message_parts = dataclasses.replace(shelf.app.message_parts, views=False)
    assert lea() == {"user": "lea"}
    assert code(shelf("lea", "PATCH", "/account", {"schema": 1, "views": True})) == "forbidden"
    assert shelf("lea", "PATCH", "/account", {"schema": 1, "views": False}).status == 200
    shelf.app.message_parts = MessageParts()
    assert lea() == {"user": "lea", "views": False}


def test_whom_a_message_went_to() -> None:
    """L-5.9-59: who removed it as any other, nobody who is gone, and no message of an account."""
    shelf = Shelf()
    said = read(shelf.answer("Hello", everyone=True))["id"]
    shelf("lea", "DELETE", f"/messages/{said}")
    shelf.app.delete_account("noa")
    path = f"/admin/messages/{said}/recipients"
    first = read(shelf("ada", "GET", path + "?page_size=1"))
    rest = read(shelf("ada", "GET", path + f"?cursor={first['next']}"))
    users = [r["user"] for r in first["items"] + rest["items"]]
    assert users == sorted(users) and "lea" in users and "noa" not in users and first["total"] == len(users)
    assert code(shelf("ada", "GET", f"/admin/messages/{read(shelf.write())['id']}/recipients")) == "not_found"
    assert code(shelf("lea", "GET", path)) == "forbidden"


def test_a_file_of_before_gains_the_parts_and_keeps_its_schema(tmp_path: Path) -> None:
    """A version that does not know the parts opens the file as before."""
    path = tmp_path / "messages.db"
    with sqlite3.connect(path) as db:
        db.executescript(sqlite_messages._TABLES + "; PRAGMA user_version = 1")
        db.execute(
            "INSERT INTO messages (id, sender, by, user, client_id, created, body) VALUES "
            "('m_old', 'server', 'ada', 'lea', 'client-id-of-before', ?, 'Hello')",
            (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),),
        )
    db.close()
    for _ in range(2):
        with SqliteMessages(path) as store:
            shelf = Shelf(messages=store)
            shelf.app.write_message("New", user="lea", image=shelf.app.keep_message_image(PICTURE), actions=[YES_NO])
            texts = [(m.body, m.actions) for m in store.view("lea")]
    assert texts == [("Hello", None), ("New", [YES_NO]), ("New", [YES_NO])]
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("DELETE FROM messages")  # as that version erases
        assert db.execute("SELECT count(*) FROM message_parts").fetchone() == (0,)
    db.close()


# The clients.


def test_the_client_over_http() -> None:
    pytest.importorskip("flask")
    app = make_lantern(build_library(), accounts=demo_accounts())
    rich = [MessageBlock.from_json(b) for b in BLOCKS]
    answer = MessageAction.from_json(YES_NO)

    with serve("flask", app) as url:
        with LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            image = c.keep_message_image(PICTURE)
            body = shown_by.plain_rich(rich)
            assert image == PNG and body == PLAIN
            made = c.send_admin_message(
                body,
                client_id=new_client_id(),
                everyone=True,
                display="banner",
                expires=SOON,
                rich=rich,
                image=image,
                actions=[answer],
            )
            mine = c.messages().items[0]
            assert mine.id == made.id and mine.image is not None and c.message_image(mine.image) == PICTURE
            c.answer_message(mine.id, "yes")
            assert (c.messages().items[0].actions or [])[0].extra["chosen"] == "yes"
            assert c.say_seen([mine.id]) is False  # L-5.9-56
            assert c.share_views(True).views is True and c.say_seen([mine.id] * 2) is True
            whom = {r.user: r for r in c.iter_admin_message_recipients(mine.id, page_size=1)}
            assert whom["mira"].seen and whom["mira"].answer and whom["mira"].answer.choice == "yes"
            assert whom["noor"].views is False and c.admin_message_recipients(mine.id).total == 2
            assert c.share_views(False).views is False

        async def use() -> None:
            async with AsyncLanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
                kept = await c.keep_message_image(PICTURE)
                await c.send_admin_message("Hi", client_id=new_client_id(), user="mira", image=kept, actions=[answer])
                last = (await c.messages()).items[0]
                assert last.image is not None and await c.message_image(last.image) == PICTURE
                await c.answer_message(last.id, "no")
                assert await c.say_seen([last.id]) is False and (await c.share_views(True)).views is True
                assert await c.say_seen([last.id]) is True
                found = [r async for r in c.iter_admin_message_recipients(last.id)]
                assert found == (await c.admin_message_recipients(last.id)).items and found[0].seen

        asyncio.run(use())


def admin(**limits: Any) -> tuple[LanternClient, FakeTransport]:
    said = hello(limits={"page_size": 100, "message_size": 2048, **limits})
    transport = FakeTransport(lambda r: doc(200, said))
    return LanternClient("https://lantern.example.org/", transport=transport, token="et_demo-0123456789"), transport


def test_the_client_sends_only_what_the_server_announces() -> None:
    """L-5.9-27: an older server would drop it in silence."""
    c, transport = admin()
    link = MessageAction(kind="link", extra={"url": "https://games.example.org/"})
    block = [MessageBlock(kind="paragraph", extra={"runs": [{"text": "Hello"}]})]
    parts: list[dict[str, Any]] = [
        {"level": "quiet"},
        {"display": "brief"},
        {"rich": block},
        {"image": PNG},
        {"actions": [link]},
    ]
    for part in parts:
        with pytest.raises(lantern.LanternError):
            c.send_admin_message("Hello", client_id=new_client_id(), user="lea", **part)
    with pytest.raises(lantern.LanternError):
        c.keep_message_image(PICTURE)
    c, more = admin(
        message_rich=1, message_image=65536, message_displays=["list", "banner"], message_actions=["answer"]
    )
    for bad in ({"rich": block * 2}, {"rich": block}, {"display": "banner"}):
        with pytest.raises(ValueError, match=r"block|body|expires"):
            c.send_admin_message("Hello!", client_id=new_client_id(), user="lea", **bad)
    for part in ({"display": "poster", "expires": SOON}, {"actions": [link]}):
        with pytest.raises(lantern.LanternError):
            c.send_admin_message("Hello", client_id=new_client_id(), user="lea", **part)
    for data in (PICTURE + bytes(65536), b"GIF89a"):
        with pytest.raises(ValueError, match="image"):
            c.keep_message_image(data)
    assert all(r.method == "GET" for r in transport.requests + more.requests)  # the handshake, and nothing else


def test_messages_are_said_seen_a_hundred_at_once() -> None:
    c, transport = admin()
    account = {
        "schema": 1,
        "name": "lea",
        "state": "active",
        "device": {"id": "d_1", "device": "Console", "scopes": [], "bound": True, "created": SOON},
        "views": True,
        "totals": {},
    }
    transport.answer = lambda r: (
        doc(200, account) if r.url.endswith("/account") else (204, {}, b"") if r.method == "POST" else doc(200, hello())
    )
    assert c.say_seen([]) is True and transport.requests == []
    assert c.say_seen(f"m_{n}" for n in range(150)) is True
    sent = [json.loads(r.body or b"") for r in transport.requests if r.method == "POST"]
    assert [len(d["seen"]) for d in sent] == [100, 50] and all(set(d) == {"schema", "seen"} for d in sent)
