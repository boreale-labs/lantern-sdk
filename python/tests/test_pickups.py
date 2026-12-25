"""Games left for a console (SPEC.md § 23) and links from a web site (§ 24): the vectors, the toolkit called directly,
then the synchronous and the asynchronous clients over HTTP."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

import lantern
from conftest import SPEC
from demo import make_lantern, serve
from fakes import FakeTransport, doc, hello
from lantern import links, pickups, schema
from lantern._base import JSONObject
from lantern.client import LanternClient, new_client_id
from lantern.models import Pickup, Pickups, RatingCap
from lantern.server import LeftPickups, MemoryPickups, PickupLimits, ProblemError, SqlitePickups
from test_account_messages import ALL, Shelf, cid
from test_server_auth import call, code
from test_server_auth import doc as read

GAME, OTHER, THIRD, RATED = "0100AB1200010000", "0100CD3400020000", "0100EF5600030000", "0100AA7800040000"
ABSENT = "0500ABCDEF120000"
SCOPES = (*ALL, "pickups")


def vectors(name: str) -> Any:
    return json.loads((SPEC / "vectors" / f"{name}.json").read_text(encoding="utf-8"))


PICKUPS, LINKS = vectors("pickups"), vectors("links")


# The vectors.


@pytest.mark.parametrize("step", PICKUPS["steps"], ids=lambda s: f"{s['from']}-{s['to']}-{s.get('reason')}")
def test_a_step(step: dict[str, Any]) -> None:
    """L-23.3-1, L-23.3-2"""
    assert pickups.pickup_step(step["from"], step["to"], step.get("reason")) == step["server"]


@pytest.mark.parametrize("case", PICKUPS["cases"], ids=lambda c: c["name"])
def test_what_a_console_does(case: dict[str, Any]) -> None:
    """L-23.4-1, L-23.4-2, L-23.3-7"""
    does = pickups.pickup_action(
        case["pickup"], case["console"], case["accept"], capped=case["capped"], held=case["held"]
    )
    assert does == case["does"]


def test_a_pickup_read_is_judged_as_its_document() -> None:
    one: JSONObject = {
        "id": "pk_1",
        "platform": "switch",
        "title_id": GAME,
        "console": "d_1",
        "state": "waiting",
        "created": "2026-12-24T09:12:00Z",
        "updated": "2026-12-24T09:12:00Z",
    }
    assert pickups.pickup_action(Pickup.from_json(dict(one)), "d_1", "ask") == "ask"
    no_game = {k: v for k, v in one.items() if k != "title_id"}
    page = Pickups.from_json({"schema": 1, "items": [no_game, 3, {**one, "title_id": "x y"}, one], "next": None})
    assert [p.id for p in page.items] == ["pk_1"]  # L-23.3-7: the others are skipped, the page is read
    assert pickups.pickup_step("waiting", ["seen"]) == "bad"


@pytest.mark.parametrize("case", LINKS["title"], ids=lambda c: c["name"])
def test_a_games_page(case: dict[str, Any]) -> None:
    """L-24.1-1"""
    got = links.read_title_link(case["query"])
    assert (got and {"platform": got.platform, "title_ids": [*got.title_ids]}) == case["reads"]


@pytest.mark.parametrize("case", LINKS["share"], ids=lambda c: c["name"])
def test_the_page_that_shares(case: dict[str, Any]) -> None:
    got = links.read_share_link(case["query"])
    assert (got and {"platform": got.platform, "origin": got.origin, "state": got.state}) == case["reads"]


@pytest.mark.parametrize("case", LINKS["typed"], ids=lambda c: repr(c["typed"]))
def test_the_address_a_person_types(case: dict[str, Any]) -> None:
    """L-24.3-2"""
    assert links.server_address(case["typed"]) == case["keeps"]


@pytest.mark.parametrize("case", LINKS["messages"], ids=lambda c: c["name"])
def test_a_windows_message(case: dict[str, Any]) -> None:
    """L-24.3-4, L-24.3-5"""
    got = links.read_shared_titles(case["data"], case["origin"], case["from_window"], **LINKS["expected"])
    assert (got and {"title_ids": [*got.title_ids], "complete": got.complete}) == case["takes"]


def test_the_links_a_site_makes() -> None:
    server, state = LINKS["expected"]["server"], LINKS["expected"]["state"]
    ids = ["0100ABCD00010000", "0100ABCD00020000"]
    assert links.title_link(server, "switch", ids) == LINKS["title_link"]
    assert links.share_link(server, "switch", "https://games.example.org", state) == LINKS["share_link"]
    asked = links.read_share_link(LINKS["share_link"].partition("?")[2])
    assert asked is not None
    sent = links.shared_titles(asked, ids)
    assert schema.validate("shared-titles", sent) == []
    got = links.read_shared_titles(sent, server, True, **LINKS["expected"])
    assert got == links.SharedTitles(tuple(ids), True)
    many = [f"0100{n:08X}2000" for n in range(links.SHARED_LIMIT + 1)]
    cut = links.shared_titles(asked, many)
    assert cut["complete"] is False and cut["title_ids"] == many[: links.SHARED_LIMIT]
    assert links.read_shared_titles({**cut, "title_ids": [*many]}, server, True, **LINKS["expected"]) is None


# The server.


class Consoles(Shelf):
    """`lea` with two Switches and a phone, `noa` with one, all with the scope pickups."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        for name in ("lea", "noa"):
            self.accounts.update_user(name, scopes=SCOPES)
        for user, device in (("lea", "salon"), ("lea", "kid"), ("lea", "phone"), ("noa", "noas")):
            self.pair(user, device, SCOPES)
        for device in ("salon", "kid", "noas"):
            assert self.says(device).status == 200

    def says(self, device: str, accept: Any = "ask", platform: str = "switch") -> Any:
        return self(device, "PUT", f"/pickups/consoles/current?platform={platform}", {"schema": 1, "accept": accept})

    def leave(self, *title_ids: str, who: str = "phone", to: Any = ("salon",), **more: Any) -> Any:
        chosen = {"all": True} if to is None else {"consoles": [self.ids.get(d, d) for d in to]}
        body = {"schema": 1, "client_id": cid(), "platform": "switch", "title_ids": [*title_ids], **chosen, **more}
        r = self(who, "POST", "/pickups", body)
        if r.status in (200, 201):
            assert schema.validate("pickup-created", read(r)) == []
        return r

    def one(self, title_id: str = GAME, to: str = "salon") -> str:
        made: str = read(self.leave(title_id, to=[to]))["items"][0]["id"]
        return made

    def state(self, pickup: str, state: str, who: str = "salon", **more: Any) -> Any:
        return self(who, "PUT", f"/pickups/{pickup}/state", {"schema": 1, "state": state, **more})

    def listed(self, who: str = "phone", query: str = "") -> list[dict[str, Any]]:
        page = read(self(who, "GET", "/pickups" + query))
        assert schema.validate("pickups", page) == []
        items: list[dict[str, Any]] = page["items"]
        return items

    def told(self, user: str = "lea") -> list[tuple[str, str]]:
        """(title id, state or deleted) of the events of an account."""
        assert self.app.hub is not None
        events = self.app.hub.after(0)
        news = [e for e in events if e.event == "pickup" and e.user == user]
        assert all(schema.validate("event", {"id": e.id, "event": e.event, "data": e.data}) == [] for e in news)
        return [(str(e.data["title_id"]), "deleted" if e.data.get("deleted") else str(e.data["state"])) for e in news]


def test_who_is_offered_it() -> None:
    """L-23-1, L-23.3-4: both scopes, a store, and the owner's switch."""
    shelf = Consoles()
    said = read(shelf("phone", "GET", ""))
    assert said["features"]["pickups"] == 1 and "pages" not in said
    assert {k: v for k, v in said["limits"].items() if k.startswith("pickup")} == PickupLimits().document()
    for scopes in (("library",), ("pickups",)):
        shelf.pair("lea", "little", scopes)
        said = read(shelf("little", "GET", ""))
        assert said["features"]["pickups"] == 0 and "pickup_days" not in said["limits"]
        assert code(shelf("little", "GET", "/pickups")) == "forbidden"
    pickup = shelf.one()
    shelf.app.pickups_on = False
    assert read(shelf("phone", "GET", ""))["features"]["pickups"] == 0
    assert code(shelf("phone", "GET", "/pickups")) == "not_found"
    with pytest.raises(ProblemError):
        shelf.app.leave_pickups("lea", "switch", [GAME])
    shelf.app.pickups_on = True
    assert [p["id"] for p in shelf.listed()] == [pickup]  # what was kept stays


def test_what_a_server_is_made_with() -> None:
    assert make_lantern(pickups=None).pickups is None
    with pytest.raises(ValueError, match="accounts"):
        make_lantern(pickups=MemoryPickups())
    with pytest.raises(ValueError, match="pages"):
        make_lantern(pages=("title", "list"))
    for bad in ({"days": 31}, {"per_console": 0}, {"per_account": 1001}):
        with pytest.raises(ValueError, match="1 to"):
            PickupLimits(**bad)


def test_the_pages_are_said_to_everyone() -> None:
    """L-4.2-18"""
    app = make_lantern(pages=("share", "title"))
    said = read(call(app, "GET", "/.well-known/lantern"))
    assert schema.validate("handshake", said) == [] and said["pages"] == ["title", "share"]


def test_what_a_console_accepts() -> None:
    """L-23.1-5, L-23-2"""
    shelf = Consoles()
    r = shelf.says("salon", "auto")
    assert schema.validate("pickup-console", read(r)) == []
    assert read(r)["accept"] == "auto" and read(r)["current"] is True and read(r)["id"] == shelf.ids["salon"]
    page = read(shelf("phone", "GET", "/pickups/consoles"))
    assert schema.validate("pickup-consoles", page) == []
    assert [(c["device"], c["accept"]) for c in page["items"]] == [("kid", "ask"), ("salon", "auto")]
    assert read(shelf("phone", "GET", "/pickups/consoles?platform=vita"))["items"] == []
    for bad in ("always", None, 3):
        assert (
            code(shelf("salon", "PUT", "/pickups/consoles/current?platform=switch", {"accept": bad})) == "bad_request"
        )
    assert code(shelf("salon", "PUT", "/pickups/consoles/current", {"schema": 1, "accept": "ask"})) == "bad_request"
    assert code(shelf.says("salon", platform="web")) == "bad_request"
    waiting, seen, queued = shelf.one(), shelf.one(OTHER), shelf.one(THIRD)
    shelf.state(seen, "seen")
    shelf.state(queued, "queued")
    assert shelf.says("salon", "none").status == 200
    assert {p["id"]: p["state"] for p in shelf.listed()} == {waiting: "declined", seen: "declined", queued: "queued"}
    assert shelf.told()[-2:] == [(GAME, "declined"), (OTHER, "declined")]


def test_a_game_left() -> None:
    shelf = Consoles()
    r = shelf.leave(GAME, OTHER, to=["salon", "kid"])
    assert r.status == 201 and len(read(r)["items"]) == 4 and read(r)["refused"] == []
    first = shelf.listed("salon", "?console=current&state=open")
    assert [p["title_id"] for p in first] == [OTHER, GAME]  # the newest first
    assert first[1]["by"] == "phone" and first[1]["name"] and first[1]["state"] == "waiting"
    assert first[1]["created"] == first[1]["updated"] < first[1]["expires"]
    assert (
        len(shelf.listed(query="?console=" + shelf.ids["kid"])) == 2 and len(shelf.listed(query="?platform=vita")) == 0
    )
    page = read(shelf("phone", "GET", "/pickups?page_size=3"))
    rest = read(shelf("phone", "GET", f"/pickups?page_size=3&cursor={page['next']}"))
    assert page["total"] == 4 and len({p["id"] for p in page["items"] + rest["items"]}) == 4 and rest["next"] is None
    assert code(shelf("phone", "GET", "/pickups?state=lost")) == "bad_request"
    assert shelf.listed("noas") == [] and shelf.told("noa") == []  # L-23-2
    assert shelf.told() == [(GAME, "waiting"), (GAME, "waiting"), (OTHER, "waiting"), (OTHER, "waiting")]


def test_all_the_consoles() -> None:
    shelf = Consoles()
    shelf.says("kid", "none")
    left = read(shelf.leave(GAME, to=None))
    assert [p["console"] for p in left["items"]] == [shelf.ids["salon"]] and left["refused"] == []
    shelf.says("salon", "none")
    r = shelf.leave(OTHER, to=None)
    assert r.status == 200 and read(r)["items"] == [] == read(r)["refused"]


@pytest.mark.parametrize(
    "bad",
    [
        {"client_id": "short"},
        {"client_id": None},
        {"platform": "web"},
        {"platform": "Switch!"},
        {"title_ids": []},
        {"title_ids": [GAME, GAME]},
        {"title_ids": [GAME.lower()]},
        {"title_ids": [f"0100{n:08X}2000" for n in range(9)]},
        {"title_ids": GAME},
        {"title_ids": [3]},
        {"consoles": []},
        {"consoles": ["d_1", "d_1"]},
        {"consoles": [f"d_{n}" for n in range(33)]},
        {"consoles": "d_1"},
        {"consoles": None},
        {"consoles": [""]},
        {"all": True},
        {"all": False},
    ],
    ids=str,
)
def test_a_request_of_no_form(bad: dict[str, Any]) -> None:
    """L-23.2-1"""
    shelf = Consoles()
    assert code(shelf.leave(GAME, **bad)) == "bad_request"
    assert shelf.listed() == []
    if "all" in bad:  # alone too, but for true
        body = {"schema": 1, "client_id": cid(), "platform": "switch", "title_ids": [GAME], **bad}
        assert shelf("phone", "POST", "/pickups", body).status == (201 if bad["all"] else 400)


def test_what_is_refused_and_why() -> None:
    """L-23.2-2, each game and console on its own, with the first reason that holds."""
    shelf = Consoles(pickup_limits=PickupLimits(per_console=1, per_account=2))
    shelf.pair("lea", "vita", SCOPES)
    shelf.says("vita", platform="vita")
    left = read(shelf.leave(ABSENT, GAME, to=["salon", "noas", "phone", "vita"]))
    assert [(p["title_id"], p["console"]) for p in left["items"]] == [(GAME, shelf.ids["salon"])]
    why = [(r["title_id"], r["console"], r["reason"]) for r in left["refused"]]
    others = [shelf.ids[d] for d in ("noas", "phone", "vita")]
    assert why == [
        *((ABSENT, c, "title") for c in (shelf.ids["salon"], *others)),
        *((GAME, c, "console") for c in others),
    ]
    again = read(shelf.leave(GAME, OTHER))
    assert again["items"] == [] and [r["reason"] for r in again["refused"]] == ["waiting", "full"]
    shelf.one(to="kid")
    shelf.pair("lea", "third", SCOPES)
    shelf.says("third")
    assert [r["reason"] for r in read(shelf.leave(GAME, to=["third"]))["refused"]] == ["full"]  # the account's
    shelf.state(shelf.listed("salon", "?console=current")[0]["id"], "installed")
    assert shelf.leave(GAME, to=["third"]).status == 201  # the open ones alone count


def test_sent_again() -> None:
    """L-23.2-4, L-23.2-5"""
    shelf = Consoles()
    same = {"client_id": cid()}
    first = shelf.leave(GAME, ABSENT, **same)
    pickup = read(first)["items"][0]["id"]
    shelf.state(pickup, "queued")
    r = shelf.leave(ABSENT, GAME, **same)
    assert r.status == 200 and [p["state"] for p in read(r)["items"]] == ["queued"]
    assert read(r)["refused"] == read(first)["refused"]
    others: tuple[dict[str, Any], ...] = ({"title_ids": [GAME]}, {"consoles": [shelf.ids["kid"]]})
    for other in others:
        assert code(shelf.leave(GAME, ABSENT, **same, **other)) == "conflict"
    assert code(shelf.leave(GAME, ABSENT, to=None, **same)) == "conflict"
    assert shelf.leave(GAME, who="kid", to=["kid"], **same).status == 201  # another device's own
    assert shelf("phone", "DELETE", f"/pickups/{pickup}").status == 204
    r = shelf.leave(GAME, ABSENT, **same)
    assert r.status == 200 and read(r)["items"] == []  # withdrawn, and not left again


def test_what_becomes_of_it() -> None:
    """L-23.3-1 to L-23.3-3, L-23.3-8"""
    shelf = Consoles()
    pickup = shelf.one()
    assert code(shelf.state(pickup, "seen", "kid")) == "forbidden"
    assert code(shelf.state(pickup, "seen", "noas")) == "not_found"
    assert code(shelf.state("pk_none", "seen")) == "not_found"
    for bad in ({"state": "waiting"}, {"state": "failed"}, {"state": "seen", "reason": "space"}, {"state": None}):
        assert code(shelf.state(pickup, **bad)) == "bad_request"
    assert code(shelf.state(pickup, "seen", reason=None)) == "bad_request"
    for state in ("seen", "seen", "queued"):
        assert read(shelf.state(pickup, state))["state"] == state
    r = shelf.state(pickup, "failed", reason="space")
    assert schema.validate("pickup", read(r)) == []
    assert read(r)["reason"] == "space" and "expires" not in read(r)
    assert shelf.state(pickup, "failed", reason="space").status == 200
    assert code(shelf.state(pickup, "installed")) == "conflict"
    assert code(shelf("noas", "DELETE", f"/pickups/{pickup}")) == "not_found"
    assert shelf("kid", "DELETE", f"/pickups/{pickup}").status == 204  # any device of the account
    assert code(shelf("kid", "DELETE", f"/pickups/{pickup}")) == "not_found"
    assert [state for _, state in shelf.told()] == ["waiting", "seen", "queued", "failed", "deleted"]


def rated(shelf: Consoles) -> tuple[RatingCap, str, str]:
    """A cap, a game it hides from a console, and one it does not."""
    for age in range(3, 19):
        cap = RatingCap(age=age, unrated="show")
        hide = shelf.app.hides(lantern.server.Account(rating_cap=cap))
        ids = sorted({a.title_id for a in shelf.app.library.apps() if a.platform == "switch"})
        hidden, shown = ([t for t in ids if hide("switch", t) is h] for h in (True, False))
        if hidden and shown:
            return cap, hidden[0], shown[0]
    raise AssertionError("the demo has no such pair")


def test_a_rating_cap() -> None:
    """L-23.1-4, L-23.2-3, L-23.3-6"""
    shelf = Consoles()
    cap, hidden, shown = rated(shelf)
    shelf.pair("lea", "capped", SCOPES, rating_cap=cap)
    assert code(shelf.says("capped", "auto")) == "forbidden"
    assert shelf.says("capped").status == 200
    left = read(shelf.leave(hidden, shown, to=["capped", "salon"]))
    assert [(r["title_id"], r["console"], r["reason"]) for r in left["refused"]] == [
        (hidden, shelf.ids["capped"], "rating_cap")
    ]
    own = next(p["id"] for p in left["items"] if p["title_id"] == hidden)
    assert {p["title_id"] for p in shelf.listed("capped")} == {shown}
    assert code(shelf("capped", "DELETE", f"/pickups/{own}")) == "not_found"
    assert code(shelf.state(own, "seen", "capped")) == "not_found"
    for title_id in (hidden, ABSENT):  # as one the library does not have
        r = shelf.leave(title_id, who="capped", to=["kid"])
        assert [x["reason"] for x in read(r)["refused"]] == ["title"]
    shelf.says("salon", "auto")
    shelf.accounts.update_user("lea", rating_cap=cap)
    said = {c["device"]: c["accept"] for c in read(shelf("phone", "GET", "/pickups/consoles"))["items"]}
    assert said["salon"] == "ask"  # capped since


def test_a_device_that_goes() -> None:
    """L-23.1-6"""
    shelf = Consoles()
    shelf.one()
    kept = shelf.one(to="kid")
    assert shelf.app.revoke_device(shelf.ids["salon"])
    assert [c["device"] for c in read(shelf("phone", "GET", "/pickups/consoles"))["items"]] == ["kid"]
    assert [p["id"] for p in shelf.listed()] == [kept] and shelf.told()[-1] == (GAME, "deleted")
    assert shelf("kid", "DELETE", "/account/devices/current").status == 204
    assert shelf.listed() == [] and shelf.app.pickup_consoles("lea") == []


def test_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """L-23.3-5: an open one expires, a final one is erased, each `days` after its last change."""
    shelf = Consoles(pickup_limits=PickupLimits(days=2))
    shelf.leave(GAME)
    done = shelf.one(OTHER)
    shelf.state(done, "installed")
    real = shelf.app._ago
    monkeypatch.setattr(shelf.app, "_ago", lambda s: real(s - 2 * 86400 - 5))
    assert [(p["title_id"], p["state"]) for p in shelf.listed()] == [(GAME, "expired")]
    assert shelf.told()[-1] == (GAME, "expired")


def test_what_is_swept(monkeypatch: pytest.MonkeyPatch) -> None:
    """For the accounts nobody comes back to, and what their requests were answered (L-23.2-4)."""
    shelf = Consoles()
    asked = cid()
    shelf.leave(GAME, client_id=asked)
    store = shelf.app.pickups
    assert store is not None and store.sent("lea", shelf.ids["phone"], asked) is not None
    real = shelf.app._ago
    monkeypatch.setattr(shelf.app, "_ago", lambda s: real(s - 31 * 86400))
    monkeypatch.setattr(shelf.app, "_due", lambda what: True)
    assert shelf("noas", "GET", "").status == 200
    assert store.sent("lea", shelf.ids["phone"], asked) is None
    assert [p.state for p in store.pickups("lea")] == ["expired"]


@pytest.mark.parametrize("sqlite", [False, True])
def test_the_servers_own_pages(sqlite: bool, tmp_path: Path) -> None:
    store = SqlitePickups(tmp_path / "pickups.db") if sqlite else MemoryPickups()
    shelf = Consoles(pickups=store)
    app, drawn = shelf.app, new_client_id()
    assert [c.device for c in app.pickup_consoles("lea")] == ["kid", "salon"]
    left = app.leave_pickups("lea", "switch", [GAME, ABSENT], [shelf.ids["salon"]], client_id=drawn)
    assert isinstance(left, LeftPickups) and left.new and [r.reason for r in left.refused] == ["title"]
    again = app.leave_pickups("lea", "switch", [GAME, ABSENT], [shelf.ids["salon"]], client_id=drawn)
    assert not again.new and again.items == left.items and again.refused == left.refused
    assert "by" not in shelf.listed()[0]
    assert app.pickups_of("lea") == left.items and app.pickups_of("noa") == []
    assert not app.withdraw_pickup("noa", left.items[0].id) and app.withdraw_pickup("lea", left.items[0].id)
    bads: tuple[dict[str, Any], ...] = ({"platform": "web"}, {"title_ids": []}, {"consoles": []}, {"client_id": "x"})
    for bad in bads:
        with pytest.raises(ValueError, match=r"platform|title_ids|consoles|client_id"):
            app.leave_pickups("lea", **{"platform": "switch", "title_ids": [GAME], **bad})
    shelf.accounts.update_user("lea", state="frozen")
    for name in ("lea", "nobody"):
        with pytest.raises(ProblemError):
            app.pickups_of(name)
    app.delete_account("lea")
    assert set(store.users()) == {"noa"}
    if isinstance(store, SqlitePickups):
        store.close()


# The clients.


def test_the_clients_over_http() -> None:
    pytest.importorskip("flask")
    pytest.importorskip("httpx")
    from lantern.client.aio import AsyncLanternClient

    shelf = Consoles()
    tokens = shelf.tokens
    with serve("flask", shelf.app) as url:
        with (
            LanternClient(url, token=tokens["phone"]) as phone,
            LanternClient(url, token=tokens["salon"], platform="switch") as console,
        ):
            assert console.say_what_pickups_do("ask").accept == "ask"
            me = next(c for c in console.iter_pickup_consoles() if c.current)
            assert phone.pickup_consoles(page_size=1).total == 2
            left = phone.leave_pickups("switch", [GAME, ABSENT], [me.id], client_id=new_client_id())
            assert [p.console for p in left.items] == [me.id] and [r.reason for r in left.refused] == ["title"]
            (one,) = console.iter_pickups(console="current", state="open")
            assert pickups.pickup_action(one, me.id, "ask") == "ask" and one.by == "phone"
            assert console.say_pickup(one.id, "queued").state == "queued"
            with pytest.raises(lantern.Conflict):
                console.say_pickup(one.id, "seen")
            assert console.say_pickup(one.id, "failed", "space").reason == "space"
            phone.withdraw_pickup(one.id)
            with pytest.raises(lantern.NotFound):
                console.say_pickup(one.id, "failed", "space")
            assert phone.pickups().items == []

        async def later() -> None:
            async with AsyncLanternClient(url, token=tokens["kid"], platform="switch") as c:
                assert (await c.say_what_pickups_do("ask")).current
                assert [x.device async for x in c.iter_pickup_consoles()] == ["kid", "salon"]
                assert (await c.pickup_consoles()).total == 2
                made = await c.leave_pickups("switch", [GAME], client_id=new_client_id())
                assert len(made.items) == 2
                (mine,) = [p async for p in c.iter_pickups(console="current")]
                assert (await c.say_pickup(mine.id, "declined")).state == "declined"
                await c.withdraw_pickup(mine.id)
                assert (await c.pickups()).total == 1

        asyncio.run(later())


def test_what_is_refused_before_it_is_sent() -> None:
    sent: list[str] = []

    def answer(request: Any) -> Any:
        sent.append(request.url)
        return doc(200, hello())

    with LanternClient("https://shelf.example.org", token="et_t", transport=FakeTransport(answer)) as c:
        drawn = new_client_id()
        for call_it in (
            lambda: c.say_what_pickups_do("always", platform="switch"),
            lambda: c.say_what_pickups_do("ask"),  # for no platform
            lambda: c.pickups(state="lost"),
            lambda: c.leave_pickups("web", ["x"], client_id=drawn),
            lambda: c.leave_pickups("switch", GAME, client_id=drawn),
            lambda: c.leave_pickups("switch", [], client_id=drawn),
            lambda: c.leave_pickups("switch", ["x"], client_id=drawn),
            lambda: c.leave_pickups("switch", [GAME], [], client_id=drawn),
            lambda: c.leave_pickups("switch", [GAME], client_id="x"),
            lambda: c.say_pickup("pk_1", "waiting"),
            lambda: c.say_pickup("pk_1", "failed"),
            lambda: c.say_pickup("", "seen"),
            lambda: c.withdraw_pickup(""),
        ):
            with pytest.raises(ValueError, match=r"."):
                call_it()
    assert sent == []
