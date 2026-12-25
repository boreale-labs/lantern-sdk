"""Telemetry (SPEC.md § 5.10): the vectors, what an app asks and sends, the server called directly, its stores, and both
clients over HTTP."""

from __future__ import annotations

import asyncio
import dataclasses
import io
import json
import logging
import multiprocessing
import re
import sqlite3
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport, hello
from fakes import doc as answer_doc
from lantern import DocumentError, Gone, LanternError, NewerSchema, NotFound, schema
from lantern import telemetry as tm
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.transport import Request
from lantern.http import Headers
from lantern.models import (
    ClientApp,
    HandshakeTelemetry,
    RatingCap,
    Telemetry,
    TelemetryApp,
    TelemetryEntry,
    TelemetryHomebrew,
    TelemetryPlay,
    TelemetrySystem,
)
from lantern.server import (
    MemoryTelemetry,
    ServerRequest,
    ServerResponse,
    SqliteTelemetry,
    TelemetryRecords,
    TelemetrySettings,
)
from lantern.server._sqlite import write_ahead
from lantern.server.telemetry import TelemetryStore
from test_conformance import free_udp, suite
from test_requirements import sent
from test_server_auth import BASE, code
from test_server_auth import doc as read

VECTORS: Any = json.loads((SPEC / "vectors" / "telemetry.json").read_text(encoding="utf-8"))
SHELF, NOTES = "org.example.exampleshelf", "org.example.frostline-notes"
CONSOLE, OTHER = "k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"
FIRST, SECOND = "Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"
GAME = "0100ABCD00010000"
MONDAY = datetime(2026, 12, 21, 9, 30, 12, tzinfo=UTC)  # of 2026-W52
APP = ClientApp(name="ExampleShelf", version="2.7.0")
SYSTEM = TelemetrySystem(model="switch-oled", version="23.0.1")
HISTORY: dict[str, Any] = {"uses": ["view", "history"], "history_days": 365}


def named(cases: Any) -> pytest.MarkDecorator:
    return pytest.mark.parametrize("case", cases, ids=lambda c: str(c["name"]).replace(" ", "-"))


# What an app asks and sends, by the vectors.


@named(VECTORS["minutes"])
def test_the_minutes_of_a_week(case: dict[str, Any]) -> None:
    """L-5.10-17"""
    document = Telemetry.from_json(VECTORS["sent"][case["document"]])
    assert tm.minutes_played(document, case["title_id"], case["week"]) == (case["minutes"], case["whole"])


def choice(c: tm.Choice | None) -> Any:
    if c is None:
        return None
    out: dict[str, Any] = {"sections": [*c.sections], "uses": [*c.uses]}
    if "history" in c.uses:
        out["history_days"] = c.history_days
    return out | ({"rankings_accounts": c.rankings_accounts} if "rankings" in c.uses else {})


@named(VECTORS["plans"])
def test_the_plans(case: dict[str, Any]) -> None:
    """L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-45, L-5.10-47, L-5.10-50"""
    agreed = tm.Agreement.from_json({"consent": FIRST, **case["agreed"]}) if case["agreed"] else None
    offer = HandshakeTelemetry.from_json(case["telemetry"])
    found = tm.plan(offer, case["history_days"], agreed, case["rankings_accounts"])
    assert (choice(found.ask), choice(found.send)) == (case["ask"], case["send"])


@named(VECTORS["documents"])
def test_the_documents(case: dict[str, Any]) -> None:
    """L-5.10-15, L-5.10-20, L-5.10-21, L-5.10-48"""
    if "kept" in case:
        assert {"schema": 1, **tm.read(case["document"])} == case["kept"]
    else:
        assert (case["status"], case["code"]) == (400, "bad_request")
        with pytest.raises(DocumentError):
            tm.read(case["document"])


@named(VECTORS["entries"])
def test_the_entries(case: dict[str, Any]) -> None:
    """L-5.10-43: an entry none of whose uses is left is read like another; a document sent needs one."""
    entry = TelemetryEntry.from_json(case["entry"])
    assert entry.telemetry is not None
    assert (entry.uses, entry.telemetry.uses) == (case["entry"]["uses"], case["entry"]["uses"])
    assert entry.to_json() == case["entry"]
    assert schema.validate("telemetry-entry", case["entry"]) == []
    sent = {"schema": 1, **case["entry"]["telemetry"]}
    assert (schema.validate("telemetry", sent) == []) is bool(entry.uses)


OFFER = HandshakeTelemetry(sections=["system", "apps", "play"], uses=["view", "statistics", "history"])


def test_an_agreement_from_the_first_question_to_the_last() -> None:
    """L-5.10-9, L-5.10-10, L-5.10-14: what was refused is not asked again; a new consent only for a yes."""
    first = tm.plan(OFFER, 30)
    assert first.send is None
    none = first.answered()
    assert none.consent is None
    assert (tm.plan(OFFER, 30, none).ask, tm.plan(OFFER, 30, none).send) == (None, None)

    some = first.answered(sections=["system"], uses=["view", "history"])
    assert some.consent is not None
    assert tm.CONSENT.match(some.consent)
    then = tm.plan(OFFER, 30, some)
    assert (then.ask, then.refused) == (None, ("apps", "play"))
    assert then.send == tm.Choice(("system",), ("view", "history"), 30)

    more = tm.plan(OFFER, None, some)  # the history is now kept without a limit
    assert more.ask == tm.Choice((), ("history",), None)
    assert more.send == then.send, "until they answer, as it was"
    refused = more.answered()
    assert refused.consent == some.consent
    assert (tm.plan(OFFER, None, refused).ask, refused.history_days) == (None, 30)
    accepted = more.answered(uses=["history"])
    assert accepted.consent not in (None, some.consent)
    assert tm.plan(OFFER, None, accepted).send == tm.Choice(("system",), ("view", "history"), None)
    with pytest.raises(ValueError, match="nothing to ask"):
        then.answered(uses=["view"])
    with pytest.raises(ValueError, match="only what the user was asked"):
        first.answered(uses=["messages"])


def test_an_agreement_is_kept_as_json() -> None:
    first = tm.plan(OFFER, None)
    for agreed in (
        tm.Agreement(),
        first.answered(),
        first.answered(["system"], ["view"]),
        first.answered(["system"], ["view", "history"]),
        tm.plan(OFFER, 30).answered(["apps"], ["statistics", "history"]).without("history"),
    ):
        assert tm.Agreement.from_json(json.loads(json.dumps(agreed.to_json()))) == agreed
    kept = first.answered(["system"], ["view"]).to_json()
    with pytest.raises(NewerSchema):
        tm.Agreement.from_json({**kept, "schema": 2})
    bad: Any
    for bad in ({}, [], {**kept, "consent": "short"}, {**kept, "uses": ["view", "view"]}, {**kept, "history_days": -1}):
        with pytest.raises(DocumentError):
            tm.Agreement.from_json(bad)


def test_what_was_stopped_is_the_users_own_choice() -> None:
    """L-5.10-11, L-5.10-32"""
    agreed = tm.plan(OFFER, 30).answered(["system", "play"], ["view", "history"])
    entry = TelemetryEntry.from_json({**ENTRY, "stopped": ["play", "history"]})
    after = agreed.taking(entry)
    assert (after.sections, after.uses, after.history_days, after.consent) == (
        ("system",),
        ("view",),
        0,
        agreed.consent,
    )
    assert tm.plan(OFFER, 30, after).ask is None
    over = agreed.ended()
    assert (tm.plan(OFFER, 30, over).ask, tm.plan(OFFER, 30, over).send) == (None, None)


def test_a_document_holds_what_was_agreed_to_alone() -> None:
    """L-5.10-4, L-5.10-16"""
    agreed = tm.plan(OFFER, None).answered(["system", "apps"], ["view", "history"])
    planned = tm.plan(OFFER, None, agreed)
    play = TelemetryPlay(first_week="2026-W52", last_week="2026-W52", titles=[])
    made = tm.document(planned, APP, system=SYSTEM, apps=[], homebrew=[TelemetryHomebrew(name="Radio")], play=play)
    assert made is not None
    assert made.to_json() == {
        "schema": 1,
        "consent": agreed.consent,
        "uses": ["view", "history"],
        "history_days": None,
        "refused": ["play"],
        "app": {"name": "ExampleShelf", "version": "2.7.0"},
        "system": {"model": "switch-oled", "version": "23.0.1"},
        "apps": [],
    }
    unread = tm.document(planned, APP, system=SYSTEM)
    assert unread is not None
    assert unread.apps is None, "not known is not empty"
    assert tm.document(tm.plan(OFFER, None), APP, system=SYSTEM) is None
    with pytest.raises(DocumentError, match="version"):
        tm.document(planned, APP, system=TelemetrySystem(version="x" * 65))


def test_weeks_and_ids() -> None:
    assert [tm.week_of(d) for d in (MONDAY.date(), datetime(2027, 1, 3, tzinfo=UTC).date())] == ["2026-W52", "2026-W53"]
    assert tm.week_start("2026-W52") == MONDAY.date()
    assert [tm.week_start(w) for w in ("2026-W54", "2026-W52\n", "2026-12-21", None)] == [None] * 4
    ids = {tm.new_console_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(tm.CONSOLE_ID.match(i) for i in ids)


# The server.


def document(**changes: Any) -> dict[str, Any]:
    out = {
        "schema": 1,
        "consent": FIRST,
        "uses": ["view", "messages"],
        "refused": [],
        "app": {"name": "ExampleShelf", "version": "2.7.0"},
        "system": {"model": "switch-oled", "version": "23.0.1"},
        "apps": [{"title_id": GAME, "app_id": GAME, "type": "base", "version_code": 0}],
        "play": {
            "first_week": "2026-W51",
            "last_week": "2026-W52",
            "partial": ["2026-W52"],
            "titles": [{"title_id": GAME, "weeks": {"2026-W51": 340, "2026-W52": 20}}],
        },
        **changes,
    }
    return {k: v for k, v in out.items() if v is not None or k == "history_days"}


ENTRY: dict[str, Any] = {
    "platform": "switch",
    "console": CONSOLE,
    "homebrew": SHELF,
    "received": "2026-12-22T19:30:00Z",
    "size": 100,
    "device": "Living room Switch",
    "device_id": "d_1",
    "uses": ["view"],
    "sections": ["system"],
    "refused": [],
    "stopped": [],
}


class Shelf:
    """A server with `lea` (two consoles, and one without the scope) and `noa`, its clock in the test's hands."""

    def __init__(self, store: TelemetryStore, **settings: Any) -> None:
        settings.setdefault("uses", tm.USES)
        self.accounts, self.store, self.at = demo_accounts(), store, MONDAY
        self.app = make_lantern(
            build_library(), accounts=self.accounts, telemetry=store, telemetry_settings=TelemetrySettings(**settings)
        )
        self.records.now = lambda: self.at
        self.tokens: dict[str, str] = {}
        self.ids: dict[str, str] = {}
        for user, device, scopes in (
            ("lea", "lea", ("library", "account")),
            ("lea", "lea-2", ("library", "account")),
            ("lea", "deck", ("library",)),
            ("noa", "noa", ("library", "account", "admin")),
        ):
            self.pair(user, device, scopes)

    @property
    def records(self) -> TelemetryRecords:
        assert self.app.telemetry is not None
        return self.app.telemetry

    def pair(self, user: str, device: str, scopes: tuple[str, ...]) -> None:
        if self.accounts.user(user) is None:
            self.accounts.create_user(user, ("library", "account", "admin"))
        self.tokens[device], made = self.accounts.issue(user, device, scopes)
        self.ids[device] = made.id

    def __call__(
        self, who: str | None, method: str, path: str, body: bytes = b"", platform: str | None = None
    ) -> ServerResponse:
        full = path if path.startswith("/.well") else BASE + path
        full, _, query = full.partition("?")
        headers = {"Host": "lantern.example.org"}
        if who is not None:
            headers["Authorization"] = f"Bearer {self.tokens[who]}"
        if body:
            headers["Content-Type"] = "application/json"
        if platform is not None:
            headers["Lantern-Platform"] = platform
        params = dict(p.split("=", 1) for p in query.split("&") if p)
        return self.app.handle(
            ServerRequest(method, full, params, Headers(headers), body, scheme="https", target=full, remote="192.0.2.7")
        )

    def send(
        self,
        doc: dict[str, Any] | None = None,
        who: str = "lea",
        console: str = CONSOLE,
        homebrew: str = SHELF,
        platform: str | None = "switch",
    ) -> ServerResponse:
        return self(who, "PUT", f"/telemetry/{console}/{homebrew}", json.dumps(doc or document()).encode(), platform)

    def sent(self, status: int = 200, *args: Any, **kwargs: Any) -> Any:
        r = self.send(*args, **kwargs)
        assert r.status == status, r.body
        return read(r)

    def items(self, who: str = "lea", query: str = "") -> list[Any]:
        r = self(who, "GET", "/telemetry" + query)
        assert r.status == 200, r.body
        found: list[Any] = read(r)["items"]
        return found

    def entry(self, console: str = CONSOLE, homebrew: str = SHELF) -> Any:
        r = self("lea", "GET", f"/telemetry/{console}/{homebrew}")
        assert r.status == 200, r.body
        assert schema.validate("telemetry-entry", read(r)) == []
        return read(r)

    def erase(self, path: str = "", who: str = "lea") -> int:
        return self(who, "DELETE", "/telemetry" + path).status

    def hello(self, who: str | None = "lea") -> Any:
        return read(self(who, "GET", "/.well-known/lantern"))

    def everything(self) -> str:
        """All that the store holds, as text."""
        found = [*self.store.entries()]
        return repr([(e, self.store.document(e.key), self.store.history(e.key)) for e in found])


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[TelemetryStore]:
    if request.param == "memory":
        yield MemoryTelemetry()
    else:
        with SqliteTelemetry(tmp_path / "telemetry.db") as kept:
            yield kept


def test_off_until_its_owner_names_a_use() -> None:
    """L-5.10-1, L-5.10-3: at 0, nothing said of it, and 404 on every route."""
    desk = Shelf(MemoryTelemetry(), uses=())
    said = desk.hello()
    assert said["features"]["telemetry"] == 0
    assert "telemetry" not in said
    assert not [k for k in said["limits"] if k.startswith("telemetry")]
    assert (desk("lea", "GET", "/telemetry").status, desk.send().status, desk.erase()) == (404, 404, 404)


def test_announced() -> None:
    """L-5.10-1, L-5.10-35: in the specification's order; no limit to the history, none said."""
    desk = Shelf(MemoryTelemetry(), uses=("history", "view"), sections=("play", "system"), days=90, history_days=None)
    said = desk.hello()
    assert said["telemetry"] == {"sections": ["system", "play"], "uses": ["view", "history"]}
    assert (said["limits"]["telemetry_size"], said["limits"]["telemetry_days"]) == (1 << 20, 90)
    assert "telemetry_history_days" not in said["limits"]
    desk.records.settings = TelemetrySettings(uses=("view", "history"), history_days=7)
    assert desk.hello()["limits"]["telemetry_history_days"] == 7
    desk.records.settings = TelemetrySettings(uses=("view",))
    assert "telemetry_history_days" not in desk.hello()["limits"]
    for who in ("deck", None):
        said = desk.hello(who)
        assert (said["features"]["telemetry"], "telemetry" in said) == (0, False)


@pytest.mark.parametrize(
    "bad",
    [
        {"uses": ("history",)},
        {"uses": ("view", "sale")},
        {"uses": "view"},
        {"sections": ("serial",)},
        {"size": 1 << 15},
        {"size": (4 << 20) + 1},
        {"days": 29},
        {"days": 367},
        {"history_days": 0},
        {"entries": 0},
    ],
    ids=str,
)
def test_settings_that_say_what_they_may_not(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="telemetry"):
        TelemetrySettings(**bad)


def test_telemetry_needs_accounts_and_a_store() -> None:
    with pytest.raises(ValueError, match="give accounts too"):
        make_lantern(telemetry=MemoryTelemetry())
    with pytest.raises(ValueError, match="needs telemetry"):
        make_lantern(accounts=demo_accounts(), telemetry=None, telemetry_settings=TelemetrySettings())


def test_the_accounts_own_and_nobody_elses(store: TelemetryStore) -> None:
    """L-5.10-25"""
    desk = Shelf(store)
    desk.sent(201)
    assert (desk("deck", "GET", "/telemetry").status, desk(None, "GET", "/telemetry").status) == (403, 401)
    assert read(desk("lea", "GET", "/account"))["totals"]["telemetry"] == 1
    assert desk.items("noa") == []
    one = f"/{CONSOLE}/{SHELF}"
    assert desk("noa", "GET", "/telemetry" + one).status == 404
    assert [desk.erase(p, "noa") for p in (one + "/view", one, "")] == [404, 204, 204]
    assert len(desk.items("lea-2")) == 1


def test_kept_without_what_is_not_defined(store: TelemetryStore) -> None:
    """L-5.10-16, L-5.10-21, L-5.10-22: whole, in place of the last, dated to the minute."""
    desk = Shelf(store, uses=("view",))
    got = desk.sent(201, document(serial="fictional", system={"model": "switch-oled", "serial": "fictional"}))
    assert (got["uses"], got["sections"], got["received"]) == (
        ["view"],
        ["system", "apps", "play"],
        "2026-12-21T09:30:00Z",
    )
    assert (got["device"], got["device_id"], got["platform"]) == ("lea", desk.ids["lea"], "switch")
    assert "fictional" not in desk.everything()
    entry = desk.entry()
    kept = entry.pop("telemetry")
    assert entry == got
    assert (kept["schema"], kept["play"], kept["uses"]) == (1, document()["play"], ["view"])
    shown = {k: v for k, v in kept.items() if k in ("app", *tm.SECTIONS)}
    assert got["size"] == len(json.dumps(shown, separators=(",", ":")).encode())
    got = desk.sent(200, document(play=None, apps=[]))
    assert (got["sections"], desk.entry()["telemetry"]["apps"]) == (["system", "apps"], [])
    assert len(desk.items()) == 1


def test_one_for_each_console_and_app(store: TelemetryStore) -> None:
    """The last received first; no more than the server's own bound, and none dropped for it."""
    desk = Shelf(store, entries=3)
    for console, homebrew in ((CONSOLE, SHELF), (OTHER, SHELF), (CONSOLE, NOTES)):
        desk.sent(201, console=console, homebrew=homebrew)
    desk.sent(200)
    assert [(i["console"], i["homebrew"]) for i in desk.items()] == [(CONSOLE, SHELF), (CONSOLE, NOTES), (OTHER, SHELF)]
    page = read(desk("lea", "GET", "/telemetry?page_size=2"))
    rest = read(desk("lea", "GET", f"/telemetry?page_size=2&cursor={page['next']}"))
    assert (page["total"], len(page["items"]), len(rest["items"]), rest["next"]) == (3, 2, 1, None)
    r = desk.send(console=OTHER, homebrew=NOTES)
    assert (r.status, code(r)) == (413, "too_large")
    desk.sent(200)
    assert (desk.erase(), desk.items()) == (204, [])


def test_what_is_not_taken_changes_nothing(store: TelemetryStore) -> None:
    """L-5.10-20, L-5.10-23"""
    desk = Shelf(store, uses=("view", "history"), size=1 << 16)
    desk.sent(201, document(uses=["view"]))
    before = desk.everything()
    for args, status, why in (
        ({"platform": None}, 400, "bad_request"),
        ({"console": "short"}, 400, "bad_request"),
        ({"homebrew": "frostline"}, 400, "bad_request"),
        ({"doc": document(consent="short")}, 400, "bad_request"),
        ({"doc": document(uses=["view", "history"])}, 400, "bad_request"),
        ({"doc": document(uses=["messages"])}, 403, "forbidden"),
        ({"doc": document(homebrew=[{"name": "x" * 200}] * 400)}, 413, "too_large"),
        ({"doc": document(schema=2)}, 422, "unsupported_schema"),
    ):
        r = desk.send(**args)
        assert (r.status, code(r)) == (status, why), args
    assert desk.everything() == before
    r = desk.send(document(system={"version": "Mira\u0007"}))
    assert b"Mira" not in r.body, "a refusal does not say back what it was sent"


def test_a_cap_hides_its_games(store: TelemetryStore) -> None:
    """L-5.10-26"""
    desk = Shelf(store)
    lib = build_library()
    rated = next(t.title_id for t in lib.titles(()) if t.platform == "switch" and t.ratings)
    unknown = "0100FFFFFFFF0000"
    games = (rated, unknown)
    desk.sent(
        201,
        document(
            apps=[{"title_id": t, "app_id": t, "type": "base", "version_code": 0} for t in games],
            play={**document()["play"], "titles": [{"title_id": t, "weeks": {}} for t in games]},
        ),
    )

    def seen() -> list[set[str]]:
        kept = desk.entry()["telemetry"]
        return [{a["title_id"] for a in kept["apps"]}, {t["title_id"] for t in kept["play"]["titles"]}]

    assert seen() == [{*games}, {*games}]
    desk.accounts.update_device(desk.ids["lea"], rating_cap=RatingCap(age=0))
    assert seen() == [{unknown}, {unknown}]


def test_a_choice_stopped(store: TelemetryStore) -> None:
    """L-5.10-28, L-5.10-30: at once, and for as long as the agreement is the same."""
    desk = Shelf(store)
    one = f"/{CONSOLE}/{SHELF}"
    desk.sent(201)
    assert [desk.erase(one + c) for c in ("/messages", "/play", "/play")] == [204] * 3
    assert not re.search(r"\b340\b", desk.everything())  # whole: an id drawn may hold these digits
    for _ in range(2):
        entry = desk.entry()
        assert (entry["uses"], entry["sections"], entry["stopped"]) == (
            ["view"],
            ["system", "apps"],
            ["messages", "play"],
        )
        desk.sent(200)
    entry = desk.sent(200, document(consent=SECOND))
    assert (entry["stopped"], entry["uses"]) == ([], ["view", "messages"])
    assert [desk.erase(p) for p in (one + "/unknown_choice", f"/{OTHER}/{SHELF}/view")] == [404, 404]


def test_the_last_use_stopped_is_all_of_it(store: TelemetryStore) -> None:
    """L-5.10-29, L-5.10-31"""
    desk = Shelf(store)
    desk.sent(201, document(uses=["view", "downloads"]))
    assert desk.erase(f"/{CONSOLE}/{SHELF}/view") == 204
    assert (desk.items(), desk.everything()) == ([], "[]")
    r = desk.send()
    assert (r.status, code(r), desk.items()) == (410, "gone", [])
    desk.sent(201, document(consent=SECOND))
    assert (desk.erase(f"/{CONSOLE}/{SHELF}"), desk.erase(f"/{CONSOLE}/{SHELF}")) == (204, 204)
    assert desk.send(document(consent=SECOND)).status == 410


def test_a_device_gone_takes_its_telemetry(store: TelemetryStore) -> None:
    """L-5.10-33: signed out, or revoked whichever way; another device's stays."""
    desk = Shelf(store)
    desk.sent(201)
    desk.sent(201, who="lea-2", console=OTHER)
    assert desk("lea", "DELETE", "/account/devices/current").status == 204
    assert [e.console for e in store.entries()] == [OTHER], "at once, before anything is read"
    r = desk.send(who="lea-2")
    assert (r.status, code(r)) == (410, "gone")
    desk.accounts.revoke(desk.ids["lea-2"])  # not through the app
    desk.records.sweep()
    assert [*store.entries()] == []
    assert store.ended(("lea", OTHER, SHELF)) == FIRST


def test_an_account_deleted_leaves_nothing(store: TelemetryStore) -> None:
    """L-5.10-33, SPEC.md § 5.7: even what it stopped."""
    desk = Shelf(store)
    desk.sent(201)
    desk.sent(201, console=OTHER)
    desk.erase(f"/{OTHER}/{SHELF}")
    desk.app.delete_account("lea")
    assert ([*store.entries()], store.ended(("lea", OTHER, SHELF))) == ([], None)
    desk.pair("lea", "lea", ("library", "account"))
    desk.sent(201)
    desk.accounts.delete_user("lea")  # not through the app
    desk.records.sweep()
    assert ([*store.entries()], store.ended(("lea", CONSOLE, SHELF))) == ([], None)


def test_turned_off_still_erased(store: TelemetryStore) -> None:
    """L-5.10-5: no use left, 403 for a document; what is kept is read and erased by its user; then 0."""
    desk = Shelf(store)
    desk.sent(201)
    desk.records.settings = TelemetrySettings()
    said = desk.hello()
    assert (said["features"]["telemetry"], said["telemetry"]["uses"]) == (1, [])
    assert (desk.entry()["uses"], desk.records.entries(use="view")) == ([], [])
    assert desk.entry()["telemetry"] == document(uses=[])
    r = desk.send()
    assert (r.status, code(r)) == (403, "forbidden")
    assert desk.erase(f"/{CONSOLE}/{SHELF}/play") == 204
    assert desk.entry()["sections"] == ["system", "apps"]
    assert desk.erase() == 204
    assert desk.hello()["features"]["telemetry"] == 0
    assert desk("lea", "GET", "/telemetry").status == 404


def test_what_the_owner_no_longer_offers_is_erased(store: TelemetryStore) -> None:
    """L-5.10-42, L-5.10-30: and what was stopped is not forgotten with it."""
    desk = Shelf(store)
    one = f"/{CONSOLE}/{SHELF}"
    desk.sent(201, document(uses=["view", "messages", "history"], history_days=None))
    desk.erase(one + "/messages")
    desk.records.settings = TelemetrySettings(sections=("system", "apps"), uses=("view", "history"))
    (kept,) = store.entries()
    assert kept.sections == ("system", "apps")
    assert not re.search(r"\b340\b", desk.everything())  # whole: an id drawn may hold these digits
    desk.records.settings = TelemetrySettings(uses=("view",))
    assert store.history(kept.key) is None
    desk.records.settings = TelemetrySettings(uses=("messages",))
    assert (desk.entry()["uses"], desk.entry()["sections"]) == ([], [])
    assert "switch-oled" not in desk.everything()
    assert desk.send(document()).status == 403, "messages is stopped, for the same agreement"
    # A server that starts with other settings than the last time.
    desk.records.settings = TelemetrySettings(uses=("view", "history"))
    desk.sent(200, document(**HISTORY))
    again = Shelf(store, sections=("system",), uses=("view", "history"))
    again.accounts, again.records._devices = desk.accounts, desk.records._devices
    again.records.sweep()
    held = store.history(kept.key)
    assert held is not None
    assert ({c["part"] for c in held.changes}, held.play) == ({"app", "system"}, {})


def test_no_history_holds_what_slows_a_console(store: TelemetryStore) -> None:
    """L-5.10-64: from one document to the next, it would tell the days of its downloads."""
    desk = Shelf(store, history_days=None)
    group = {"link": "wifi", "bars": 1, "downloads": 3, "rate": 9400000, "slowed_by": {"network": 2}}
    slow = {"first_week": "2026-W49", "last_week": "2026-W52", "groups": [group]}
    desk.sent(201, document(**HISTORY, transfers=slow))
    desk.at += timedelta(days=1)
    desk.sent(200, document(**HISTORY, transfers={**slow, "groups": [{**group, "downloads": 4}]}))
    assert desk.entry()["telemetry"]["transfers"]["groups"][0]["downloads"] == 4
    held = desk.records.history("lea", CONSOLE, SHELF)
    assert held is not None
    assert "9400000" not in json.dumps(held.to_json())
    assert {c["part"] for c in held.changes} <= {"app", "system", "apps", "homebrew"}


def test_the_history(store: TelemetryStore) -> None:
    """L-5.10-36 to L-5.10-38: what changed, by the day it came, and whole weeks of play."""
    desk = Shelf(store, history_days=None)
    entry = desk.sent(201, document(**HISTORY))
    assert entry["history"] == {"since": "2026-12-21", "days": 365}
    assert desk.entry()["telemetry"]["history_days"] == 365
    newer = document(**HISTORY, system={"model": "switch-oled", "version": "23.1.0"}, apps=[])
    desk.at += timedelta(days=1)
    desk.sent(200, newer)
    held = desk.records.history("lea", CONSOLE, SHELF, use="view")
    assert held is not None
    assert [c for c in held.changes if c["day"] == "2026-12-22"] == [
        {"day": "2026-12-22", "part": "system", "before": document()["system"], "after": newer["system"]},
        {"day": "2026-12-22", "part": "apps", "before": document()["apps"][0]},
    ]
    assert held.play == {"2026-W51": {GAME: 340}}
    assert desk.records.history("lea", CONSOLE, SHELF, use="statistics") is None
    (kept,) = desk.records.entries("lea")
    assert kept.history_size == len(json.dumps(held.to_json(), separators=(",", ":")))
    unread = document(**HISTORY, system=None, apps=[])
    desk.sent(200, unread)
    desk.sent(200, unread)
    held = desk.records.history("lea", CONSOLE, SHELF)
    assert held is not None
    assert held.changes[-1] == {"day": "2026-12-22", "part": "system", "known": False}
    assert len([c for c in held.changes if "known" in c]) == 1
    assert desk.erase(f"/{CONSOLE}/{SHELF}/play") == 204
    held = desk.records.history("lea", CONSOLE, SHELF)
    assert held is not None
    assert held.play == {}
    desk.sent(200, document(**HISTORY, refused=["apps"], apps=None))
    assert "'part': 'apps'" not in desk.everything(), "refused, a section goes from the history too"
    desk.at += timedelta(days=1)
    assert "history" not in desk.sent(200, document(uses=["view"]))
    assert "before" not in desk.everything()
    assert desk.sent(200, document(**HISTORY))["history"]["since"] == "2026-12-23"


@pytest.mark.parametrize("days", [800_000, 10**9, (1 << 53) - 1])
def test_a_history_of_more_days_than_a_calendar_holds(store: TelemetryStore, days: int) -> None:
    """L-5.10-15, L-5.10-36: taken, given back as it was told, and nothing is erased for it."""
    desk = Shelf(store, history_days=None)
    history = {**HISTORY, "history_days": days}
    assert desk.sent(201, document(**history))["history"] == {"since": "2026-12-21", "days": days}
    desk.at += timedelta(days=100)
    assert desk.sent(200, document(**history, apps=[]))["history"] == {"since": "2026-12-21", "days": days}
    assert desk.entry()["telemetry"]["history_days"] == days
    held = desk.records.history("lea", CONSOLE, SHELF)
    assert held is not None
    assert {c["day"] for c in held.changes} == {"2026-12-21", "2027-03-31"}
    desk.records.settings = dataclasses.replace(desk.records.settings, history_days=days)  # the server's own too
    assert desk.entry()["history"] == {"since": "2026-12-21", "days": days}


def test_what_is_too_old(store: TelemetryStore) -> None:
    """L-5.10-34, L-5.10-36: a console silent for too long goes, unless its history has no limit on both sides."""
    desk = Shelf(store, days=30, history_days=None)
    desk.sent(201)
    desk.sent(201, document(uses=["view", "history"], history_days=None), console=OTHER)
    desk.at = MONDAY + timedelta(days=29)
    assert len(desk.items()) == 2
    desk.at = MONDAY + timedelta(days=31)
    assert [i["console"] for i in desk.items()] == [OTHER]
    assert store.ended(("lea", CONSOLE, SHELF)) is None, "nobody stopped it"
    desk.records.settings = dataclasses.replace(desk.records.settings, history_days=10)  # the server's own goes down
    assert [*store.entries()] == []


def test_a_history_is_cut_to_the_shorter_of_both(store: TelemetryStore) -> None:
    """L-5.10-36"""
    desk = Shelf(store, history_days=100)
    desk.sent(201, document(**HISTORY))
    desk.at = MONDAY + timedelta(days=20)
    desk.sent(200, document(**HISTORY, apps=[], play=None))
    assert desk.entry()["history"] == {"since": "2026-12-21", "days": 100}
    desk.records.settings = dataclasses.replace(desk.records.settings, history_days=15)
    held = desk.records.history("lea", CONSOLE, SHELF)
    assert held is not None
    assert ({c["day"] for c in held.changes}, held.play) == ({"2027-01-10"}, {})
    assert desk.entry()["history"] == {"since": "2026-12-26", "days": 15}
    entry = desk.sent(200, document(uses=["view", "history"], history_days=5, apps=[], play=None))
    assert entry["history"] == {"since": "2027-01-05", "days": 5}


def test_the_servers_own_pages_read_by_use(store: TelemetryStore) -> None:
    """L-5.10-22, L-5.10-27: only what is in effect for that use."""
    desk = Shelf(store)
    desk.sent(201, document(uses=["view", "downloads"]))
    desk.sent(201, document(uses=["statistics"]), who="noa", console=OTHER)
    records = desk.records
    assert [e.user for e in records.entries()] == ["noa", "lea"]
    assert [e.user for e in records.entries(use="view")] == ["lea"]
    assert [e.device_id for e in records.entries(use="downloads")] == [desk.ids["lea"]]
    seen = records.document("lea", CONSOLE, SHELF, use="view")
    assert seen is not None
    assert seen["system"] == document()["system"]
    assert records.document("lea", CONSOLE, SHELF, use="statistics") is None
    assert records.document("lea", OTHER, SHELF) is None


def test_nothing_of_it_is_logged(caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]) -> None:
    caplog.set_level(logging.DEBUG)
    desk = Shelf(MemoryTelemetry())
    desk.sent(201)
    desk.send(document(consent="short"))
    desk.entry()
    desk.erase()
    said = capsys.readouterr()
    text = caplog.text + said.out + said.err
    assert not [w for w in (CONSOLE, FIRST, GAME, "switch-oled") if w in text]


# The SQLite file.


def test_the_file_survives_a_restart_and_a_newer_one_is_left_alone(tmp_path: Path) -> None:
    from lantern.server.sqlite_telemetry import TelemetrySchemaError

    path = tmp_path / "telemetry.db"
    with SqliteTelemetry(path) as first:
        Shelf(first).sent(201, document(**HISTORY))
        before = [(e, first.document(e.key), first.history(e.key)) for e in first.entries()]
    with SqliteTelemetry(path) as again:
        assert [(e, again.document(e.key), again.history(e.key)) for e in again.entries()] == before
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 2")
    db.close()
    held = path.read_bytes()
    with pytest.raises(TelemetrySchemaError, match="newer"):
        SqliteTelemetry(path)
    assert path.read_bytes() == held


def test_what_is_erased_leaves_the_file(tmp_path: Path) -> None:
    """L-5.10-29: from its pages and from its log."""
    path = tmp_path / "telemetry.db"
    with SqliteTelemetry(path) as store:
        desk = Shelf(store)
        desk.sent(201, document(system={"version": "marker-of-this-console"}, **HISTORY))

        def held() -> bytes:
            return b"".join(p.read_bytes() for p in tmp_path.iterdir())

        assert b"marker-of-this-console" in held()
        desk.erase(f"/{CONSOLE}/{SHELF}/system")
        assert b"marker-of-this-console" not in held()
        assert GAME.encode() in held()
        desk.erase()
        assert GAME.encode() not in held()


def _open_store(path: str, ready: Any, failed: Any) -> None:
    try:
        ready.wait(30)
        for n in range(12):
            SqliteTelemetry(f"{path}-{n}.db").close()
            ready.wait(30)
    except BaseException as e:
        failed.put(repr(e))
        ready.abort()


def test_processes_that_create_the_same_file_at_once(tmp_path: Path) -> None:
    """SQLite does not wait for the switch to WAL, whatever busy_timeout says."""
    context = multiprocessing.get_context("spawn")
    ready, failed = context.Barrier(4), context.Queue()
    found = [context.Process(target=_open_store, args=(str(tmp_path / "t"), ready, failed)) for _ in range(4)]
    for p in found:
        p.start()
    for p in found:
        p.join(60)
    assert [p.exitcode for p in found] == [0] * 4
    assert failed.empty(), failed.get()
    assert len([*tmp_path.glob("t-*.db")]) == 12


def test_the_switch_to_wal_waits_then_says_why(tmp_path: Path) -> None:
    path = tmp_path / "locked.db"
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("CREATE TABLE t (x)")
    holder.execute("BEGIN EXCLUSIVE")
    db = sqlite3.connect(path, isolation_level=None, timeout=0)
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            write_ahead(db, seconds=0.1)
        holder.execute("COMMIT")
        write_ahead(db, seconds=0.1)
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    finally:
        db.close()
        holder.close()


# The clients.


def fake_server(uses: list[str], **limits: Any) -> Callable[[Request], Any]:
    said = hello(
        features={"library": 1, "telemetry": 1},
        telemetry={"sections": ["system", "apps"], "uses": uses},
        limits={"telemetry_size": 1 << 16, "telemetry_days": 180, **limits},
    )

    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            return answer_doc(body=said)
        raise AssertionError(f"{r.method} {r.url} should not have left")

    return answer


def client_of(t: FakeTransport, platform: str | None = "switch") -> LanternClient:
    return LanternClient(
        "http://127.0.0.1:8080", transport=t, user_agent="LanternTest/1.0", platform=platform, token="et_lea"
    )


def test_nothing_leaves_when_it_should_not() -> None:
    """L-5.10-4, L-5.10-6: where the server does not announce it, or beyond what was agreed to."""
    c = client_of(FakeTransport(fake_server(["view", "messages", "history"], telemetry_history_days=30)))
    first = c.plan_telemetry()
    assert first.ask == tm.Choice(("system", "apps"), ("view", "messages", "history"), 30)
    agreed = first.answered(["system"], ["view", "history"])
    made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM)
    assert made is not None
    for refused in (
        first.agreed,
        agreed.ended(),
        agreed.without("view"),
        agreed.without("system"),
        agreed.without("history"),
        dataclasses.replace(agreed, consent=SECOND),
        dataclasses.replace(agreed, history_days=7),
    ):
        with pytest.raises(LanternError, match=r"no telemetry leaves|not what its user agreed to"):
            c.send_telemetry(CONSOLE, SHELF, made, refused)
    beyond: Any
    for beyond in ({"uses": ["view", "messages"]}, {"apps": [], "refused": []}, {"play": document()["play"]}):
        with pytest.raises(LanternError, match="not what its user agreed to"):
            c.send_telemetry(CONSOLE, SHELF, Telemetry.from_json({**made.to_json(), **beyond}), agreed)
    all_ = first.answered(["system", "apps"], ["view"])
    big = tm.document(
        c.plan_telemetry(all_),
        APP,
        apps=[TelemetryApp(title_id=GAME, app_id=f"{n:016}", type="dlc", version_code=0) for n in range(900)],
    )
    assert big is not None
    with pytest.raises(ValueError, match="65536 bytes at most"):
        c.send_telemetry(CONSOLE, SHELF, big, all_)
    with pytest.raises(ValueError, match="needs a platform"):
        client_of(FakeTransport(fake_server(["view"])), None).send_telemetry(CONSOLE, SHELF, made, agreed)
    for off in (
        client_of(FakeTransport(fake_server([]))),
        client_of(FakeTransport(lambda r: answer_doc(body=hello()))),
    ):
        assert (off.plan_telemetry(agreed).ask, off.plan_telemetry(agreed).send) == (None, None)
        with pytest.raises(LanternError, match="no telemetry leaves"):
            off.send_telemetry(CONSOLE, SHELF, made, agreed)


def test_names_the_client_refuses() -> None:
    c = client_of(FakeTransport(fake_server(["view"])))
    for args in (
        (CONSOLE,),
        (None, SHELF),
        (None, None, "view"),
        ("short", SHELF),
        (CONSOLE, "shelf"),
        (CONSOLE, SHELF, "all"),
    ):
        with pytest.raises(ValueError, match=r"telemetry|console|homebrew"):
            c.stop_telemetry(*args)


def test_what_leaves_is_the_document_alone() -> None:
    """L-5.10-18: a field the specification does not define goes no further than the app."""
    pytest.importorskip("flask")
    requests: list[Request] = []
    app = make_lantern(build_library(), accounts=demo_accounts())
    with serve("flask", app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        inner = c.transport.send

        def send(request: Request, *, timeout: float) -> Any:
            requests.append(request)
            return inner(request, timeout=timeout)

        c.transport.send = send  # type: ignore[method-assign]
        agreed = c.plan_telemetry().answered(["system"], ["view"])
        made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM)
        assert made is not None
        assert made.system is not None
        made.extra["user"], made.system.extra["serial"] = "Mira", "fictional-serial"
        c.send_telemetry(CONSOLE, SHELF, made, agreed)
    text = sent(requests)
    assert "switch-oled" in text
    assert not [w for w in ("fictional-serial", '"Mira"') if w in text]


@pytest.mark.parametrize("kind", ["flask", "fastapi"])
def test_the_client(kind: str) -> None:
    pytest.importorskip("uvicorn" if kind == "fastapi" else "flask")
    app = make_lantern(build_library(), accounts=demo_accounts())
    with serve(kind, app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        ask = c.plan_telemetry().ask
        assert ask is not None
        agreed = c.plan_telemetry().answered(ask.sections, ask.uses)
        play = TelemetryPlay.from_json(document()["play"])
        made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM, apps=[], play=play)
        assert made is not None
        entry = c.send_telemetry(CONSOLE, SHELF, made, agreed)
        assert (entry.sections, entry.history is not None) == (["system", "apps", "play"], True)
        c.send_telemetry(OTHER, SHELF, made, agreed)
        assert [e.console for e in c.iter_telemetry(page_size=1)] == [OTHER, CONSOLE]
        assert (c.telemetry(page_size=1).total, c.account().totals.telemetry) == (2, 2)
        kept = c.telemetry_entry(CONSOLE, SHELF).telemetry
        assert kept is not None
        assert tm.minutes_played(kept, GAME, "2026-W51") == (340, True)
        assert tm.minutes_played(kept, GAME, "2026-W40") == (None, False)
        c.stop_telemetry(CONSOLE, SHELF, "play")
        agreed = agreed.taking(c.telemetry_entry(CONSOLE, SHELF))
        assert agreed.sections == ("system", "apps", "homebrew", "transfers")
        made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM, play=play)
        assert made is not None
        assert (made.play, made.refused) == (None, ["play"])
        c.send_telemetry(CONSOLE, SHELF, made, agreed)
        c.stop_telemetry(CONSOLE, SHELF)
        with pytest.raises(Gone):
            c.send_telemetry(CONSOLE, SHELF, made, agreed)
        with pytest.raises(NotFound):
            c.telemetry_entry(CONSOLE, SHELF)
        with pytest.raises(NotFound):
            c.stop_telemetry(CONSOLE, SHELF, "view")
        c.stop_telemetry()
        assert c.telemetry().items == []


def test_the_client_awaited() -> None:
    pytest.importorskip("flask")
    app = make_lantern(build_library(), accounts=demo_accounts())

    async def use(url: str) -> None:
        async with AsyncLanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            agreed = (await c.plan_telemetry()).answered(["system"], ["view"])
            made = tm.document(await c.plan_telemetry(agreed), APP, system=SYSTEM)
            assert made is not None
            entry = await c.send_telemetry(CONSOLE, SHELF, made, agreed)
            assert [e async for e in c.iter_telemetry()] == (await c.telemetry()).items
            assert (await c.telemetry_entry(CONSOLE, SHELF)).received == entry.received
            await c.stop_telemetry(CONSOLE, SHELF)
            assert (await c.telemetry()).total == 0

    with serve("flask", app) as url:
        asyncio.run(use(url))


# The conformance suite of the specification, on what its run of every level does not reach.


@pytest.mark.conformance
@pytest.mark.parametrize("uses", [("view", "history"), ("statistics",), ()], ids=lambda u: "-".join(u) or "off")
def test_the_suite_with_other_settings(uses: tuple[str, ...], tmp_path: Path) -> None:
    """L-5.10-5, L-5.10-23, L-5.10-36, L-5.10-43: the account has an entry for the use `view`, offered before."""
    pytest.importorskip("flask")
    run, out, key = suite(), io.StringIO(), tmp_path / "demo.key"
    key.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    with SqliteTelemetry(tmp_path / "telemetry.db") as store:
        accounts = demo_accounts()
        settings = TelemetrySettings(uses=("view",), history_days=None, size=1 << 16)
        app = make_lantern(build_library(), accounts=accounts, telemetry=store, telemetry_settings=settings)
        assert app.telemetry is not None
        (console,) = accounts.devices("mira")
        before = tm.read(document(uses=["view"]))
        app.telemetry.put(
            "mira", CONSOLE, SHELF, before, platform="switch", device=console.device, device_id=console.id
        )
        app.telemetry.settings = dataclasses.replace(settings, uses=uses)
        with serve("flask", app) as url:
            run.main([url, "--token", DEMO_TOKEN, "--key", str(key), "--discover-port", str(free_udp())], out=out)
    report = out.getvalue()
    found = re.findall(r"^(\w+)\s+§ \S+\s+(telemetry\.\S+|features\.telemetry)", report, re.M)
    mine = {cid: status for status, cid in found}
    assert mine, report
    assert "FAIL" not in mine.values(), report
    assert (mine.get("telemetry.cycle") == "PASS") is bool(uses), report
    assert mine["telemetry.list"] == "PASS", report
    assert ("1 entries, 1 without a use in effect" in report) is ("view" not in uses), report
