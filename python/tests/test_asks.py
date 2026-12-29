"""What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the vectors, the client before it asks
for a code and while it polls, and the server: `asks`, a pairing without what is required, a device held to it, and
the desk's answers while a code waits."""

from __future__ import annotations

import asyncio
import io
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import AsyncFakeTransport, FakeTransport, hello
from fakes import doc as answer_doc
from lantern import AgreementRequired, Forbidden, Gone, NotAgreed, schema
from lantern import telemetry as tm
from lantern.asks import (
    PairingProgress,
    pairing_plan,
    pairing_plan_of,
    pairing_state,
    read_asks,
)
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.transport import Request
from lantern.models import Asks, Handshake
from lantern.server import MemoryTelemetry, TelemetrySettings
from lantern.server.telemetry import StoredTelemetry, chosen, held, lacking, meets
from test_conformance import suite
from test_server_auth import doc as read
from test_telemetry import CONSOLE, MONDAY, Shelf, document, named

VECTORS: Any = json.loads((SPEC / "vectors" / "asks.json").read_text(encoding="utf-8"))
ROOT = "http://127.0.0.1:8080"
ASKS: dict[str, Any] = {
    "telemetry": {
        "sections": ["system", "apps", "play"],
        "uses": ["view", "statistics", "history"],
        "required": ["system", "view"],
        "proposed": ["play", "statistics"],
        "history_days": 365,
    }
}
CODE: dict[str, Any] = {
    "schema": 1,
    "code": "KQ4M-7TXD",
    "verify": "https://lantern.example.org/pair",
    "verify_complete": "https://lantern.example.org/pair?code=KQ4M-7TXD",
    "poll": "/api/lantern/v1/pairing/p_1",
    "interval": 5,
    "expires": 600,
}
REQUIRING: dict[str, Any] = {
    "uses": ("view", "statistics", "history"),
    "required": ("system", "view"),
    "proposed": ("play", "statistics"),
}


def when(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


# The vectors.


@named(VECTORS["pairings"])
def test_what_a_client_does_before_it_asks_for_a_code(case: dict[str, Any]) -> None:
    """L-5.10-69, L-5.10-70, L-5.10-71, L-5.10-72."""
    plan = pairing_plan(case["asks"], case["reads"], case["answer"])
    assert (plan.screen.to_json() if plan.screen is not None else None) == case["screen"]
    assert plan.pair is case["pair"] and plan.why == case["why"]
    assert (list(plan.agreed) if plan.agreed is not None else None) == case["agreed"]
    if case["asks"] is not None:  # the same from the handshake's model, which keeps the members of a later version
        again = pairing_plan(Asks.from_json(case["asks"]), case["reads"], case["answer"])
        assert again == plan


@named(VECTORS["requests"])
def test_what_a_pairing_request_lacks(case: dict[str, Any]) -> None:
    """L-5.10-73, L-5.10-74: a use that is required, never a section."""
    lacks = lacking(case["required"], case["agreed"])
    assert list(lacks) == case["lacks"]
    assert (403 if lacks else 200) == case["status"]


@named(VECTORS["devices"])
def test_whether_a_device_meets_what_is_required_and_is_held(case: dict[str, Any]) -> None:
    """L-5.10-75, L-5.10-77, L-5.10-82, L-5.10-83."""
    entries = [
        StoredTelemetry(
            "lea",
            CONSOLE,
            f"org.example.app{i}",
            "switch",
            "c" * 22,
            "2026-12-20T10:00:00Z",
            "Lea's Switch",
            "d_1",
            uses=tuple(e["uses"]),
            refused=tuple(e["refused"]),
            stopped=tuple(e["stopped"]),
        )
        for i, e in enumerate(case["entries"])
    ]
    assert meets(case["required"], entries) is case["meets"]
    paired, now = when(case["paired"]), when(case["now"])
    assert paired is not None and now is not None
    found = held(case["required"], entries, paired, now, held_from=when(case["held_from"]), account=case["account"])
    assert found is case["held"]


@named(VECTORS["polls"])
def test_what_a_client_shows_while_it_polls(case: dict[str, Any]) -> None:
    """L-5.2-19, L-5.2-20, L-5.2-21."""
    found = pairing_state(case["status"], case["body"], case["counted"])
    assert (found.state, found.left) == (case["state"], case["left"])
    assert found.over is (case["state"] not in ("waiting", "seen"))


def test_asks_read_without_trust() -> None:
    """What is not known and not required is skipped; what is not a list requires nothing."""
    assert read_asks(None) == read_asks({}) == read_asks({"telemetry": "all of it"})
    said = read_asks({"telemetry": {"sections": ["system", 7], "uses": ["view"], "required": "view", "proposed": [3]}})
    assert said.required == () and said.proposed == () and not said.older
    assert pairing_plan_of(Handshake.from_json(hello(asks=ASKS)), ["system"]).screen is not None


# The client, before the code.


def server(asks: Any = None, pairing: Any = None, polls: Any = ()) -> Any:
    said = hello(features={"library": 1, "pairing": 1}, **({"asks": asks} if asks is not None else {}))
    answers = iter(polls)

    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            return answer_doc(body=said)
        if r.url.endswith("/pairing"):
            return pairing or answer_doc(body=CODE)
        if "/pairing/" in r.url:
            return next(answers)
        raise AssertionError(f"{r.method} {r.url} should not have left")

    return answer


def client_of(answer: Any) -> tuple[LanternClient, FakeTransport]:
    t = FakeTransport(answer)
    return LanternClient(ROOT, transport=t, user_agent="LanternTest/1.0", platform="switch"), t


def sent(t: FakeTransport) -> Any:
    return json.loads(t.requests[-1].body or b"null")


def test_agreed_goes_to_a_server_that_requires_and_to_no_other() -> None:
    """L-5.10-72: only what is required and was accepted, and nothing where nothing is required."""
    c, t = client_of(server(ASKS))
    plan = pairing_plan_of(c.handshake(), ["system", "play"], ["system", "view", "play"])
    assert plan.pair and plan.agreed == ("system", "view")
    c.pair("Lea's Switch", ["library"], key=False, agreed=["view", "system", "play"])
    assert sent(t)["agreed"] == ["system", "view"]
    c.pair("Lea's Switch", ["library"], key=False, agreed=["view"])  # a section the app does not read may lack
    assert sent(t)["agreed"] == ["view"]
    for asks in (None, {"telemetry": {**ASKS["telemetry"], "required": []}}):
        c, t = client_of(server(asks))
        c.pair("Lea's Switch", ["library"], key=False, agreed=["system", "view"])
        assert "agreed" not in sent(t)


@pytest.mark.parametrize(
    ("asks", "agreed", "why"),
    [
        (ASKS, None, "refused"),
        (ASKS, [], "refused"),
        (ASKS, ["system", "statistics"], "refused"),
        ({"telemetry": {**ASKS["telemetry"], "required": ["view", "weather"]}}, ["view", "weather"], "older"),
        ({**ASKS, "sync": {"required": ["wishes"]}}, ["system", "view"], "older"),
    ],
    ids=["not-asked", "refused", "a-use-refused", "a-later-choice", "a-later-member"],
)
def test_no_code_is_asked_for_and_nothing_is_sent(asks: Any, agreed: Any, why: str) -> None:
    """L-5.10-70, L-5.10-71: refused, or required by a version this one does not know."""
    c, t = client_of(server(asks))
    with pytest.raises(NotAgreed) as e:
        c.pair("Lea's Switch", ["library"], key=False, agreed=agreed)
    assert e.value.why == why
    assert [r.url.rsplit("/", 1)[1] for r in t.requests] == ["lantern"]  # the handshake, and nothing after it

    async def awaited() -> None:
        a = AsyncLanternClient(ROOT, transport=AsyncFakeTransport(server(asks)), user_agent="LanternTest/1.0")
        with pytest.raises(NotAgreed):
            await a.pair("Lea's Switch", ["library"], key=False, agreed=agreed)

    asyncio.run(awaited())


def test_the_servers_refusal_says_what_it_asks() -> None:
    """L-5.10-73, L-5.10-75: `403` `agreement_required` with `asks`, at the pairing and on any route after."""
    problem: dict[str, Any] = {
        "schema": 1,
        "status": 403,
        "code": "agreement_required",
        "title": "Agreement required",
        "detail": "This server only pairs a device whose user agreed to what it requires.",
        "asks": ASKS,
    }
    assert schema.validate("problem", problem) == []
    c, _ = client_of(server(None, pairing=answer_doc(403, problem)))  # an asks that came after the handshake
    with pytest.raises(AgreementRequired) as e:
        c.pair("Lea's Switch", ["library"], key=False)
    assert isinstance(e.value, Forbidden) and e.value.code == "agreement_required"
    assert read_asks(e.value.asks).required == ("system", "view")
    assert pairing_plan(e.value.asks, ["system"]).screen is not None
    del problem["asks"]
    c, _ = client_of(server(None, pairing=answer_doc(403, problem)))
    with pytest.raises(AgreementRequired) as e:
        c.pair("Lea's Switch", ["library"], key=False)
    assert e.value.asks is None


# The client, while it polls.


def waiting(body: Any = None) -> Any:
    return (202, {"Content-Type": "application/json"}, json.dumps(body).encode() if body is not None else b"")


TOKEN = answer_doc(body={"schema": 1, "token": "et_new", "scopes": ["library"], "bound": False})


def test_the_state_and_the_time_left_while_it_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    """L-5.2-19, L-5.2-21: the server's `expires` at each 202 that has one, the device's own count between."""
    now = [1000.0]
    monkeypatch.setattr("lantern.client.auth.time.monotonic", lambda: now[0])
    polls = [
        waiting(),  # an older server: no body
        waiting({"schema": 1, "state": "waiting", "expires": 412}),
        waiting({"schema": 1, "state": "seen", "expires": 400}),
        waiting({"schema": 1, "state": "checked", "expires": 9000}),  # a later state, a time that cannot be
        waiting([1, 2]),
        (202, {"Content-Type": "application/json"}, b"{not json"),
        TOKEN,
    ]
    c, _ = client_of(server(polls=polls))
    pairing = c.pair("Lea's Switch", ["library"], key=False)
    pairing.started = now[0]
    assert pairing.progress == PairingProgress("waiting", 600)
    shown: list[PairingProgress] = []

    def nap(seconds: float) -> None:
        now[0] += seconds

    c.wait_for_pairing(pairing, sleep=nap, on_progress=shown.append)
    assert shown == [
        PairingProgress("waiting", 600),
        PairingProgress("waiting", 412),
        PairingProgress("seen", 400),
        PairingProgress("waiting", 395),
        PairingProgress("waiting", 390),
        PairingProgress("waiting", 385),
    ]
    assert pairing.progress == PairingProgress("paired") and pairing.progress.over


@pytest.mark.parametrize(
    ("problem", "state"),
    [({"pairing": "refused"}, "refused"), ({"pairing": "expired"}, "expired"), ({}, "ended"), (None, "ended")],
    ids=["refused", "expired", "not-said", "no-document"],
)
def test_the_end_says_which_it_was(problem: Any, state: str) -> None:
    """L-5.2-20: `refused` or `expired` when the server says so, and the polls stop."""
    gone: Any = (410, {"Content-Type": "text/plain"}, b"gone")
    if problem is not None:
        gone = answer_doc(410, {"schema": 1, "status": 410, "code": "gone", "title": "Gone", **problem})
    c, t = client_of(server(polls=[waiting({"schema": 1, "state": "seen", "expires": 30}), gone]))
    pairing = c.pair("Lea's Switch", ["library"], key=False)
    shown: list[PairingProgress] = []
    with pytest.raises(Gone):
        c.wait_for_pairing(pairing, sleep=lambda s: None, on_progress=shown.append)
    assert shown == [PairingProgress("seen", 30), PairingProgress(state)]
    assert pairing.state == state and len(t.requests) == 4

    async def awaited() -> None:
        polls = [waiting({"schema": 1, "state": "seen", "expires": 30}), gone]
        a = AsyncLanternClient(ROOT, transport=AsyncFakeTransport(server(polls=polls)), user_agent="LanternTest/1.0")
        under_way = await a.pair("Lea's Switch", ["library"], key=False)
        assert await a.poll_pairing(under_way) is None and under_way.progress == PairingProgress("seen", 30)
        with pytest.raises(Gone):
            await a.poll_pairing(under_way)
        assert under_way.progress == PairingProgress(state)

    asyncio.run(awaited())


def test_the_code_expires_by_the_devices_own_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """L-5.2-21: counted from the last `expires` read, by a clock that does not jump; then no poll leaves."""
    now = [50.0]
    monkeypatch.setattr("lantern.client.auth.time.monotonic", lambda: now[0])
    c, t = client_of(server(polls=[waiting({"schema": 1, "state": "waiting", "expires": 8}), waiting()]))
    pairing = c.pair("Lea's Switch", ["library"], key=False)
    shown: list[PairingProgress] = []

    def nap(seconds: float) -> None:
        now[0] += seconds

    with pytest.raises(Gone):
        c.wait_for_pairing(pairing, sleep=nap, on_progress=shown.append)
    assert shown == [PairingProgress("waiting", 8), PairingProgress("waiting", 3), PairingProgress("expired")]
    assert pairing.left == 0 and len(t.requests) == 4  # two polls: the third never left


# The server: what it asks for.


def shelf(**settings: Any) -> Shelf:
    return Shelf(MemoryTelemetry(), **{**REQUIRING, **settings})


def test_nothing_is_proposed_nor_required_until_the_owner_says_so() -> None:
    """L-5.10-67: no `asks` by default, and a pairing as before."""
    s = Shelf(MemoryTelemetry())
    assert "asks" not in s.hello() and "asks" not in s.hello(None)
    assert s.records.asks() is None and TelemetrySettings().required == ()
    r = s(None, "POST", "/pairing", json.dumps({"schema": 1, "device": "Deck", "scopes": ["library"]}).encode())
    assert r.status == 200


def test_asks_is_the_same_for_every_caller() -> None:
    """L-4.2-19, L-5.10-65, L-5.10-66: before any token, with what an account reads in `telemetry` and `limits`."""
    s = shelf(held_from=datetime(2027, 1, 12, tzinfo=UTC), history_days=365)
    account, nobody, without = s.hello(), s.hello(None), s.hello("deck")
    assert account["asks"] == nobody["asks"] == without["asks"]
    said = account["asks"]["telemetry"]
    assert said == {
        "sections": account["telemetry"]["sections"],
        "uses": ["view", "statistics", "history"],
        "required": ["system", "view"],
        "proposed": ["play", "statistics"],
        "history_days": account["limits"]["telemetry_history_days"],
        "held_from": "2027-01-12T00:00:00Z",
    }
    assert "telemetry" not in nobody  # what a token alone reads stays its own (L-5.10-1)
    assert schema.validate("handshake", nobody) == []
    ranked = shelf(uses=tm.USES, required=("rankings", "play"), proposed=(), history_days=None, rankings_accounts=3)
    assert ranked.hello(None)["asks"]["telemetry"]["rankings_accounts"] == 3
    assert "history_days" not in ranked.hello(None)["asks"]["telemetry"]  # absent as it is in limits: no limit


@pytest.mark.parametrize(
    "bad",
    [
        {"required": ("system",)},  # L-5.10-68: one of view, statistics, messages and rankings at least
        {"required": ("view", "messages")},  # a use the server does not make
        {"required": ("view",), "proposed": ("view",)},  # in both
        {"proposed": ("weather",)},
        {"required": "view"},
        {"required": ("view",), "uses": ()},  # telemetry off
        {"held_from": datetime(2027, 1, 12)},
    ],
    ids=["no-main-use", "not-offered", "in-both", "unknown", "a-string", "off", "no-zone"],
)
def test_choices_that_do_not_stand(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="telemetry"):
        TelemetrySettings(**{"uses": ("view", "statistics"), **bad})
    assert chosen(["view", "play"], ["system"], tm.SECTIONS, ["view"]) == (("play", "view"), ("system",))


def ask(s: Shelf, **fields: Any) -> Any:
    return s(
        None, "POST", "/pairing", json.dumps({"schema": 1, "device": "Deck", "scopes": ["library"], **fields}).encode()
    )


def test_a_pairing_without_what_is_required() -> None:
    """L-5.10-73, L-5.10-74: `403` `agreement_required` with `asks` and no code, an invitation's too, and not spent;
    never for a section."""
    s = shelf()
    invitation = s.accounts.create_invitation("lea", ("library",), "2099-01-01T00:00:00Z", 1)
    asked: tuple[dict[str, Any], ...] = (
        {},
        {"agreed": []},
        {"agreed": ["system"]},
        {"agreed": ["system"], "invitation": invitation.code},
    )
    for fields in asked:
        r = ask(s, **fields)
        problem = read(r)
        assert r.status == 403 and problem["code"] == "agreement_required", problem
        assert problem["asks"] == s.hello(None)["asks"] and "update" in problem["detail"]
        assert schema.validate("problem", problem) == []
    assert s.app.desk is not None and s.app.desk.waiting() == []
    assert [i.id for i in s.accounts.invitations()] == [invitation.id]  # before an invitation is spent
    assert ask(s, agreed="view").status == 400 and ask(s, agreed=[1]).status == 400
    assert ask(s, agreed=["view"]).status == 200  # without the section, which the app may not read
    assert ask(s, agreed=["view", "system", "play", "weather"]).status == 200
    # What is required of it, in the text's order; the two were made in the same second.
    assert sorted(e.agreed for e in s.app.desk.waiting()) == [("system", "view"), ("view",)]
    listed = read(s("noa", "GET", "/admin/pairings"))["items"]
    assert sorted(p["agreed"] for p in listed) == [["system", "view"], ["view"]]
    assert schema.validate("admin-pairings", read(s("noa", "GET", "/admin/pairings"))) == []
    redeemed = ask(s, agreed=["view"], invitation=invitation.code)
    assert redeemed.status == 200 and s.accounts.invitations() == []


def test_a_device_is_held_to_what_is_required() -> None:
    """L-5.10-75, L-5.10-76: `403` everywhere but on the handshake, the account's routes and telemetry, and as before
    from the moment it meets it again; nothing is erased nor revoked."""
    s = shelf()
    assert s("lea", "GET", "/apps").status == 200 and s.app.held_devices() == []  # paired today: a day is given
    s.sent(201, doc=document(uses=["statistics"], consent="b" * 22))  # an entry, without the use `view`
    r = s("lea", "GET", "/apps")
    problem = read(r)
    assert r.status == 403 and problem["code"] == "agreement_required" and problem["asks"] == s.hello()["asks"]
    assert schema.validate("problem", problem) == []
    assert [d.id for d in s.app.held_devices()] == [s.ids["lea"]] == [d.id for d in s.app.held_devices("lea")]
    assert s("lea", "GET", "/titles").status == 403
    assert s("lea-2", "GET", "/apps").status == 200 and s("noa", "GET", "/apps").status == 200  # this device alone
    for method, path in (("GET", "/account"), ("GET", "/account/devices"), ("GET", "/telemetry")):
        assert s("lea", method, path).status == 200, path
    assert s.hello()["account"]["state"] == "active" and len(s.items()) == 1
    s.sent(doc=document(uses=["view", "statistics"], consent="c" * 22))  # agreed again
    assert s("lea", "GET", "/apps").status == 200 and s.app.held_devices() == []
    s.sent(doc=document(uses=["view"], refused=["system"], system=None, consent="d" * 22))  # a required section refused
    assert s("lea", "GET", "/apps").status == 403
    assert s.erase() == 204 and s("lea", "GET", "/apps").status == 200  # nothing sent, within a day of pairing
    assert s("lea", "DELETE", "/account/devices/current").status == 204  # signing out is never held


def test_who_is_never_held() -> None:
    """L-5.10-77, L-5.10-82, L-5.10-83."""
    s = shelf()
    s.at = MONDAY + timedelta(days=400)  # long after every pairing, with no entry
    assert s("lea", "GET", "/apps").status == 403
    assert s("deck", "GET", "/apps").status == 200  # a token without the scope `account` can send no entry
    names = {d.device for d in s.app.held_devices()}
    assert {"lea", "lea-2", "noa"} <= names and "deck" not in names
    later = shelf(held_from=datetime(2099, 1, 1, tzinfo=UTC))  # paired before, and that time has not come
    later.at = MONDAY + timedelta(days=400)
    assert later("lea", "GET", "/apps").status == 200
    later.at = datetime(2099, 1, 2, tzinfo=UTC)
    assert later("lea", "GET", "/apps").status == 403
    proposing = shelf(required=())  # what is only proposed holds no one
    proposing.at = MONDAY + timedelta(days=400)
    assert proposing("lea", "GET", "/apps").status == 200 and proposing.app.held_devices() == []


# The server: where a pairing stands.


def test_a_poll_says_where_the_pairing_stands() -> None:
    """L-5.2-19: `waiting`, then `seen` once someone gave the code, and the seconds left; nothing of who."""
    s = Shelf(MemoryTelemetry())
    desk = s.app.desk
    assert desk is not None
    now = [100.0]
    desk.clock = lambda: now[0]
    started = read(ask(s))
    path = started["poll"].removeprefix("/api/lantern/v1")
    r = s(None, "GET", path)
    assert r.status == 202 and r.headers["Cache-Control"] == "no-store"
    assert read(r) == {"schema": 1, "state": "waiting", "expires": 600}
    assert schema.validate("pairing-state", read(r)) == []
    now[0] += 30.5
    entry = desk.by_code(started["code"])
    assert entry is not None and desk.left(entry) == 570
    desk.saw(entry)
    assert read(s(None, "GET", path)) == {"schema": 1, "state": "seen", "expires": 570}
    now[0] += 5
    assert desk.poll(path.rsplit("/", 1)[1]) is None  # as before, for who calls the desk itself
    now[0] += 5
    desk.approve(entry, "lea")
    r = s(None, "GET", path)
    assert r.status == 200 and read(r)["token"]
    now[0] += 5
    gone = s(None, "GET", path)
    assert gone.status == 410 and "pairing" not in read(gone)  # collected: the server says nothing


def test_a_410_says_how_the_pairing_ended() -> None:
    """L-5.2-20: `refused` or `expired` for as long as the server remembers, then nothing."""
    s = Shelf(MemoryTelemetry())
    desk = s.app.desk
    assert desk is not None
    now = [100.0]
    desk.clock = lambda: now[0]
    refused, expired, unpolled = (read(ask(s))["poll"].removeprefix("/api/lantern/v1") for _ in range(3))
    for path in (refused, unpolled):
        entry = desk.peek(path.rsplit("/", 1)[1])
        assert entry is not None
        desk.refuse(entry)
    for _ in range(2):  # the poll that learns it, and those after
        problem = read(s(None, "GET", refused))
        assert problem["status"] == 410 and problem["pairing"] == "refused"
        assert schema.validate("problem", problem) == []
        now[0] += 5
    now[0] += 600
    assert read(s(None, "GET", expired))["pairing"] == "expired"
    assert read(s(None, "GET", unpolled))["pairing"] == "refused"  # refused, though no poll came before the end
    assert "pairing" not in read(s(None, "GET", "/pairing/p_unknown"))
    now[0] += 601
    for path in (refused, expired, unpolled):
        problem = read(s(None, "GET", path))
        assert problem["status"] == 410 and "pairing" not in problem


# Both, over HTTP.


def test_a_client_pairs_with_a_server_that_requires() -> None:
    pytest.importorskip("flask")
    app = make_lantern(
        build_library(),
        accounts=demo_accounts(),
        telemetry=MemoryTelemetry(),
        telemetry_settings=TelemetrySettings(**REQUIRING),
    )
    desk = app.desk
    assert desk is not None
    with serve("flask", app) as url, LanternClient(url, user_agent="LanternTest/1.0", platform="switch") as c:
        plan = pairing_plan_of(c.handshake(), ["system", "play"])
        assert plan.screen is not None and not plan.pair
        assert plan.screen.required == ("system", "view") and plan.screen.proposed == ("play", "statistics")
        assert plan.screen.optional == ("history",) and plan.screen.history_days == 365
        with pytest.raises(NotAgreed):
            c.pair("Lea's Switch", ["library", "account"])
        assert desk.waiting() == []
        plan = pairing_plan_of(c.handshake(), ["system", "play"], ["system", "view"])
        now = [0.0]
        desk.clock = lambda: now[0]
        pairing = c.pair("Lea's Switch", ["library", "account"], agreed=plan.agreed)
        shown: list[str] = []

        def nap(seconds: float) -> None:
            entry = desk.by_code(pairing.code)
            if entry is not None and len(shown) == 1:
                assert entry.agreed == ("system", "view")
                desk.saw(entry)
            elif entry is not None:
                desk.approve(entry, "mira")
            now[0] += 10  # the next poll is not too soon

        c.wait_for_pairing(pairing, sleep=nap, on_progress=lambda p: shown.append(p.state))
        assert shown == ["waiting", "seen"] and pairing.progress.state == "paired"
        assert c.handshake().account.scopes == ["account", "library"]


@pytest.mark.conformance
def test_the_suite_passes_a_server_that_requires(tmp_path: Path) -> None:
    """The suite says `agreed` in its own pairings where the server requires something."""
    pytest.importorskip("flask")
    run = suite()
    out = io.StringIO()
    key = tmp_path / "demo.key"
    key.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    app = make_lantern(
        build_library(),
        accounts=demo_accounts(),
        telemetry=MemoryTelemetry(),
        telemetry_settings=TelemetrySettings(uses=tm.USES, required=("system", "view"), proposed=("play",)),
    )
    with serve("flask", app) as url:
        code = run.main([url, "--token", DEMO_TOKEN, "--key", str(key), "--admin-writes"], out=out)
    report = out.getvalue()
    status = {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", report, re.M)}
    assert code == 0 and not [line for line in report.splitlines() if line.startswith("FAIL")], report
    for check in ("handshake.asks", "pairing.agreement", "pairing.state", "pairing.code"):
        assert status.get(check) == "PASS", f"{check}: {status.get(check)}\n{report}"
