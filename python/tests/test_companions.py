"""A server's companions (SPEC.md § 26): the specification's vectors, what LanternApp names of the application's and to
whom, the invitations it asks of them, and what both clients read."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

import lantern
from conftest import SPEC
from demo import (
    BASE,
    COMPANION,
    DEMO_KEY,
    DEMO_TOKEN,
    EVERY_SCOPE,
    UID,
    DemoCompanions,
    build_library,
    demo_accounts,
    make_lantern,
)
from lantern import schema
from lantern import signatures as sig
from lantern._generated.models import RatingCap
from lantern.companions import at_new_address, may_redeem, origin_ok, read_companions, to_offer
from lantern.http import Headers
from lantern.models import Companion
from lantern.server import CompanionAway, LanternApp, MemoryAccounts, ServerRequest, ServerResponse, User
from lantern.server.companions import PER_HOUR, RETRY
from lantern.signatures import DeviceKey
from test_maintenance import Bench, bench, clock

__all__ = ["bench", "clock"]
VECTORS = json.loads((SPEC / "vectors" / "companions.json").read_text(encoding="utf-8"))
NEAR, FAR = "192.168.8.7", "203.0.113.7"
CHILD, CHILD_KEY = "et_child-0123456789", DeviceKey(bytes(range(32)))


# The vectors.


@pytest.mark.parametrize("case", VECTORS["lists"], ids=lambda c: c["name"])
def test_l_26_3_1_what_a_client_reads(case: dict[str, Any]) -> None:
    """[L-26.3-1]"""
    assert [c.to_json() for c in read_companions(case["document"])] == case["reads"]


@pytest.mark.parametrize("case", VECTORS["offers"], ids=lambda c: c["name"])
def test_l_26_3_2_4_what_it_offers(case: dict[str, Any]) -> None:
    """[L-26.3-2, L-26.3-4]"""
    found = read_companions({"items": VECTORS["items"]})
    offered = to_offer(found, case["known"], case["refused"], by_companion=case["by_companion"])
    assert [c.uid for c in offered] == case["offers"]


@pytest.mark.parametrize("case", VECTORS["redeem"], ids=lambda c: c["name"])
def test_l_26_3_5_where_a_code_may_go(case: dict[str, Any]) -> None:
    """[L-26.3-5]"""
    there = Companion.from_json(case["companion"])
    assert may_redeem(there, case["uid"], case["presented"], case["vouched"]) is case["may"]


@pytest.mark.parametrize("case", VECTORS["moved"], ids=lambda c: c["name"])
def test_l_26_3_9_10_a_server_that_moved(case: dict[str, Any]) -> None:
    """[L-26.3-9, L-26.3-10]"""
    does = at_new_address(case["pinned"], case["uid"], case["said"], case["presented"], case["vouched"])
    assert does == case["does"]


@pytest.mark.parametrize("document", [None, [], "items", {}, {"items": None}, {"items": {"uid": "x"}}])
def test_a_list_that_is_not_one(document: Any) -> None:
    assert read_companions(document) == []


def test_an_address_is_an_origin_and_nothing_more() -> None:
    assert origin_ok("https://[2001:db8::1]:8443") and origin_ok("https://shelf.example.org")
    for wrong in (
        "https://shelf.example.org:65536",
        "https://shelf.example.org/",
        "https://mira@shelf.example.org",
        "https://shelf.example.org\n",
        "http://shelf.example.org",
        None,
    ):
        assert not origin_ok(wrong), wrong


# The server.


def ask(
    app: LanternApp,
    path: str,
    method: str = "GET",
    token: str | None = DEMO_TOKEN,
    key: DeviceKey | None = DEMO_KEY,
    remote: str = NEAR,
) -> ServerResponse:
    full = path if path.startswith("/.") else f"{BASE}/v1{path}"
    headers = Headers({"Host": "shelf.example.org"})
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            sig.sign_request(key, method, f"https://shelf.example.org{full}", headers, None)
    return app.handle(ServerRequest(method, full, {}, headers, b"", scheme="https", target=full, remote=remote))


def read(response: ServerResponse) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(b"".join(response.iter_body()))
    return found


def shelf(book: DemoCompanions | None = None, **options: Any) -> LanternApp:
    options.setdefault("accounts", demo_accounts())
    return make_lantern(build_library(), companions=book or DemoCompanions(), **options)


def invitation(uid: str = COMPANION.uid) -> str:
    return f"/companions/{uid}/invitation"


def offers(app: LanternApp, **who: Any) -> int:
    said: int = read(ask(app, "/.well-known/lantern", **who))["features"]["companions"]
    return said


def test_the_list_is_the_applications() -> None:
    app = shelf()
    assert offers(app) == 1
    response = ask(app, "/companions")
    doc = read(response)
    assert response.status == 200 and schema.validate("companions", doc) == []
    assert doc["items"] == [COMPANION.to_json()]


@pytest.mark.parametrize(
    ("scopes", "bound"), [(EVERY_SCOPE, False), (("saves", "account"), True)], ids=["a bearer", "no library"]
)
def test_l_26_3_nobody_else_hears_of_them(scopes: tuple[str, ...], bound: bool) -> None:
    """[L-26-3]"""
    accounts = demo_accounts()
    accounts.add_token(CHILD, "mira", "Another console", scopes, key=CHILD_KEY.public if bound else None)
    book = DemoCompanions()
    app = shelf(book, accounts=accounts)
    who: dict[str, Any] = {"token": CHILD, "key": CHILD_KEY if bound else None}
    assert offers(app, **who) == 0
    assert ask(app, "/companions", **who).status in (403, 404)
    assert ask(app, invitation(), "POST", **who).status in (403, 404)
    assert offers(app, token=None) == 0
    for path, method in (("/companions", "GET"), (invitation(), "POST")):
        refused = ask(app, path, method, token=None)
        assert refused.status in (401, 404) and "Holiday" not in json.dumps(read(refused))
    assert book.asked == []


def test_l_26_1_2_an_account_without_a_place_there_hears_of_none() -> None:
    """[L-26.1-2]"""
    app = shelf(DemoCompanions(there=("noor",)))
    assert offers(app) == 0
    assert ask(app, "/companions").status == ask(app, invitation(), "POST").status == 404


def test_l_26_1_1_each_once_and_never_itself(caplog: pytest.LogCaptureFixture) -> None:
    """[L-26.1-1]"""
    book = DemoCompanions()
    other = Companion(
        uid="c3a1f0de-52b7-4d18-8f4e-6a9b1c2d3e4f", name="Data centre", urls=["https://shelf.example.net"]
    )
    wrong = Companion(uid="c3a1f0de-52b7-4d18-8f4e-6a9b1c2d3e50", name="Wrong", urls=["http://shelf.example.net"])
    itself = Companion(uid=UID, name="Itself", urls=["https://a.example.org"])
    book.listed = [COMPANION, COMPANION, itself, wrong, other]
    with caplog.at_level(logging.WARNING, "lantern"):
        items = read(ask(shelf(book), "/companions"))["items"]
    assert [i["name"] for i in items] == ["Holiday house", "Data centre"]
    assert wrong.uid in caplog.text


def test_l_26_1_5_a_private_address_is_for_a_private_network() -> None:
    """[L-26.1-5]"""
    book = DemoCompanions()
    app = shelf(book)
    assert read(ask(app, "/companions", remote=FAR))["items"][0]["urls"] == ["https://holidays.example.org"]
    book.listed = [Companion(uid=COMPANION.uid, name="Holiday house", urls=["https://192.168.8.20:8443"])]
    assert (offers(app), offers(app, remote=FAR)) == (1, 0)  # nothing to name there: no list, and no family
    assert ask(app, "/companions", remote=FAR).status == 404


def test_a_book_that_fails_costs_no_handshake(caplog: pytest.LogCaptureFixture) -> None:
    class Broken(DemoCompanions):
        def companions(self, user: str, device: str) -> list[Companion]:
            raise OSError("the disk is full")

    assert offers(shelf(Broken())) == 0 and "the disk is full" in caplog.text


def test_l_26_2_an_invitation_for_the_device_that_asks() -> None:
    """[L-26.2-1, L-26.2-2, L-26.2-4, L-26.2-6]"""
    book = DemoCompanions()
    response = ask(shelf(book), invitation(), "POST")
    doc = read(response)
    assert response.status == 201 and response.headers["Cache-Control"] == "no-store"
    assert schema.validate("companion-invitation", doc) == []
    (asked,) = book.asked
    assert asked.companion.uid == COMPANION.uid and asked.user == "mira" and asked.device_name == "Mira's console"
    assert set(asked.scopes) == set(doc["scopes"]) == set(EVERY_SCOPE) - {"admin"}
    assert asked.rating_cap is None and "rating_cap" not in doc


def test_l_26_2_3_the_same_rating_cap() -> None:
    """[L-26.2-3]"""
    accounts = MemoryAccounts([User("mira", EVERY_SCOPE, rating_cap=RatingCap(age=12))])
    accounts.add_token(DEMO_TOKEN, "mira", "Mira's console", ("library",), key=DEMO_KEY.public)
    book = DemoCompanions()
    doc = read(ask(shelf(book, accounts=accounts), invitation(), "POST"))
    assert doc["rating_cap"] == {"age": 12} and book.asked[0].rating_cap == RatingCap(age=12)


def test_l_26_2_7_one_that_is_not_in_the_list() -> None:
    """[L-26.2-7]"""
    book = DemoCompanions()
    app = shelf(book)
    for uid in ("c3a1f0de-52b7-4d18-8f4e-6a9b1c2d3e4f", UID, "no-uid"):
        response = ask(app, invitation(uid), "POST")
        assert response.status == 404 and read(response)["code"] == "not_found"
    assert book.asked == []


def test_l_26_2_5_ten_in_an_hour() -> None:
    """[L-26.2-5]"""
    app = shelf()
    assert [ask(app, invitation(), "POST").status for _ in range(PER_HOUR)] == [201] * PER_HOUR
    response = ask(app, invitation(), "POST")
    assert response.status == 429 and read(response)["code"] == "slow_down"
    assert int(response.headers["Retry-After"]) > 0


@pytest.mark.parametrize(
    ("away", "retry"), [(CompanionAway("no answer", retry_after=300), 300), (OSError("no route to R7WK"), RETRY)]
)
def test_l_26_2_8_a_companion_that_does_not_answer(away: Exception, retry: int) -> None:
    """[L-26.2-8]"""
    book = DemoCompanions()
    book.away = away
    errors: list[Exception] = []
    app = shelf(book)
    app.on_error = errors.append  # type: ignore[assignment]
    response = ask(app, invitation(), "POST")
    doc = read(response)
    assert response.status == 503 and doc["code"] == "unavailable" and str(away) not in json.dumps(doc)
    assert response.headers["Retry-After"] == str(retry) and errors == [away]


@pytest.mark.parametrize("lifetime", [-60, 7200])
def test_l_26_2_1_an_invitation_for_longer_is_not_given(lifetime: float) -> None:
    """[L-26.2-1]"""
    errors: list[Exception] = []
    app = shelf(DemoCompanions(lifetime=lifetime))
    app.on_error = errors.append  # type: ignore[assignment]
    response = ask(app, invitation(), "POST")
    assert response.status == 503 and "R7WK" not in json.dumps(read(response)) + str(errors)


def test_another_method_is_refused() -> None:
    assert ask(shelf(), "/companions", "POST").status == ask(shelf(), invitation()).status == 405
    assert ask(make_lantern(build_library(), accounts=demo_accounts(), companions=None), "/companions").status == 404


# The clients.


def test_both_clients_read_them(bench: Callable[..., Bench]) -> None:
    b = bench(shelf(), token=DEMO_TOKEN, key=DEMO_KEY)
    (there,) = b("companions")
    assert there.name == "Holiday house" and there.spki == COMPANION.spki
    made = b("companion_invitation", there.uid)
    assert made.uid == there.uid and made.code == "R7WK-3NXD-V9QH-5TMB"
    assert datetime.fromisoformat(made.expires.replace("Z", "+00:00")) < datetime.now(UTC) + timedelta(hours=1)
    with pytest.raises(lantern.NotFound):
        b("companion_invitation", "c3a1f0de-52b7-4d18-8f4e-6a9b1c2d3e4f")
    with pytest.raises(ValueError, match="uid"):
        b("companion_invitation", "../apps")
