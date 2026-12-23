"""The rankings of a server's games (SPEC.md § 5.10, § 6.5): the vectors, what an app asks and sends for them, how the
server counts, keeps and gives them, and the client that reads them."""

from __future__ import annotations

import dataclasses
import io
import json
import re
import sqlite3
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import test_telemetry
from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport
from lantern import LanternError, schema
from lantern import telemetry as tm
from lantern.client import LanternClient
from lantern.models import App, HandshakeTelemetry, RatingCap, Section, Telemetry, TelemetryPlay
from lantern.server import MemoryActivity, MemoryLibrary, MemoryTelemetry, SqliteTelemetry, TelemetrySettings
from lantern.server.accounts import utc
from lantern.server.activity import StoredActivity
from lantern.server.library import LIBRARY_FAMILIES
from lantern.server.rankings import Download, Rankings, Shared, count, period_of
from lantern.server.telemetry import TelemetryStore
from test_conformance import free_udp, suite
from test_server_auth import doc as read
from test_telemetry import (
    APP,
    CONSOLE,
    MONDAY,
    OTHER,
    SECOND,
    SHELF,
    SYSTEM,
    VECTORS,
    Shelf,
    client_of,
    document,
    fake_server,
    named,
)

store = test_telemetry.store  # the fixture: memory, then SQLite

RANKED = VECTORS["rankings"]
PERIOD = {"first_week": "2026-W48", "last_week": "2026-W51"}


@named(RANKED["cases"])
def test_the_rankings_of_the_vectors(case: dict[str, Any]) -> None:
    """L-5.10-41, L-5.10-44, L-5.10-49, L-5.10-51, L-5.10-52"""
    keys = ("account", "platform", "console", "device_id", "uses", "rankings_accounts")
    shared = [Shared(**{k: e.get(k) for k in keys}, play=e.get("play"), apps=e.get("apps")) for e in case["entries"]]
    downloads = case["downloads"]
    found = count(
        shared,
        case["accounts"],
        date.fromisoformat(RANKED["calculated"]),
        {(g["platform"], g["title_id"]): g["name"] for g in RANKED["library"]},
        None if downloads is None else [Download(**d) for d in downloads],
    )
    assert {k: [t for _, t in games] for k, games in found.kinds.items()} == case["rankings"]
    assert found.period == (RANKED["period"]["first_week"], RANKED["period"]["last_week"])
    assert Rankings.from_json(json.loads(json.dumps(found.to_json()))) == found


def test_a_period_is_of_weeks_that_are_over() -> None:
    assert (
        period_of(date(2026, 12, 27))
        == period_of(date(2026, 12, 21))
        == ["2026-W48", "2026-W49", "2026-W50", "2026-W51"]
    )
    assert period_of(date(2027, 1, 4), 1)[0] == "2026-W46"
    bad: list[Any] = [None, [], {}, {"period": []}]
    assert [Rankings.from_json(b) for b in bad] == [None] * 4


# What an app asks and sends.

OFFER = HandshakeTelemetry(sections=["system", "apps", "play"], uses=["view", "rankings"])


def test_a_lower_number_is_another_agreement() -> None:
    """L-5.10-10, L-5.10-47, L-5.10-50: asked again once; what they refused is not, and the number they agreed to
    holds again when the server comes back to it."""
    first = tm.plan(OFFER, None, None, 5)
    assert first.ask is not None
    assert first.ask.rankings_accounts == 5
    agreed = first.answered(["system", "apps"], ["view", "rankings"])
    assert tm.Agreement.from_json(json.loads(json.dumps(agreed.to_json()))) == agreed
    lower = tm.plan(OFFER, None, agreed, 3)
    assert lower.ask == tm.Choice((), ("rankings",), rankings_accounts=3)
    assert lower.send == tm.Choice(("system", "apps"), ("view",))
    refused = lower.answered()
    assert tm.Agreement.from_json(refused.to_json()) == refused
    assert (refused.consent, refused.rankings_accounts) == (agreed.consent, 5)
    assert (tm.plan(OFFER, None, refused, 3).ask, tm.plan(OFFER, None, refused, 4).ask) == (None, None)
    again = tm.plan(OFFER, None, refused, 5).send
    assert again is not None
    assert (again.uses, again.rankings_accounts) == (("view", "rankings"), 5)
    even_lower = tm.plan(OFFER, None, refused).ask  # absent, it is 1
    assert even_lower is not None
    assert even_lower.rankings_accounts == 1
    accepted = lower.answered(uses=["rankings"])
    assert accepted.consent not in (None, agreed.consent)
    then = tm.plan(OFFER, None, accepted, 3)
    assert then.ask is None
    assert then.send is not None
    assert then.send.rankings_accounts == 3
    stopped = accepted.without("rankings")
    assert (stopped.rankings_accounts, tm.plan(OFFER, None, stopped, 1).ask) == (None, None)
    unknown = dataclasses.replace(agreed, rankings_accounts=None, told_rankings_accounts=None)
    assert tm.plan(OFFER, None, unknown, 50).ask == tm.Choice((), ("rankings",), rankings_accounts=50)


def test_only_what_the_rankings_read_leaves_for_them_alone() -> None:
    """L-5.10-45, L-5.10-48"""
    c = client_of(FakeTransport(fake_server(["view", "rankings"], rankings_accounts=5)))
    first = c.plan_telemetry()
    agreed = first.answered(["system", "apps"], ["rankings"])
    made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM, apps=[])
    assert made is not None
    assert (made.system, made.apps, made.uses, made.rankings_accounts) == (None, [], ["rankings"], 5)
    assert schema.validate("telemetry", made.to_json()) == []
    both = first.answered(["system", "apps"], ["view", "rankings"])
    beyond: Any
    for beyond, by in (
        ({"system": {"model": "switch-oled"}}, agreed),
        ({"rankings_accounts": 1}, agreed),
        ({"system": {"model": "switch-oled"}, "consent": both.consent}, both),
    ):
        with pytest.raises(LanternError, match="not what its user agreed to"):
            c.send_telemetry(CONSOLE, SHELF, Telemetry.from_json({**made.to_json(), **beyond}), by)


# The server.


def played(*games: str, week: str = "2026-W51") -> dict[str, Any]:
    return {
        "first_week": "2026-W43",
        "last_week": "2026-W52",
        "partial": ["2026-W43", "2026-W52"],
        "titles": [{"title_id": t, "weeks": {week: 60}} for t in games],
    }


def ranked(*games: str, told: int = 1, **changes: Any) -> dict[str, Any]:
    """A document for the rankings, of a console that played and has these games."""
    apps = [{"title_id": t, "app_id": t, "type": "base", "version_code": 0} for t in games]
    given = {"uses": ["rankings"], "rankings_accounts": told, "apps": apps, "play": played(*games), "system": None}
    return document(**{**given, **changes})


def games_of(lib: MemoryLibrary) -> list[App]:
    """The library's Switch games, each by its newest base, in the order of their names."""
    names = {t.title_id: t.name for t in lib.titles(()) if t.platform == "switch"}
    bases: dict[str, App] = {}
    for a in lib.apps():
        if a.platform == "switch" and a.type == "base":
            old = bases.get(a.title_id)
            bases[a.title_id] = a if old is None or a.version_code > old.version_code else old
    return sorted(bases.values(), key=lambda a: (names.get(a.title_id) or a.name or "").casefold())


@pytest.fixture
def desk(store: TelemetryStore) -> Shelf:
    return Shelf(store, uses=("view", "rankings"), rankings_accounts=1)


def given(desk: Shelf, who: str | None = "lea", query: str = "") -> dict[str, Any]:
    """The rankings a caller gets, by kind; every answer is checked against its schema."""
    r = desk(who, "GET", "/sections" + query)
    assert r.status == 200, r.body
    assert schema.validate("sections", read(r)) == []
    return {s["kind"]: s for s in read(r)["sections"] if "kind" in s}


def test_the_number_of_accounts_is_announced_and_its_owners_choice() -> None:
    """L-5.10-46: from 1, any number; and nothing said of it without the use."""
    desk = Shelf(MemoryTelemetry(), uses=("rankings",), rankings_accounts=1)
    for n in (1, 3, 5, 10, 7, 250):
        desk.records.settings = dataclasses.replace(desk.records.settings, rankings_accounts=n)
        said = desk.hello()
        assert said["limits"]["rankings_accounts"] == n
        assert schema.validate("handshake", said) == []
    desk.records.settings = TelemetrySettings(uses=("view",), rankings_accounts=3)
    assert "rankings_accounts" not in desk.hello()["limits"]


@pytest.mark.parametrize(
    "bad",
    [
        {"rankings_accounts": 0},
        {"rankings": ("most-hated",)},
        {"uses": ("rankings",), "sections": ("system", "homebrew")},
    ],
    ids=str,
)
def test_settings_that_say_what_they_may_not(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="telemetry"):
        TelemetrySettings(**bad)
    with pytest.raises(ValueError, match="ranking_titles"):
        make_lantern(build_library(), ranking_titles={"most-hated": "Most hated"})


def test_given_to_the_accounts_in_order(desk: Shelf) -> None:
    """L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3: beside the library's own shelves, which everyone still sees."""
    games = games_of(desk.app.library)  # type: ignore[arg-type]
    ids = [g.title_id for g in games]
    assert len(ids) >= 3
    desk.sent(201, ranked(*ids[:3]))
    desk.sent(201, ranked(ids[2]), who="noa", console=OTHER)
    want = [games[2].id, games[0].id, games[1].id]
    found = given(desk)
    assert found == {
        kind: {
            "id": f"ranking-{kind}",
            "title": title,
            "kind": kind,
            "calculated": "2026-12-21",
            "apps": want,
            **({"period": PERIOD} if kind != "most-installed" else {}),
        }
        for kind, title in (("most-played", "Most played"), ("rising", "Rising"), ("most-installed", "Most installed"))
    }
    assert given(desk, "deck") == found, "whoever may read the library, telemetry or not"
    shelves = read(desk(None, "GET", "/sections"))["sections"]
    assert [s["id"] for s in shelves] == ["new", "co-op"]
    assert given(desk, query="?platform=ps5") == {}


def test_without_a_token_there_is_no_ranking_even_on_a_public_server(store: TelemetryStore) -> None:
    """L-5.10-55: where the library has no shelf of its own, the family is at 0 for them."""
    desk = Shelf(store, uses=("rankings",))
    desk.app.library.families = frozenset(LIBRARY_FAMILIES) - {"sections"}
    assert (desk.hello(None)["features"]["sections"], desk(None, "GET", "/sections").status) == (0, 401)
    assert (desk.hello()["features"]["sections"], read(desk("lea", "GET", "/sections"))["sections"]) == (1, [])
    desk.records.settings = TelemetrySettings(uses=("view",))
    assert (desk.hello()["features"]["sections"], desk("lea", "GET", "/sections").status) == (0, 404)


def test_what_a_caller_may_not_see_is_not_counted_among_the_three(desk: Shelf) -> None:
    lib = desk.app.library
    rated = next(t.title_id for t in lib.titles(()) if t.platform == "switch" and t.ratings)
    others = [g.title_id for g in games_of(lib) if g.title_id != rated][:2]  # type: ignore[arg-type]
    desk.sent(201, ranked(rated, *others))
    assert len(given(desk)["most-played"]["apps"]) == 3
    desk.accounts.update_device(desk.ids["lea"], rating_cap=RatingCap(age=0))
    assert given(desk) == {}


def test_counted_once_a_week(desk: Shelf) -> None:
    """L-5.10-54, L-5.10-51: what one person changes shows the week after; a server that starts again counts no more."""
    ids = [g.title_id for g in games_of(desk.app.library)]  # type: ignore[arg-type]
    desk.sent(201, ranked(*ids[:3]))
    first = given(desk)["most-played"]
    desk.sent(201, ranked(ids[2]), who="noa", console=OTHER)
    desk.at += timedelta(days=6)
    assert given(desk)["most-played"] == first
    again = Shelf(desk.store, uses=("view", "rankings"), rankings_accounts=1)
    again.accounts, again.records._devices = desk.accounts, desk.records._devices
    kept = again.app.rankings()
    assert kept is not None
    assert kept.calculated == "2026-12-21"
    desk.at += timedelta(days=1)
    after = given(desk)["most-played"]
    assert (after["calculated"], after["period"]) == ("2026-12-28", {"first_week": "2026-W49", "last_week": "2026-W52"})
    assert after["apps"] == [first["apps"][n] for n in (2, 0, 1)]


def test_a_higher_number_counts_again_and_a_lower_one_waits(desk: Shelf) -> None:
    """L-5.10-52, L-5.10-54, L-5.10-49: who was told more is not counted until they agree again."""
    ids = [g.title_id for g in games_of(desk.app.library)][:3]  # type: ignore[arg-type]
    settings = desk.records.settings
    desk.records.settings = dataclasses.replace(settings, rankings_accounts=2)
    for who, console in (("lea", CONSOLE), ("noa", OTHER)):
        desk.sent(201, ranked(*ids, told=2, uses=["view", "rankings"]), who=who, console=console)
    assert len(given(desk)) == 3
    desk.records.settings = dataclasses.replace(settings, rankings_accounts=3)
    assert given(desk) == {}, "at once"
    desk.records.settings = dataclasses.replace(settings, rankings_accounts=1)
    assert given(desk) == {}, "not before the next week"
    assert (desk.entry()["uses"], "rankings_accounts" in desk.entry()["telemetry"]) == (["view"], False)
    r = desk.send(ranked(*ids, told=2, consent=SECOND))
    assert r.status == 403, "for the rankings alone, nothing is left of it"
    desk.sent(200, ranked(*ids, consent=SECOND))
    desk.at += timedelta(days=7)
    assert [*given(desk)] == ["most-played", "most-installed"], "a week told in part says nothing of a rise"


def test_for_the_rankings_alone_nothing_else_is_kept(desk: Shelf) -> None:
    """L-5.10-44, L-5.10-22"""
    desk.records.settings = TelemetrySettings(uses=("view", "rankings", "history"), rankings_accounts=1)
    ids = [g.title_id for g in games_of(desk.app.library)]  # type: ignore[arg-type]
    system = {"model": "switch-oled"}
    entry = desk.sent(201, ranked(ids[0], system=system, homebrew=[]))
    assert (entry["uses"], entry["sections"], desk.entry()["telemetry"]["rankings_accounts"]) == (
        ["rankings"],
        ["apps", "play"],
        1,
    )
    both: dict[str, Any] = {"uses": ["view", "rankings", "history"], "history_days": 30, "system": system}
    desk.sent(200, ranked(ids[0], **both))
    seen = desk.records.document("lea", CONSOLE, SHELF, use="rankings")
    assert seen is not None
    assert not {"system", "homebrew"} & seen.keys()
    assert "system" in (desk.records.document("lea", CONSOLE, SHELF, use="view") or {})
    assert desk.records.history("lea", CONSOLE, SHELF, use="rankings") is None
    assert desk.records.history("lea", CONSOLE, SHELF, use="view") is not None
    # Each way for the other use to end takes what it alone read.
    assert desk.erase(f"/{CONSOLE}/{SHELF}/view") == 204
    assert "switch-oled" not in desk.everything()
    assert desk.entry()["sections"] == ["apps", "play"]
    desk.sent(200, ranked(ids[0], consent=SECOND, **both))
    assert "switch-oled" in desk.everything()
    desk.sent(200, ranked(ids[0], consent=SECOND, **{**both, "uses": ["rankings", "history"]}))
    assert "switch-oled" not in desk.everything()
    desk.sent(200, ranked(ids[0], consent=SECOND, **both))
    desk.records.settings = TelemetrySettings(uses=("rankings", "history"), rankings_accounts=1)
    assert "switch-oled" not in desk.everything()


def test_stopping(desk: Shelf) -> None:
    """L-5.10-28, L-5.10-56: a person leaves the next count, and the lists go at once with the use."""
    ids = [g.title_id for g in games_of(desk.app.library)][:3]  # type: ignore[arg-type]
    desk.sent(201, ranked(*ids))
    assert len(given(desk)) == 3
    assert desk.erase(f"/{CONSOLE}/{SHELF}/rankings") == 204
    assert (desk.items(), len(given(desk))) == ([], 3), "the lists already made name nobody"
    desk.at += timedelta(days=7)
    assert given(desk) == {}
    desk.sent(201, ranked(*ids, consent=SECOND))
    desk.at += timedelta(days=7)
    assert len(given(desk)) == 2
    settings = desk.records.settings
    desk.records.settings = TelemetrySettings(uses=("view",))
    assert (given(desk), desk.store.rankings(), desk.app.rankings()) == ({}, None, None)
    desk.records.settings = settings
    assert given(desk) == {}


def test_what_its_owner_leaves_out(desk: Shelf) -> None:
    ids = [g.title_id for g in games_of(desk.app.library)]  # type: ignore[arg-type]
    settings = desk.records.settings
    desk.sent(201, ranked(*ids[:4]))
    assert len(given(desk)["rising"]["apps"]) == len(ids[:4])
    desk.records.settings = dataclasses.replace(settings, rankings=("most-installed", "most-played"))
    assert [*given(desk)] == ["most-played", "most-installed"]
    desk.records.settings = dataclasses.replace(settings, sections=("play",))
    assert [*given(desk)] == ["most-played", "rising"]
    desk.records.settings = dataclasses.replace(settings, unranked=[("switch", t) for t in ids[: len(ids[:4]) - 2]])
    assert given(desk) == {}


def test_the_most_downloaded_are_those_of_who_agreed_to_it() -> None:
    """L-5.10-41: and none when the activity does not go back to the first day of the period."""
    monday = datetime.now(UTC).replace(hour=9, minute=0, second=0, microsecond=0)
    monday -= timedelta(days=monday.weekday())
    lib, accounts, activity = build_library(), demo_accounts(), MemoryActivity()
    games = games_of(lib)[:3]
    uses = ("rankings", "downloads")
    app = make_lantern(
        lib,
        accounts=accounts,
        activity=activity,
        telemetry=MemoryTelemetry(),
        telemetry_settings=TelemetrySettings(uses=uses, rankings_accounts=1),
        ranking_titles={"most-downloaded": {"en": "Most downloaded", "fr": "Les plus téléchargés"}},
    )
    assert app.telemetry is not None
    asked: list[str] = []
    plain = activity.activity

    def spied(user: str, since: str) -> list[StoredActivity]:
        asked.append(user)
        return plain(user, since)

    activity.activity = spied  # type: ignore[method-assign]
    app.telemetry.now = lambda: monday
    for user, console, agreed in (("lea", CONSOLE, uses), ("noa", OTHER, ("rankings",))):
        if accounts.user(user) is None:
            accounts.create_user(user, ("library", "account"))
        _, device = accounts.issue(user, "Switch", ("library", "account"))
        for g in games:
            when = utc(monday - timedelta(days=3))
            item = StoredActivity(
                f"a_{user}{g.title_id}", user, "download", when, "Switch", device.id, "switch", g.title_id
            )
            activity.add(item, when)
        doc = tm.read({**ranked(), "uses": [*agreed]})
        app.telemetry.put(user, console, SHELF, doc, platform="switch", device="Switch", device_id=device.id)
    found = app.rankings()
    assert found is not None
    assert found.kinds["most-downloaded"] == tuple(("switch", g.title_id) for g in games)
    assert asked == ["lea"], "the activity of the others is not even read"
    app.activity_days = 27
    app.telemetry.store.keep_rankings(None)
    late = app.rankings()
    assert late is not None
    assert "most-downloaded" not in late.kinds
    app.activity_days = 30
    app.telemetry.store.keep_rankings(None)
    assert "most-downloaded" in (app.rankings() or found).kinds
    app.activity = None
    none = app.rankings()
    assert none is not None
    assert "most-downloaded" not in none.kinds, "turned off, it is given no more"


def test_a_librarys_own_shelf_is_no_ranking(desk: Shelf) -> None:
    """L-5.10-57, L-6.5-2: a ranking comes from who agreed; another kind is given as it is."""
    lib = desk.app.library
    apps = [g.id for g in games_of(lib)][:3]  # type: ignore[arg-type]
    shelf = Section(id="mine", title="Mine", apps=apps, kind="a-kind-to-come")
    false = Section(id="false", title="Most played", apps=apps, kind="most-played", calculated="2026-12-21")
    lib.sections = lambda languages: [shelf, false]  # type: ignore[attr-defined]
    for who in ("lea", None):
        assert read(desk(who, "GET", "/sections"))["sections"] == [shelf.to_json()]


def test_a_file_made_before_the_rankings_is_read(tmp_path: Path) -> None:
    path = tmp_path / "telemetry.db"
    with SqliteTelemetry(path) as store:
        Shelf(store).sent(201)
        before = [*store.entries()]
    db = sqlite3.connect(path)
    db.execute("ALTER TABLE telemetry DROP COLUMN rankings_accounts")
    db.execute("DROP TABLE telemetry_rankings")
    db.commit()
    db.close()
    for _ in range(2):
        with SqliteTelemetry(path) as store:
            assert [*store.entries()] == before
            assert store.rankings() is None
            store.keep_rankings({"accounts": 1})
            assert store.rankings() == {"accounts": 1}
            store.keep_rankings(None)


# The client.


def test_a_client_tells_a_ranking_from_a_shelf() -> None:
    """L-6.5-1, L-6.5-2, on the specification's example, whose order is kept."""
    from conftest import SPEC
    from lantern.models import Sections

    example = json.loads((SPEC / "examples" / "v1" / "sections.json").read_text(encoding="utf-8"))
    found = Sections.from_json(example)
    assert [(s.title, tm.ranking_of(s)) for s in found.sections] == [
        (s["title"], s.get("kind") if s.get("kind") in tm.RANKINGS else None) for s in example["sections"]
    ]
    assert {tm.ranking_of(s) for s in found.sections} == {None, "most-played", "most-installed"}
    assert found.to_json() == example


def test_from_the_agreement_to_the_list() -> None:
    pytest.importorskip("flask")
    lib = build_library()
    games = games_of(lib)[:3]
    settings = TelemetrySettings(uses=("rankings",), rankings_accounts=1)
    app = make_lantern(lib, accounts=demo_accounts(), telemetry=MemoryTelemetry(), telemetry_settings=settings)
    assert app.telemetry is not None
    app.telemetry.now = lambda: MONDAY
    with serve("flask", app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        ask = c.plan_telemetry().ask
        assert ask is not None
        assert (ask.uses, ask.rankings_accounts) == (("rankings",), 1)
        agreed = c.plan_telemetry().answered(ask.sections, ask.uses)
        play = TelemetryPlay.from_json(played(*(g.title_id for g in games)))
        made = tm.document(c.plan_telemetry(agreed), APP, system=SYSTEM, play=play)
        assert made is not None
        assert c.send_telemetry(CONSOLE, SHELF, made, agreed).sections == ["play"]
        found = {tm.ranking_of(s): s for s in c.sections().sections}
        assert found["most-played"].apps == [g.id for g in games]
        assert found["most-played"].period is not None
        assert found["most-played"].period.to_json() == PERIOD


# The conformance suite of the specification, on a server that has rankings to give.


@pytest.mark.conformance
@pytest.mark.parametrize("accounts", [1, 2])
def test_the_suite_with_rankings(accounts: int, tmp_path: Path) -> None:
    """L-5.10-44, L-5.10-46, L-5.10-48, L-5.10-49, L-5.10-55, L-6.5-3"""
    pytest.importorskip("flask")
    run, out, key = suite(), io.StringIO(), tmp_path / "demo.key"
    key.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    lib, owners = build_library(), demo_accounts()
    settings = TelemetrySettings(uses=("view", "rankings"), rankings_accounts=accounts)
    app = make_lantern(lib, accounts=owners, telemetry=MemoryTelemetry(), telemetry_settings=settings)
    assert app.telemetry is not None
    weeks = period_of(datetime.now(UTC).date())
    ids = [g.title_id for g in games_of(lib)][:3]
    play = {"first_week": weeks[0], "last_week": weeks[-1]}
    titles = [{"title_id": t, "weeks": {weeks[-1]: 60}} for t in ids]
    for n in range(accounts):
        owners.create_user(f"reader{n}", ("library", "account"))
        _, device = owners.issue(f"reader{n}", "Switch", ("library", "account"))
        doc = tm.read(ranked(*ids, told=accounts, play={**play, "titles": titles}))
        app.telemetry.put(device.user, CONSOLE, SHELF, doc, platform="switch", device="Switch", device_id=device.id)
    with serve("flask", app) as url:
        run.main([url, "--token", DEMO_TOKEN, "--key", str(key), "--discover-port", str(free_udp())], out=out)
    report = out.getvalue()
    status = {m[2]: m[1] for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", report, re.M)}
    assert "FAIL" not in status.values(), report
    for check in ("sections.rankings", "telemetry.rankings", "telemetry.limits", "telemetry.refused"):
        assert status.get(check) == "PASS", report
