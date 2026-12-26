"""What each caller sees of the library (`LanternApp(view=…)`): a game that a view hides is, on every route, one that
the server does not have; and a view that changes is read again."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from typing import Any

import pytest

from demo import blob, build_library, make_lantern
from lantern import offline
from lantern.chunks import FIXED
from lantern.models import App, Homebrew, Image, RatingCap, Title
from lantern.server import (
    Account,
    FileRef,
    LanternApp,
    MemoryActivity,
    MemoryLibrary,
    MemoryMessages,
    MemoryOffline,
    MemoryPickups,
)
from lantern.server.accounts import SCOPES, MemoryAccounts
from lantern.server.title_requests import MemoryRequests
from lantern.signatures import DeviceKey
from test_server_auth import call, code
from test_server_auth import doc as read

BASE = "/api/lantern/v1"
LUMEN, MOTH, TIDE = "0100AB1200010000", "0100CD3400020000", "0100EF5600030000"
NEW = "0100BC9900050000"


@dataclass(frozen=True)
class Lent:
    """A few games, some of their apps alone, and no homebrew."""

    titles: frozenset[str]
    not_apps: frozenset[str] = frozenset()
    gone: frozenset[str] = frozenset()

    def app(self, app: App) -> bool:
        return app.title_id in self.titles and app.id not in self.not_apps

    def title(self, platform: str, title_id: str) -> bool:
        return title_id in self.titles

    def homebrew(self, entry: Homebrew) -> bool:
        return False

    def app_gone(self, app_id: str) -> bool:
        return app_id in self.gone

    def title_gone(self, platform: str, title_id: str) -> bool:
        return title_id in self.titles


@dataclass
class Shelf:
    """`lou` sees what `views` says of her, `mila` all there is."""

    views: dict[str, Lent] = field(default_factory=lambda: {"lou": Lent(frozenset({LUMEN}))})
    library: MemoryLibrary = field(default_factory=lambda: build_library(delta=True))

    def __post_init__(self) -> None:
        accounts = MemoryAccounts()
        self.who: dict[str, tuple[str, DeviceKey]] = {}
        for name in ("lou", "mila"):
            accounts.create_user(name, SCOPES)
            key = DeviceKey.generate()
            self.who[name] = accounts.issue(name, f"{name}'s console", SCOPES, key=key.public)[0], key
        self.accounts = accounts
        self.app: LanternApp = make_lantern(
            self.library,
            accounts=accounts,
            activity=MemoryActivity(),
            requests=MemoryRequests(),
            messages=MemoryMessages(),
            pickups=MemoryPickups(),
            offline=MemoryOffline(),
            view=lambda account: self.views.get(account.name or ""),
        )

    def __call__(self, who: str, path: str, method: str = "GET", body: Any = None) -> Any:
        token, key = self.who[who]
        return call(self.app, method, path, body=body, token=token, key=key)

    def apps(self, who: str) -> dict[str, dict[str, Any]]:
        return {a["id"]: a for a in read(self(who, f"{BASE}/apps?page_size=500"))["items"]}


@pytest.fixture
def shelf() -> Shelf:
    return Shelf()


def test_what_is_hidden_is_on_no_route(shelf: Shelf) -> None:
    media = shelf.library.add_media(FileRef.of_bytes(b"\x89PNG\r\n\x1a\n" + blob("moth", 64), "image/png"), "png")
    sheet = next(t for t in shelf.library.titles(()) if t.title_id == MOTH)
    data = b"\x89PNG\r\n\x1a\n" + blob("moth", 64)
    sheet.icon = Image(
        url=f"{shelf.library.base}/v1/media/{media}", width=8, height=8, sha256=hashlib.sha256(data).hexdigest()
    )
    shelf.library.add_title(sheet)
    every, mine = shelf.apps("mila"), shelf.apps("lou")
    assert mine and {a["title_id"] for a in mine.values()} == {LUMEN}
    hidden = [a for i, a in every.items() if i not in mine]
    assert any("chunks" in a for a in hidden)
    for app in hidden:
        ways = [app["file"], f"{BASE}/grants/sha256/{app['sha256']}", f"{BASE}/titles/{app['title_id']}"]
        ways += [app["chunks"]["url"]] if "chunks" in app else []
        for way in ways:
            assert shelf("mila", way).status == 200, way
            assert code(shelf("lou", way)) == "not_found", way
    for app in mine.values():
        assert shelf("lou", app["file"]).status == shelf("lou", f"{BASE}/grants/sha256/{app['sha256']}").status == 200
    assert shelf("mila", f"{BASE}/media/{media}").status == 200
    assert shelf("lou", f"{BASE}/media/{media}").status == 404
    found = read(shelf("lou", f"{BASE}/titles?ids={LUMEN},{MOTH}"))
    assert [t["title_id"] for t in found["titles"]] == [LUMEN] and found["unknown"] == [MOTH]
    for sets in (shelf("lou", f"{BASE}/cheats"), shelf("lou", f"{BASE}/cheats?title_id={MOTH}")):
        assert {c["title_id"] for c in read(sets)["cheats"]} <= {LUMEN}
    secret = next(c["id"] for c in read(shelf("mila", f"{BASE}/cheats"))["cheats"] if c["title_id"] == MOTH)
    assert shelf("lou", f"{BASE}/cheats/{secret}").status == 404
    for section in read(shelf("lou", f"{BASE}/sections"))["sections"]:
        assert set(section["apps"]) <= set(mine)
    wanted = read(
        shelf("lou", f"{BASE}/apps/missing?platform=switch", "POST", {"schema": 1, "installed": [], "want": ["base"]})
    )
    assert {a["id"] for a in wanted["items"]} <= set(mine)


def test_homebrew(shelf: Shelf) -> None:
    entries = read(shelf("mila", f"{BASE}/homebrew?platform=switch"))["items"]
    assert entries and read(shelf("lou", f"{BASE}/homebrew"))["total"] == 0
    for entry in entries:
        for way in (f"{BASE}/homebrew/{entry['id']}?platform=switch", entry["package"]["file"]):
            assert shelf("mila", way).status == 200
            assert shelf("lou", way).status == 404
        assert shelf("lou", f"{BASE}/grants/sha256/{entry['package']['sha256']}").status == 404
    body = {"schema": 1, "installed": [{"id": e["id"], "build": 0} for e in entries]}
    assert read(shelf("mila", f"{BASE}/homebrew/updates?platform=switch", "POST", body))["total"]
    assert not read(shelf("lou", f"{BASE}/homebrew/updates?platform=switch", "POST", body))["total"]


def test_an_app_of_a_game_that_is_seen(shelf: Shelf) -> None:
    pack = next(a for a in shelf.apps("mila").values() if a["type"] == "dlc" and a["title_id"] == LUMEN)
    shelf.views["lou"] = Lent(frozenset({LUMEN}), not_apps=frozenset({pack["id"]}))
    assert pack["id"] not in shelf.apps("lou")
    assert shelf("lou", f"{BASE}/titles/{LUMEN}").status == 200
    assert shelf("lou", pack["file"]).status == shelf("lou", f"{BASE}/grants/sha256/{pack['sha256']}").status == 404


def test_the_rating_cap_holds_too() -> None:
    shelf = Shelf()
    shelf.accounts.update_user("lou", rating_cap=RatingCap(age=3))
    assert shelf.apps("lou") == {}  # rated 7


def test_permits(shelf: Shelf) -> None:
    """L-27.1-4: a permit names what the caller may read, no more."""

    def files(who: str) -> list[str]:
        doc = read(shelf(who, f"{BASE}/offline"))
        found: list[str] = read(shelf(who, doc["files"]["url"]))["files"]
        assert offline.files_root(found) == doc["files"]["url"].rpartition("/")[2]
        return found

    assert set(files("mila")) > set(files("lou")) == {a["sha256"] for a in shelf.apps("lou").values()}


def test_what_names_a_game_does_not_name_a_hidden_one(shelf: Shelf) -> None:
    asked = read(shelf("lou", f"{BASE}/requests", "POST", {"schema": 1, "platform": "switch", "title_id": MOTH}))
    assert "name" not in asked
    asked = read(shelf("mila", f"{BASE}/requests", "POST", {"schema": 1, "platform": "switch", "title_id": MOTH}))
    assert asked["name"] == "Copper Moth"
    assert all(
        "name" not in line for line in read(shelf("lou", f"{BASE}/account/activity"))["items"] if "title_id" in line
    )
    subject = {"kind": "title", "platform": "switch", "title_id": MOTH}
    shelf("lou", f"{BASE}/messages", "POST", {"schema": 1, "text": "Is it here?", "about": subject})
    assert "Copper Moth" not in json.dumps(read(shelf("lou", f"{BASE}/messages")))


def add(shelf: Shelf, title_id: str, name: str = "Paper Comet") -> App:
    return shelf.library.add_app_file(
        data=blob(title_id, 300), platform="switch", title_id=title_id, app_id=title_id, type="base", name=name,
        version_code=0, format="nsp",
    )  # fmt: skip


def test_changes_and_events(shelf: Shelf) -> None:
    since = read(shelf("lou", f"{BASE}/changes"))["since"]
    titles = read(shelf("lou", f"{BASE}/titles/changes"))["since"]
    app = add(shelf, NEW)
    shelf.library.add_title(Title(platform="switch", title_id=NEW, name="Paper Comet"))
    doc = read(shelf("lou", f"{BASE}/changes?since={since}&wait=0"))
    assert doc["added"] == doc["removed"] == doc["events"] == []
    assert [a["id"] for a in read(shelf("mila", f"{BASE}/changes?since={since}"))["added"]] == [app.id]
    assert read(shelf("lou", f"{BASE}/titles/changes?since={titles}"))["titles"] == []
    shelf.library.remove_app(app.id)
    shelf.library.remove_title("switch", NEW)
    gone = read(shelf("lou", f"{BASE}/changes?since={since}&wait=0"))
    assert gone["removed"] == gone["events"] == []
    assert read(shelf("lou", f"{BASE}/titles/changes?since={titles}"))["removed"] == []
    assert read(shelf("mila", f"{BASE}/changes?since={since}"))["removed"] == [app.id]


def test_a_game_seen_that_leaves(shelf: Shelf) -> None:
    app = add(shelf, NEW)
    shelf.views["lou"] = Lent(frozenset({NEW}), gone=frozenset({app.id}))
    since = read(shelf("lou", f"{BASE}/changes"))["since"]
    shelf.library.remove_app(app.id)
    doc = read(shelf("lou", f"{BASE}/changes?since={since}&wait=0"))
    assert doc["removed"] == [app.id] and [e["event"] for e in doc["events"]] == ["library"]


def test_a_view_that_changes_is_read_again(shelf: Shelf) -> None:
    before = {who: read(shelf(who, f"{BASE}/changes"))["since"] for who in ("lou", "mila")}
    titles = {who: read(shelf(who, f"{BASE}/titles/changes"))["since"] for who in ("lou", "mila")}
    shelf.views["lou"] = Lent(frozenset({LUMEN, MOTH}))
    shelf.app.view_changed(["lou"])
    for path, tokens in ((f"{BASE}/changes", before), (f"{BASE}/titles/changes", titles)):
        assert code(shelf("lou", f"{path}?since={tokens['lou']}")) == "gone"
        assert shelf("mila", f"{path}?since={tokens['mila']}").status == 200
        again = read(shelf("lou", path))["since"]
        assert shelf("lou", f"{path}?since={again}").status == 200
    assert read(shelf("mila", f"{BASE}/changes?since={before['mila']}&wait=0"))["events"] == []
    assert {a["title_id"] for a in shelf.apps("lou").values()} == {LUMEN, MOTH}
    shelf.app.view_changed()  # everyone's
    assert code(shelf("mila", f"{BASE}/changes?since={before['mila']}")) == "gone"
    shelf.app.view_changed([])
    last = read(shelf("mila", f"{BASE}/changes"))["since"]
    assert shelf("mila", f"{BASE}/changes?since={last}").status == 200


def test_a_poll_that_waits_learns_it_at_once(shelf: Shelf) -> None:
    since, said = read(shelf("lou", f"{BASE}/changes"))["since"], []
    poll = threading.Thread(target=lambda: said.append(code(shelf("lou", f"{BASE}/changes?since={since}&wait=30"))))
    poll.start()
    while not shelf.app.hub or not shelf.app.hub._streams:  # it waits
        pass
    shelf.app.view_changed(["lou"])
    poll.join(10)
    assert said == ["gone"]


def test_a_request_is_done_for_whoever_sees_the_game(shelf: Shelf) -> None:
    for who in ("lou", "mila"):
        shelf(who, f"{BASE}/requests", "POST", {"schema": 1, "platform": "switch", "title_id": NEW})
    add(shelf, NEW)
    status = {who: read(shelf(who, f"{BASE}/requests"))["requests"][0]["status"] for who in ("lou", "mila")}
    assert status == {"lou": "open", "mila": "done"}


def test_a_view_needs_the_events() -> None:
    with pytest.raises(ValueError, match="events"):
        make_lantern(view=lambda account: None, events=False)


def test_nothing_changes_without_one() -> None:
    app = make_lantern()
    assert app.view_of(Account()) is None
    since = read(call(app, "GET", f"{BASE}/changes"))["since"]
    app.view_changed()
    assert code(call(app, "GET", f"{BASE}/changes?since={since}")) == "gone"


def test_an_app_nobody_asked_for_costs_no_look_at_the_others(shelf: Shelf, monkeypatch: pytest.MonkeyPatch) -> None:
    """A library filled with thousands of apps would be read as many times."""
    looked: list[int] = []
    usual = shelf.library.apps

    def counted() -> list[App]:
        looked.append(1)
        return usual()

    monkeypatch.setattr(shelf.library, "apps", counted)
    add(shelf, NEW)
    assert looked == []
    shelf("mila", f"{BASE}/requests", "POST", {"schema": 1, "platform": "switch", "title_id": NEW[:-5] + "20000"})
    looked.clear()
    add(shelf, NEW)
    assert looked == []


def fresh(library: MemoryLibrary, data: bytes) -> App:
    return library.add_app_file(
        data=data, platform="switch", title_id=NEW, app_id=NEW, type="base", name="Paper Comet", version_code=0,
        format="nsp",
    )  # fmt: skip


def test_the_chunks_of_an_app_leave_with_the_last_that_has_them() -> None:
    library = MemoryLibrary(deltas=(1, 1 << 20), chunker=FIXED)
    one = fresh(library, blob("one", 5000))
    same = fresh(library, blob("one", 5000))
    other = fresh(library, blob("other", 5000))
    library.remove_app(one.id)
    assert one.sha256 is not None and library.chunk_index(one.sha256) is not None  # `same` has it still
    library.remove_app(same.id)
    assert library.chunk_index(one.sha256) is None
    assert other.sha256 is not None and library.chunk_index(other.sha256) is not None
