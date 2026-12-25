"""SqliteEventHub keeps what EventHub does, and is one hub for the processes of a server."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from lantern._base import JSONObject
from lantern._generated.models import Rating
from lantern.server import LanternApp, MemoryLibrary
from lantern.server.events import EventHub, LibraryChange, NewEvent
from lantern.server.sqlite_events import SqliteEventHub
from lantern.uid import new_uid
from test_account_messages import ALL, Shelf
from test_server_auth import code
from test_server_auth import doc as read


def token(seq: int) -> str:
    return f"t{seq}"


@pytest.fixture(params=["memory", "sqlite"])
def hub(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[EventHub]:
    if request.param == "memory":
        yield EventHub(keep=3)
    else:
        with SqliteEventHub(tmp_path / "events.db", keep=3) as h:
            yield h


def test_events_are_recorded_and_read_after_a_position(hub: EventHub) -> None:
    rating = Rating(system="esrb", rating="E")
    change = LibraryChange("titles", "switch", "0100", (rating,))
    hub.emit("request", {"schema": 1, "n": 1}, token, scope="requests", user="ann", platform="switch", title_id="0100")
    hub.emit("library", {"schema": 1}, token, scope="library", changes=[change])
    assert hub.seq == 2 and hub.floor == 0
    first, second = hub.after(0)
    assert (first.seq, first.id, first.event, first.data) == (1, "t1", "request", {"schema": 1, "n": 1})
    assert (first.scope, first.user, first.platform, first.title_id) == ("requests", "ann", "switch", "0100")
    assert second.changes == (change,)
    assert [e.seq for e in hub.after(1)] == [2]


def test_the_oldest_are_forgotten(hub: EventHub) -> None:
    for n in range(5):
        hub.emit("sync", {"n": n}, token, scope="sync.read")
    assert hub.seq == 5 and hub.floor == 2
    assert [e.seq for e in hub.after(0)] == [3, 4, 5]


def test_many_events_are_recorded_in_one_go(hub: EventHub) -> None:
    hub.emit("sync", {"n": 0}, token, scope="sync.read")
    turn = hub.turn
    assert hub.emit_all([], token) == [] and hub.turn == turn
    said = hub.emit_all(
        [NewEvent("request", {"n": n}, "requests", f"u{n}", "switch", "0100") for n in (1, 2, 3)], token
    )
    assert hub.turn == turn + 1  # the streams are woken once
    assert [(e.seq, e.id, e.user) for e in said] == [(2, "t2", "u1"), (3, "t3", "u2"), (4, "t4", "u3")]
    assert hub.after(0) == said and (hub.seq, hub.floor) == (4, 1)
    hub.emit_all([NewEvent("sync", {"n": n}) for n in range(5)], token)  # more than it keeps
    assert [e.seq for e in hub.after(0)] == [7, 8, 9] and hub.floor == 6


def test_wait_returns_at_the_timeout_and_at_an_event(hub: EventHub) -> None:
    started = time.monotonic()
    hub.wait(0, 0.1)
    assert 0.05 <= time.monotonic() - started < 2
    threading.Timer(0.1, lambda: hub.emit("sync", {}, token)).start()
    started = time.monotonic()
    hub.wait(0, 5)
    assert time.monotonic() - started < 2 and hub.seq == 1


def test_streams_slots(hub: EventHub) -> None:
    assert hub.take_stream("k", 1) and not hub.take_stream("k", 1) and hub.streams == 1
    hub.release_stream("k")
    assert hub.streams == 0


def test_an_account_forgotten_leaves_no_event(hub: EventHub) -> None:
    """Its own go, and its name from what others are told; the positions, and the others' events, stay."""
    counts: JSONObject = {"schema": 1, "id": "m_1", "unread": {"ann": 2, "bob": 1}, "unread_quiet": {"ann": 1}}
    hub.emit("save", {"n": 1}, token, scope="saves", user="ann")
    hub.emit("message", counts, token, scope="messages")
    hub.emit("save", {"n": 2}, token, scope="saves", user="bob")
    before = hub.after(0)
    hub.forget("ann")
    hub.forget("ann")  # nothing left: no error
    assert [(e.seq, e.user, e.data) for e in hub.after(0)] == [
        (2, None, {"schema": 1, "id": "m_1", "unread": {"bob": 1}, "unread_quiet": {}}),
        (3, "bob", {"n": 2}),
    ]
    assert before[1].data == counts  # what a stream had read is not changed under it
    assert (hub.seq, hub.floor) == (3, 0)
    hub.emit("save", {"n": 3}, token, scope="saves", user="ann")  # an account made again with the name
    hub.emit("save", {"n": 4}, token, scope="saves", user="bob")
    assert [e.seq for e in hub.after(0)][-2:] == [4, 5] and hub.after(3)[0].user == "ann"


def test_what_is_forgotten_leaves_the_file(tmp_path: Path) -> None:
    with SqliteEventHub(tmp_path / "events.db") as hub:
        hub.emit("save", {"device": "a-very-own-console"}, token, scope="saves", user="ann")
        files = [tmp_path / "events.db", tmp_path / "events.db-wal"]
        assert any(b"a-very-own-console" in f.read_bytes() for f in files)
        hub.forget("ann")
        assert not any(b"a-very-own-console" in f.read_bytes() for f in files)


def test_an_account_made_again_reads_no_event_of_the_one_deleted(hub: EventHub) -> None:
    """L-5.7-7: not even with an id its devices had kept."""
    hub.keep = 100
    shelf = Shelf(events=hub)

    def events(who: str, since: str) -> list[tuple[str, object]]:
        answer = read(shelf(who, "GET", f"/changes?since={since}&wait=0"))
        return [(e["event"], e["data"].get("user", e["data"].get("unread"))) for e in answer["events"]]

    old = read(shelf("lea", "GET", "/changes"))["since"]
    shelf.app.emit("save", {"schema": 1, "save_id": "s_1"}, user="lea")
    shelf.app.emit("request", {"schema": 1, "id": "r_1"}, user="lea")
    shelf.write("lea")
    shelf.app.write_message("To all", everyone=True)  # its count of lea's messages is hers
    assert [e for e, _ in events("lea", old)] == ["save", "request", "message", "message"]
    assert ("request", "lea") in events("ada", old)

    shelf.app.delete_account("lea")
    shelf.accounts.create_user("lea", ALL)
    shelf.pair("lea", "lea-console")
    assert events("lea", old) == []
    assert all(user != "lea" for _, user in events("ada", old))
    assert events("noa", old) == [("message", 1)]  # the announcement, to who still has it
    shelf.app.emit("save", {"schema": 1, "save_id": "s_2"}, user="lea")
    assert [e for e, _ in events("lea", old)] == ["save"]


@pytest.mark.parametrize("again", [False, True])
def test_a_long_poll_ends_with_its_account(again: bool) -> None:
    """The device of an account deleted is told nothing of one made again with its name: 401."""
    shelf = Shelf()
    since = read(shelf("lea", "GET", "/changes"))["since"]
    answers = []
    poll = threading.Thread(target=lambda: answers.append(shelf("lea", "GET", f"/changes?since={since}&wait=30")))
    poll.start()
    while not shelf.app.hub or not shelf.app.hub.streams:
        time.sleep(0.01)
    shelf.accounts.delete_user("lea")
    if again:
        shelf.accounts.create_user("lea", ALL)
        shelf.app.emit("save", {"schema": 1, "save_id": "s_2"}, user="lea")
    shelf.app.hub.wake()
    poll.join(10)
    assert [(a.status, code(a)) for a in answers] == [(401, "unauthorized")]


@pytest.mark.parametrize(("end", "answer"), [("revoked", (401, "unauthorized")), ("frozen", (403, "account_frozen"))])
def test_a_long_poll_ends_with_its_token(end: str, answer: tuple[int, str]) -> None:
    """L-18.1-8: a device revoked, or an account an administrator freezes, wakes the poll it left waiting."""
    shelf = Shelf()
    since = read(shelf("lea", "GET", "/changes"))["since"]
    answers = []
    poll = threading.Thread(target=lambda: answers.append(shelf("lea", "GET", f"/changes?since={since}&wait=30")))
    poll.start()
    while not shelf.app.hub or not shelf.app.hub.streams:
        time.sleep(0.01)
    if end == "revoked":
        assert shelf.app.revoke_device(next(d.id for d in shelf.accounts.devices() if d.user == "lea"))
    else:
        assert shelf("ada", "PATCH", "/admin/users/lea", {"schema": 1, "state": "frozen"}).status == 200
    poll.join(10)
    assert [(a.status, code(a)) for a in answers] == [answer]


def test_two_processes_share_one_hub(tmp_path: Path) -> None:
    """Two hubs on one file (as two processes have): an event of one is read, and waited for, by the other."""
    path = tmp_path / "events.db"
    with SqliteEventHub(path, poll=0.02) as one, SqliteEventHub(path, poll=0.02) as other:
        assert one.epoch == other.epoch
        threading.Timer(0.1, lambda: one.emit("request", {"a": 1}, token, scope="requests")).start()
        started = time.monotonic()
        other.wait(0, 5)
        assert time.monotonic() - started < 2
        assert other.seq == 1 and [e.data for e in other.after(0)] == [{"a": 1}]
        other.emit("save", {"b": 2}, token, scope="saves")
        assert [e.seq for e in one.after(1)] == [2]


def test_the_epoch_and_positions_survive_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    with SqliteEventHub(path) as first:
        first.emit("sync", {}, token)
        epoch = first.epoch
    with SqliteEventHub(path) as again:
        assert again.epoch == epoch and again.seq == 1
        again.emit("sync", {}, token)
        assert again.seq == 2


def test_a_file_of_a_newer_schema_is_left_as_it_is(tmp_path: Path) -> None:
    import sqlite3

    from lantern.server.sqlite_events import EventsSchemaError

    path = tmp_path / "events.db"
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(EventsSchemaError):
        SqliteEventHub(path)
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone()[0] == 99
    db.close()


def test_an_app_takes_a_shared_hub_and_both_see_an_event(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    with SqliteEventHub(path) as a, SqliteEventHub(path) as b:
        one = LanternApp(MemoryLibrary(), uid=new_uid(), name="Shelf", events=a, secret=b"s" * 32)
        two = LanternApp(MemoryLibrary(), uid=new_uid(), name="Shelf", events=b, secret=b"s" * 32)
        assert one.hub is a and two.hub is b
        one.emit("request", {"schema": 1})
        assert two.hub.seq == 1 and two.hub.after(0)[0].event == "request"
