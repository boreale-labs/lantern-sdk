"""A request under way while its account is deleted leaves nothing to the account made next under its name (L-5.7-7):
each write is held between the reading of its token and the store, which is when the account goes."""

from __future__ import annotations

import functools
import hashlib
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from lantern.digest import format_digest
from lantern.server import Accounts, User
from test_account_messages import ALL, GAME, Shelf
from test_server_auth import BASE, call
from test_server_auth import doc as read
from test_server_writes import archive

EVERY = (*ALL, "sync.read", "sync.write", "app_backups", "pickups")
HOMEBREW = "org.example.frostline"


class Held:
    """Holds the first request that reads `user`, once it has it, until let go."""

    def __init__(self, accounts: Accounts, user: str) -> None:
        self.reached, self.let_go = threading.Event(), threading.Event()
        self._real, self._user, self._armed = accounts.user, user, True
        accounts.user = self  # type: ignore[method-assign]

    def __call__(self, name: str) -> User | None:
        found = self._real(name)
        if self._armed and name == self._user:
            self._armed = False
            self.reached.set()
            assert self.let_go.wait(10)
        return found


def _raw(shelf: Shelf, path: str, data: bytes, kind: str, **headers: Any) -> Any:
    digest = format_digest(hashlib.sha256(data).hexdigest())
    return call(
        shelf.app,
        "POST",
        BASE + path,
        raw=data,
        token=shelf.tokens["lea-console"],
        Content_Type=kind,
        Content_Digest=digest,
        Lantern_Platform="switch",
        **headers,
    )


def _save(shelf: Shelf) -> Any:
    return _raw(shelf, f"/saves/{GAME}", archive(), "application/zip")


def _app_backup(shelf: Shelf) -> Any:
    data = b"LTNAPP01" + bytes(184)
    how = "lantern-app-e2e-1; key_id=0000000000000000"
    return _raw(shelf, f"/app-backups/{HOMEBREW}", data, "application/octet-stream", Lantern_Save_Encryption=how)


def _sync(shelf: Shelf) -> Any:
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    value = {"platform": "switch", "title_id": GAME}
    items = [{"key": f"switch/{GAME}", "value": value, "updated": now}]
    body = {"schema": 1, "generation": shelf.app.sync.overview("lea")[0], "items": items}  # type: ignore[union-attr]
    return shelf("lea", "PATCH", "/sync/wishes", body)


WRITES: dict[str, tuple[Callable[[Shelf], Any], str, Callable[[Any], Any]]] = {
    "save": (_save, "/saves", lambda d: d["saves"]),
    "app backup": (_app_backup, "/app-backups", lambda d: d["items"]),
    "request": (
        lambda s: s("lea", "POST", "/requests", {"schema": 1, "platform": "switch", "title_id": "0500ABCDEF120000"}),
        "/requests",
        lambda d: d["requests"],
    ),
    "message": (lambda s: s.write(), "/messages", lambda d: d["items"]),
    "sync": (_sync, "/sync/wishes", lambda d: d["items"]),
}


def _delete_while(shelf: Shelf, write: Callable[[], Any]) -> Any:
    """What `write` answered, held while `lea` was deleted; `lea` is there anew when it returns."""
    held, answers = Held(shelf.accounts, "lea"), []
    writer = threading.Thread(target=lambda: answers.append(write()), daemon=True)
    writer.start()
    assert held.reached.wait(10)
    eraser = threading.Thread(target=lambda: shelf.app.delete_account("lea"), daemon=True)
    eraser.start()
    eraser.join(0.3)  # it waits for the writer; one that does not wait is over by now
    held.let_go.set()
    for thread in (writer, eraser):
        thread.join(10)
        assert not thread.is_alive()
    shelf.accounts.create_user("lea", EVERY)
    shelf.pair("lea", "lea-console", EVERY)
    return answers[0]


def _shelf() -> Shelf:
    shelf = Shelf()
    shelf.accounts.update_user("lea", scopes=EVERY)
    shelf.pair("lea", "lea-console", EVERY)
    return shelf


@pytest.mark.parametrize("what", WRITES)
def test_a_write_under_way_leaves_nothing_to_the_next_account(what: str) -> None:
    """L-5.7-7"""
    write, path, kept = WRITES[what]
    shelf = _shelf()
    assert write(shelf).status in (200, 201)
    assert kept(read(shelf("lea", "GET", path))) != []  # it is seen where the test looks
    shelf = _shelf()
    assert _delete_while(shelf, lambda: write(shelf)).status in (200, 201)  # it had begun: it ends as it would have
    assert kept(read(shelf("lea", "GET", path))) == []
    assert read(shelf("lea", "GET", "/account/activity"))["items"] == []


def test_the_servers_own_pages_write_nothing_either() -> None:
    """L-5.7-7: a message written by an administrator's page as the account goes."""
    shelf = _shelf()
    _delete_while(shelf, lambda: shelf.app.write_message("Hello", user="lea"))
    assert read(shelf("lea", "GET", "/messages"))["items"] == []


def test_nothing_is_noted_nor_told_for_an_account_that_is_gone() -> None:
    """L-5.7-7: a download that ends after its account was deleted."""
    shelf = _shelf()
    shelf.app.delete_account("lea")
    shelf.app.note_activity("lea", "device", "lea-console", "download", platform="switch", title_id=GAME)
    assert shelf.app.emit("request", {"schema": 1}, user="lea") is None
    shelf.accounts.create_user("lea", EVERY)
    assert shelf.app.activity is not None and shelf.app.activity_of("lea") == []


def test_a_deletion_waits_for_no_request_that_starts_after_it() -> None:
    """The requests of the other accounts go on, and a long poll holds nothing up."""
    shelf = _shelf()
    held = Held(shelf.accounts, "lea")
    writer = threading.Thread(target=lambda: _save(shelf), daemon=True)
    writer.start()
    assert held.reached.wait(10)
    eraser = threading.Thread(target=lambda: shelf.app.delete_account("lea"), daemon=True)
    eraser.start()
    eraser.join(0.2)
    assert eraser.is_alive()
    assert shelf("noa", "GET", "/saves").status == 200
    assert shelf("lea", "GET", "/saves").status == 401  # gone at once, though what it had is still being erased
    held.let_go.set()
    eraser.join(10)
    assert not eraser.is_alive()


def test_two_administrators_who_delete_at_once() -> None:
    """Neither waits for the other."""
    shelf = Shelf()
    held = Held(shelf.accounts, "ada")
    out: list[int] = []

    def delete(name: str) -> None:
        out.append(shelf("ada", "DELETE", f"/admin/users/{name}?confirm={name}").status)

    jobs = [threading.Thread(target=delete, args=(name,), daemon=True) for name in ("lea", "noa")]
    jobs[0].start()
    assert held.reached.wait(10)
    jobs[1].start()
    jobs[1].join(10)
    held.let_go.set()
    jobs[0].join(10)
    assert out == [204, 204]


def test_a_game_left_as_the_account_goes() -> None:
    """L-5.7-7: neither what a console says nor what is left for it stays."""
    for write in (
        lambda s: s("lea", "PUT", "/pickups/consoles/current?platform=switch", {"schema": 1, "accept": "ask"}),
        lambda s: s.app.leave_pickups("lea", "switch", [GAME]),
    ):
        shelf = _shelf()
        shelf("lea", "PUT", "/pickups/consoles/current?platform=switch", {"schema": 1, "accept": "ask"})
        _delete_while(shelf, functools.partial(write, shelf))
        assert shelf.app.pickups is not None and list(shelf.app.pickups.users()) == []
        assert read(shelf("lea", "GET", "/pickups"))["items"] == []
