"""Messages whose readers were chosen by telemetry (SPEC.md § 5.9, § 5.10): the server's own pages choose, the message
says so, and whoever stops is chosen no more."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from demo import build_library, make_lantern
from lantern import schema
from lantern.messages import Abilities, shown
from lantern.models import Message
from lantern.server import (
    MemoryTelemetry,
    MessageParts,
    SqliteMessages,
    SqliteTelemetry,
    StoredTelemetry,
    TelemetrySettings,
)
from lantern.server.http import ProblemError
from test_server_auth import doc as read
from test_telemetry import CONSOLE, FIRST, NOTES, OTHER, SECOND, SHELF, document
from test_telemetry import Shelf as TelemetryShelf

ALL = ("library", "account", "messages")
CLIENT_ID = "a-client-id-of-the-page"


class Shelf(TelemetryShelf):
    """The telemetry tests' server, where `lea` (two consoles), `noa` and an administrator, `ada`, have messages."""

    def __init__(self, **settings: Any) -> None:
        super().__init__(MemoryTelemetry(), **settings)
        for user, device in (("lea", "lea"), ("lea", "lea-2"), ("noa", "noa")):
            self.accounts.update_user(user, scopes=(*ALL, "admin"))
            self.pair(user, device, ALL)
        self.accounts.create_user("ada", (*ALL, "admin"))
        self.pair("ada", "ada", (*ALL, "admin"))

    def choose(self) -> list[StoredTelemetry]:
        return self.records.entries(use="messages")

    def write(self, consoles: list[StoredTelemetry] | None = None, **more: Any) -> list[str]:
        kept = self.app.write_to_consoles("Hello", self.choose() if consoles is None else consoles, **more)
        return [m.id for m in kept]

    def messages(self, who: str = "lea") -> list[Any]:
        page = read(self(who, "GET", "/messages"))
        assert schema.validate("messages", page) == []
        found: list[Any] = page["items"]
        return found

    def targets(self, who: str = "lea") -> list[tuple[str, str]] | None:
        """The consoles the account's last message names; None when it says no target, though it was chosen."""
        last = self.messages(who)[0]
        assert last["targeted"] is True and last["body"] == "Hello"
        return [(t["console"], t["device"]) for t in last["targets"]] if "targets" in last else None


def test_a_message_says_that_it_was_chosen_and_for_which_consoles() -> None:
    """L-5.9-48: once for an account, however many of its consoles are chosen."""
    shelf = Shelf()
    shelf.sent(201)
    shelf.sent(201, who="lea-2", console=OTHER)
    shelf.sent(201, who="lea-2", console=OTHER, homebrew=NOTES)  # the same console by another of its apps
    shelf.sent(201, who="noa", doc=document(uses=["view"]))  # shared, and not to be chosen by
    assert len(shelf.records.entries()) == 4 and len(shelf.choose()) == 3
    made = shelf.write(shelf.records.entries())  # whatever it is given, that use is the agreement
    assert len(made) == 1 and shelf.messages("noa") == []
    assert sorted(shelf.targets() or []) == [(OTHER, "lea-2"), (CONSOLE, "lea")]
    assert shelf.targets("lea-2") == shelf.targets()
    page = read(shelf("ada", "GET", "/admin/messages"))
    assert schema.validate("admin-messages", page) == [] and page["items"][0]["targeted"] is True
    assert shown(Message.from_json(shelf.messages()[0]), Abilities()).stop is True  # L-5.9-50
    shelf.app.write_message("Everyone", everyone=True)
    assert not {"targeted", "targets"} & set(shelf.messages()[0])


def test_each_account_has_its_own_message() -> None:
    shelf = Shelf()
    shelf.sent(201)
    shelf.sent(201, who="noa", console=OTHER)
    shelf.app.message_parts = MessageParts()
    made = shelf.write(client_id=CLIENT_ID, level="quiet", author="Ada")
    assert len(made) == 2 and shelf.targets() == [(CONSOLE, "lea")] and shelf.targets("noa") == [(OTHER, "noa")]
    assert shelf.messages()[0]["level"] == "quiet" and shelf.messages()[0]["author"] == "Ada"
    assert shelf.write(client_id=CLIENT_ID, level="quiet", author="Ada") == made  # the same send again
    with pytest.raises(ProblemError, match="client_id"):
        shelf.write(client_id=CLIENT_ID)
    with pytest.raises(ProblemError, match="client_id"):
        shelf.write(client_id="short")
    with pytest.raises(ProblemError, match="level"):
        shelf.write(level="loud")
    assert len(shelf.messages()) == 1 and shelf.write([]) == []


def test_a_send_cut_short_is_finished_by_the_same_one() -> None:
    shelf = Shelf()
    shelf.sent(201)
    shelf.sent(201, who="noa", console=OTHER)
    chosen = shelf.choose()
    first = shelf.write([e for e in chosen if e.user == "lea"], client_id=CLIENT_ID)
    both = shelf.write(chosen, client_id=CLIENT_ID)
    assert both[0] == first[0] and len(both) == 2 and len(shelf.messages()) == len(shelf.messages("noa")) == 1


STOPS: dict[str, Callable[[Shelf], object]] = {
    "the use": lambda s: s.erase(f"/{CONSOLE}/{SHELF}/messages"),
    "the entry": lambda s: s.erase(f"/{CONSOLE}/{SHELF}"),
    "all": lambda s: s.erase(),
    "a new document without it": lambda s: s.sent(doc=document(uses=["view"], consent=SECOND)),
    "signing out": lambda s: s("lea", "DELETE", "/account/devices/current"),
    "the device revoked": lambda s: s.app.revoke_device(s.ids["lea"]),
    "the owner": lambda s: setattr(s.records, "settings", TelemetrySettings(uses=("view",))),
    "its age": lambda s: setattr(s, "at", s.at + timedelta(days=200)),
}


@pytest.mark.parametrize("how", STOPS)
def test_a_console_that_stops_is_chosen_no_more(how: str) -> None:
    """L-5.9-51: nor by a message prepared before; the message stays, without it."""
    shelf = Shelf()
    shelf.pair("lea", "lea-3", ALL)
    shelf.sent(201)
    prepared = shelf.choose()
    shelf.write()
    assert shelf.targets("lea-3") == [(CONSOLE, "lea")]
    STOPS[how](shelf)
    assert shelf.targets("lea-3") is None
    assert shelf.write(prepared) == [] and len(shelf.messages("lea-3")) == 1


def test_only_what_stopped_is_taken_out() -> None:
    """L-5.9-51"""
    shelf = Shelf()
    shelf.sent(201)
    shelf.sent(201, homebrew=NOTES)
    shelf.sent(201, who="lea-2", console=OTHER)
    shelf.sent(201, who="noa")  # the same id, for another account
    shelf.write()
    shelf.erase(f"/{CONSOLE}/{SHELF}/view")  # not the use
    shelf.erase(f"/{CONSOLE}/{SHELF}/messages")  # by one app: the other still lets it be chosen
    assert sorted(shelf.targets() or []) == [(OTHER, "lea-2"), (CONSOLE, "lea")]
    shelf.erase(f"/{CONSOLE}/{NOTES}")
    assert shelf.targets() == [(OTHER, "lea-2")] and shelf.targets("noa") == [(CONSOLE, "noa")]


def test_an_agreement_made_anew_is_another_choice() -> None:
    shelf = Shelf()
    shelf.sent(201)
    prepared = shelf.choose()
    shelf.write()
    shelf.erase()
    shelf.sent(201, doc=document(consent=SECOND))
    assert shelf.targets() is None and shelf.write(prepared) == []
    assert len(shelf.write()) == 1 and shelf.targets() == [(CONSOLE, "lea")]


def test_an_account_deleted_gets_nothing() -> None:
    shelf = Shelf()
    shelf.sent(201)
    prepared = shelf.choose()
    shelf.write()
    shelf.app.delete_account("lea")
    assert shelf.write(prepared) == [] and shelf.app.messages is not None and shelf.app.messages.targets() == {}


def test_no_target_without_telemetry(tmp_path: Path) -> None:
    """A server started again without its telemetry shares nothing any more."""
    shelf = Shelf()
    entry = StoredTelemetry("lea", CONSOLE, SHELF, "switch", FIRST, "2026-12-21T09:30:00Z", "Switch", "d_gone")
    with SqliteMessages(tmp_path / "messages.db") as store, SqliteTelemetry(tmp_path / "telemetry.db") as kept:
        given: dict[str, Any] = {"accounts": shelf.accounts, "messages": store}
        app = make_lantern(
            build_library(), telemetry=kept, telemetry_settings=TelemetrySettings(uses=("messages",)), **given
        )
        kept.save(replace(entry, uses=("messages",), device_id=shelf.ids["lea"]), {}, None)
        assert app.telemetry is not None
        app.telemetry.now = lambda: shelf.at
        (made,) = app.write_to_consoles("Hello", app.telemetry.entries(use="messages"))
        assert [t.device for t in store.targets("lea")[made.id]] == ["Switch"]
        without = make_lantern(build_library(), telemetry=None, telemetry_settings=None, **given)
        assert store.targets() == {made.id: []}
        with pytest.raises(ValueError, match="telemetry"):
            without.write_to_consoles("Hello", [entry])


def test_writing_while_consoles_stop() -> None:
    """No lock is waited for by two at once, and whoever stopped is in no message."""
    shelf = Shelf()
    failed: list[BaseException] = []

    def stop() -> None:
        try:
            for _ in range(60):
                shelf.sent(200 if shelf.records.entries("lea") else 201)
                shelf.erase(f"/{CONSOLE}/{SHELF}/view")
                shelf.records.stop("lea")
                shelf.sent(410)
                shelf.records.store.forget("lea")
        except BaseException as e:
            failed.append(e)

    def write() -> None:
        try:
            for _ in range(60):
                shelf.write()
                shelf.messages("lea-2")
        except BaseException as e:
            failed.append(e)

    threads = [threading.Thread(target=t, daemon=True) for t in (stop, write, write)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not any(t.is_alive() for t in threads) and failed == []
    assert shelf.app.messages is not None and not any(shelf.app.messages.targets().values())
