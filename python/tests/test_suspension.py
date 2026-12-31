# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT
"""Why an access is suspended and the messages it keeps (SPEC.md § 5.11), on the server toolkit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from lantern import schema
from lantern.server import MemoryMessages
from lantern.server.accounts import UNSET, MemoryAccounts, Suspension
from lantern.server.sqlite_accounts import SqliteAccounts
from test_account_messages import ALL, Shelf
from test_server_auth import code
from test_server_auth import doc as read

PAST, FUTURE = "2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z"


def shelf() -> Shelf:
    return Shelf(messages=MemoryMessages())


def freeze(s: Shelf, **suspension: Any) -> Any:
    return s("ada", "PATCH", "/admin/users/lea", {"schema": 1, "state": "frozen", "suspension": suspension})


def hello(s: Shelf, who: str = "lea") -> Any:
    return read(s(who, "GET", "/"))


def test_the_handshake_says_why_and_the_messages_stay_open() -> None:
    """L-5.11-1, L-5.11-7, L-5.11-8, L-5.11-9"""
    s = shelf()
    r = freeze(s, reason="Back on Monday.", language="en", until=FUTURE)
    assert r.status == 200, r.body
    assert read(r)["suspension"] == {
        "of": "account", "reason": "Back on Monday.", "language": "en", "until": FUTURE, "messages": True,
    }  # fmt: skip
    said = hello(s)
    assert schema.validate("handshake", said) == []
    assert said["account"]["state"] == "frozen"
    assert said["account"]["suspension"] == {
        "of": "account", "reason": "Back on Monday.", "language": "en", "until": FUTURE,
    }  # fmt: skip
    assert {f for f, v in said["features"].items() if v} == {"pairing", "signatures", "messages"}
    assert "message_size" in said["limits"]
    assert s("lea", "GET", "/messages").status == 200
    assert s.write(text="Why?").status == 201
    refused = s("lea", "GET", "/apps")
    assert refused.status == 403 and code(refused) == "account_frozen"
    assert (read(refused)["detail"], read(refused)["language"]) == ("Back on Monday.", "en")
    assert s("lea", "GET", "/account").status == 403


def test_no_reason_keeps_the_servers_own_words() -> None:
    s = shelf()
    assert freeze(s).status == 200
    assert hello(s)["account"]["suspension"] == {"of": "account"}
    assert read(s("lea", "GET", "/apps"))["detail"] == "This account may do nothing for now."


def test_the_operator_may_close_the_messages() -> None:
    """L-5.11-8"""
    s = shelf()
    assert freeze(s, messages=False).status == 200
    assert hello(s)["features"]["messages"] == 0
    assert "message_size" not in hello(s)["limits"]
    assert code(s("lea", "GET", "/messages")) == "account_frozen"


def test_a_frozen_administrator_reads_their_own_messages_alone() -> None:
    """L-5.11-9"""
    s = shelf()
    s.accounts.update_user("ada", scopes=("library", "admin", "messages"))
    s.pair("ada", "ada-phone", ("library", "admin", "messages"))
    s.accounts.update_user("ada", state="frozen")
    assert hello(s, "ada-phone")["features"]["admin"] == 0
    assert s("ada-phone", "GET", "/admin/messages").status == 403
    assert s("ada-phone", "GET", "/messages").status == 200


def test_the_buttons_left_to_a_suspended_account() -> None:
    """L-5.11-10"""
    s = shelf()
    title = {"platform": "switch", "title_id": "0100AB1200010000"}
    s.answer(
        "Look",
        user="lea",
        subject={"kind": "title", **title},
        actions=[
            {"kind": "answer", "choices": [{"id": "yes", "label": "Yes"}, {"id": "no", "label": "No"}]},
            {"kind": "get_title", **title},
        ],
    )
    before = read(s("lea", "GET", "/messages"))["items"][0]
    assert [a["kind"] for a in before["actions"]] == ["answer", "get_title"]
    assert "name" in before["subject"]
    freeze(s, reason="Later.")
    after = read(s("lea", "GET", "/messages"))["items"][0]
    assert [a["kind"] for a in after["actions"]] == ["answer"]
    assert "name" not in after["subject"]


def test_lifting_erases_the_reason() -> None:
    """L-5.11-13"""
    s = shelf()
    freeze(s, reason="Back on Monday.")
    lifted = s("ada", "PATCH", "/admin/users/lea", {"schema": 1, "state": "active"})
    assert "suspension" not in read(lifted)
    assert "suspension" not in hello(s)["account"]
    user = s.accounts.user("lea")
    assert user is not None and user.suspension is None


def test_a_suspension_ends_at_its_until() -> None:
    """L-5.11-4"""
    s = shelf()
    s.accounts.update_user("lea", state="frozen", suspension=Suspension(reason="Done.", until=PAST))
    assert hello(s)["account"]["state"] == "active"
    assert s("lea", "GET", "/apps").status == 200
    assert read(s("ada", "GET", "/admin/users"))["items"][1]["state"] == "active"


def test_a_suspended_device_says_it_is_the_device() -> None:
    """L-5.11-1, L-5.11-4"""
    s = shelf()
    device = s.ids["lea-console"]
    s.accounts.update_device(device, suspended=True, suspension=Suspension(reason="This console only."))
    assert hello(s)["account"]["suspension"] == {"of": "device", "reason": "This console only."}
    assert s("lea", "GET", "/messages").status == 200
    s.accounts.update_device(device, suspended=False)
    assert "suspension" not in hello(s)["account"]
    s.accounts.update_device(device, suspended=True, suspension=Suspension(until=PAST))
    assert hello(s)["account"]["state"] == "active"


def test_a_held_key_is_released_at_the_suspensions_end() -> None:
    """L-5.11-11"""
    s = shelf()
    for when, held in ((FUTURE, True), (PAST, False)):
        _, device = s.accounts.issue("noa", f"console-{when[:4]}", ("library",), key=when[:4].encode() * 8)
        device = s.accounts.update_device(device.id, suspended=True, suspension=Suspension(until=when))
        s.accounts.hold(device)
        s.accounts.revoke(device.id)
        assert s.accounts.key_suspended(when[:4].encode() * 8) is held


@pytest.mark.parametrize(
    "suspension",
    [
        {"reason": "x" * 513}, {"reason": "é" * 257}, {"reason": "a\tb"}, {"reason": " "}, {"until": PAST},
        {"language": "not a tag!"}, {"messages": "no"},
    ],
)  # fmt: skip
def test_what_an_administrator_may_not_write(suspension: dict[str, Any]) -> None:
    """L-5.11-3"""
    assert freeze(shelf(), **suspension).status == 400


def test_a_suspension_comes_with_frozen_alone() -> None:
    s = shelf()
    r = s("ada", "PATCH", "/admin/users/lea", {"schema": 1, "state": "active", "suspension": {}})
    assert r.status == 400


def test_the_file_keeps_the_suspension(tmp_path: Path) -> None:
    path = tmp_path / "accounts.sqlite3"
    kept = Suspension(reason="Plus tard.", language="fr", until=FUTURE, messages=False)
    with SqliteAccounts(path) as store:
        store.create_user("lea", ALL)
        store.update_user("lea", state="frozen", suspension=kept)
        _, device = store.issue("lea", "console", ALL, key=b"k" * 32)
        device = store.update_device(device.id, suspended=True, suspension=kept)
        store.hold(device)
        store.revoke(device.id)
    with SqliteAccounts(path) as store:
        user = store.user("lea")
        assert user is not None and user.suspension == kept
        assert store.key_suspended(b"k" * 32) is True
        assert store.holds()[0].until == FUTURE


def test_a_store_written_before_suspensions_still_serves() -> None:
    class Former(MemoryAccounts):
        def update_user(self, name, *, state=None, scopes=None, rating_cap=UNSET):  # type: ignore[no-untyped-def,override]
            return super().update_user(name, state=state, scopes=scopes, rating_cap=rating_cap)

    s = shelf()
    s.accounts.__class__ = Former
    assert freeze(s, reason="Back soon.").status == 400
    assert hello(s)["account"]["state"] == "active"
    assert freeze(s).status == 200
    assert hello(s)["account"]["state"] == "frozen"
