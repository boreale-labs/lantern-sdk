"""The contracts of the stores a server plugs into LanternApp, as checks a server runs against its own.

A server that keeps its accounts, their activity, messages, telemetry, pickups, requests, change log, sync data or file
hashes in its own database writes an `Accounts`, an `ActivityStore`, a `MessageStore`, a `TelemetryStore`, a
`PickupStore`, a `RequestStore`, a `ChangeLog`, a `SyncStore` or an `IndexStore` (SPEC.md § 5.5, § 5.7 to § 5.10, § 6.4,
§ 11, § 20, § 23). Each check here takes a fresh, empty store and fails with an AssertionError when the store does not
behave as the toolkit's own do, which it relies on (a SyncStore is made with `limit=3`, a ChangeLog with `keep=3`):

    @pytest.mark.parametrize("check", ACCOUNTS_CONTRACT)
    def test_my_accounts(check, tmp_path):
        check(MyAccounts(tmp_path))

or, without pytest, `run_contract(ACCOUNTS_CONTRACT, lambda: MyAccounts(...))`. The checks write only what they
create, with the names `lea` and `ada`, so they need an empty store.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import inspect
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

from lantern import sync as syncing
from lantern._base import JSONObject
from lantern.digest import sha256_hex
from lantern.models import AppBackup, AppEncryption, ClientApp, RatingCap, Save
from lantern.offline import Withdrawn
from lantern.server.accounts import AccountError, Accounts, Suspension, key_suspended, token_hash, typed_code
from lantern.server.activity import ACTIVITY_LIMIT, ActivityStore, StoredActivity
from lantern.server.app_backups import AppBackupStore
from lantern.server.file_index import Entry, IndexStore
from lantern.server.http import ProblemError
from lantern.server.library import ChangeLog
from lantern.server.messages import MessageStore, Recipient, StoredImage, StoredMessage, Subject, Target
from lantern.server.offline import OfflineStore, StoredCard, StoredPermit
from lantern.server.pickups import PickupRefusal, PickupStore, SentPickups, StoredConsole, StoredPickup
from lantern.server.saves import LineageSaveStore, UploadSession
from lantern.server.sync import SyncStore
from lantern.server.telemetry import StoredTelemetry, TelemetryHistory, TelemetryStore
from lantern.server.title_requests import RequestDecider, RequestStore, StoredRequest

S = TypeVar("S")


def run_contract(checks: Sequence[Callable[[S], None]], make: Callable[[], S]) -> None:
    """Every check of a contract, each on a store `make` gives anew."""
    for check in checks:
        check(make())


def _later(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _refused(status: int, call: Callable[[], object]) -> None:
    """`call` fails with AccountError `status`."""
    try:
        call()
    except AccountError as e:
        assert e.status == status, f"expected {status}, got {e.status}"
    else:
        raise AssertionError(f"expected AccountError {status}")


# Accounts.


def users(accounts: Accounts) -> None:
    created = accounts.create_user("lea", ["saves", "library"])
    assert created.scopes == ("library", "saves")  # in the handshake's order
    assert accounts.user("lea") == created and accounts.user("nobody") is None
    accounts.create_user("ada", ["library"])
    assert [u.name for u in accounts.users()] == ["ada", "lea"]
    _refused(409, lambda: accounts.create_user("lea", ["library"]))
    for bad in ("", "a b", "x" * 65, "é"):
        _refused(400, functools.partial(accounts.create_user, bad, ["library"]))


def updating_an_account_cuts_its_devices_back(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library", "saves", "cheats"])
    _, device = accounts.issue("lea", "console", ["library", "saves", "cheats"])
    frozen = accounts.update_user("lea", state="frozen")
    assert frozen.state == "frozen" and frozen.scopes == ("library", "saves", "cheats")
    assert accounts.user("lea") == frozen
    accounts.update_user("lea", scopes=["library"])
    assert accounts.devices("lea")[0].scopes == ("library",) and accounts.devices("lea")[0].id == device.id
    _refused(404, lambda: accounts.update_user("nobody", state="frozen"))


def an_account_has_a_rating_cap(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    fresh = accounts.user("lea")
    assert fresh is not None and fresh.rating_cap is None
    capped = accounts.update_user("lea", rating_cap=RatingCap(age=7, unrated="hide"))
    assert capped.rating_cap is not None and capped.rating_cap.age == 7 and capped.rating_cap.unrated == "hide"
    kept = accounts.update_user("lea", state="frozen")  # not named: left as it is
    assert kept.rating_cap == capped.rating_cap and kept.state == "frozen"
    stored = accounts.user("lea")
    assert stored is not None and stored.rating_cap == capped.rating_cap
    cleared = accounts.update_user("lea", rating_cap=None)
    assert cleared.rating_cap is None and cleared.state == "frozen"
    assert accounts.create_user("ada", ["library"]).rating_cap is None
    _refused(404, lambda: accounts.update_user("nobody", rating_cap=RatingCap(age=7)))


def changing_a_device(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library", "saves", "cheats"])
    accounts.create_user("ada", ["library"])
    token, device = accounts.issue("lea", "console", ["library", "saves"], key=b"k" * 32, rating_cap=RatingCap(age=12))
    _, other = accounts.issue("ada", "other", ["library"])
    assert device.suspended is False
    renamed = accounts.update_device(device.id, device="Salon")
    assert renamed.device == "Salon" and renamed.scopes == ("library", "saves") and renamed.suspended is False
    held = accounts.update_device(device.id, suspended=True)
    assert held.suspended is True and held.device == "Salon"
    found = accounts.device_of(token)  # still paired: the token, its key and its id are the same
    assert found is not None and found.suspended is True and found.id == device.id and found.key == b"k" * 32
    assert found.rating_cap is not None and found.rating_cap.age == 12
    cut = accounts.update_device(device.id, scopes=["library", "cheats"])  # only what it has, never more
    assert cut.scopes == ("library",)
    recapped = accounts.update_device(device.id, rating_cap=RatingCap(age=7))
    assert recapped.rating_cap is not None and recapped.rating_cap.age == 7
    assert accounts.update_device(device.id, rating_cap=None).rating_cap is None
    lifted = accounts.update_device(device.id, suspended=False)
    assert lifted.suspended is False and lifted.scopes == ("library",) and lifted.device == "Salon"
    assert [d.device for d in accounts.devices("ada")] == ["other"] and accounts.devices("ada")[0].id == other.id
    _refused(404, lambda: accounts.update_device("d_0000000000000000", device="x"))
    assert accounts.revoke(device.id) is True
    _refused(404, lambda: accounts.update_device(device.id, suspended=True))


def deleting_an_account_takes_its_devices_and_invitations(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    accounts.create_user("ada", ["library"])
    token, _ = accounts.issue("lea", "console", ["library"])
    accounts.issue("ada", "other", ["library"])
    mine = accounts.create_invitation("lea", ["library"], _later(3600), 2)
    accounts.create_invitation("ada", ["library"], _later(3600), 2)
    accounts.delete_user("lea")
    assert accounts.user("lea") is None and accounts.device_of(token) is None
    assert [d.user for d in accounts.devices()] == ["ada"]
    assert accounts.redeem(mine.code) is None and [i.user for i in accounts.invitations()] == ["ada"]
    _refused(404, lambda: accounts.delete_user("lea"))


def a_suspension_is_kept(accounts: Accounts) -> None:
    """For a store that keeps why an access is suspended (SPEC.md § 5.11); one without it is left alone."""
    if "suspension" not in inspect.signature(accounts.update_user).parameters:
        return
    why = Suspension("Back soon.", "en", "2999-01-01T00:00:00Z", messages=False)
    accounts.create_user("lea", ["library"])
    _, device = accounts.issue("lea", "console", ["library"])
    assert accounts.update_user("lea", state="frozen", suspension=why).suspension == why
    user = accounts.user("lea")
    assert user is not None and user.suspension == why
    assert accounts.update_user("lea", scopes=["library"]).suspension == why  # not named: left as it is
    assert accounts.update_user("lea", state="active").suspension is None  # its reason erased (L-5.11-13)
    assert accounts.update_device(device.id, suspended=True, suspension=why).suspension == why
    assert accounts.update_device(device.id, device="Salon").suspension == why
    assert accounts.update_device(device.id, suspended=False).suspension is None


def a_suspended_key_is_held_until_released(accounts: Accounts) -> None:
    """For a store that keeps holds (SPEC.md § 5.11, L-5.11-11); a store without them is left alone."""
    if not hasattr(accounts, "hold"):
        return
    keeper: Any = accounts  # the holds are not of the Accounts protocol: a store may leave them out
    accounts.create_user("lea", ["library"])
    _, device = accounts.issue("lea", "console", ["library"], key=b"h" * 32)
    assert key_suspended(accounts, b"h" * 32) is False
    device = accounts.update_device(device.id, suspended=True)
    assert key_suspended(accounts, b"h" * 32) is True and key_suspended(accounts, b"x" * 32) is False
    keeper.hold(device)
    assert accounts.revoke(device.id) is True
    assert key_suspended(accounts, b"h" * 32) is True
    assert [(h.id, h.user, h.device, h.key) for h in keeper.holds()] == [(device.id, "lea", "console", b"h" * 32)]
    assert keeper.release_hold(device.id) is True and keeper.release_hold(device.id) is False
    assert key_suspended(accounts, b"h" * 32) is False and keeper.holds() == []
    keeper.hold(device)
    accounts.delete_user("lea")  # its holds go with it
    assert keeper.holds() == [] and key_suspended(accounts, b"h" * 32) is False


def tokens(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library", "saves"])
    cap = RatingCap(age=12)
    token, device = accounts.issue("lea", "console", ["saves", "library"], key=b"k" * 32, rating_cap=cap)
    assert device.token_hash == token_hash(token) and device.id.startswith("d_") and device.bound
    found = accounts.device_of(token)
    assert found is not None and found.scopes == ("library", "saves") and found.key == b"k" * 32
    assert found.rating_cap is not None and found.rating_cap.age == 12
    assert accounts.device_of(token + "x") is None
    assert accounts.revoke(device.id) is True and accounts.revoke(device.id) is False
    assert accounts.device_of(token) is None


def a_token_expires(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    live, _ = accounts.issue("lea", "console", ["library"], lifetime=3600)
    dead, record = accounts.issue("lea", "old", ["library"], lifetime=-3600)
    assert accounts.device_of(live) is not None and accounts.device_of(dead) is None
    assert record.id not in [d.id for d in accounts.devices()]


def invitations(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    cap = RatingCap(age=7)
    inv = accounts.create_invitation("lea", ["library"], _later(3600), 2, rating_cap=cap, note="for Sam")
    assert len(inv.code.replace("-", "")) == 16 and inv.note == "for Sam"
    assert [i.id for i in accounts.invitations()] == [inv.id]
    first = accounts.redeem(" " + inv.code.lower().replace("-", " ") + " ")  # as a person typed it
    assert first is not None and first.used == 1 and first.rating_cap is not None and first.rating_cap.age == 7
    second = accounts.redeem(inv.code)
    assert second is not None and second.used == 2
    assert accounts.redeem(inv.code) is None  # two devices, used up
    assert accounts.invitations() == []
    assert accounts.redeem("AAAA-BBBB-CCCC-DDDD") is None


def an_expired_invitation_is_not_redeemed(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    inv = accounts.create_invitation("lea", ["library"], _later(-1), 1)
    assert accounts.redeem(inv.code) is None and accounts.invitations() == []


def revoking_an_invitation(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    inv = accounts.create_invitation("lea", ["library"], _later(3600), 1)
    assert accounts.revoke_invitation(inv.id) is True and accounts.revoke_invitation(inv.id) is False
    assert accounts.redeem(inv.code) is None


def codes_are_distinct(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    codes = {typed_code(accounts.create_invitation("lea", ["library"], _later(3600), 1).code) for _ in range(50)}
    assert len(codes) == 50


def a_device_says_its_app_and_when_it_came(accounts: Accounts) -> None:
    accounts.create_user("lea", ["library"])
    app = ClientApp(name="Paper Shelf", version="2.1.0")
    token, device = accounts.issue("lea", "console", ["library"], app=app)
    _, plain = accounts.issue("lea", "phone", ["library"])
    assert device.app == app and plain.app is None and device.last_used is None
    found = accounts.device_of(token)
    assert found is not None and found.app == app
    newer = ClientApp(name="Paper Shelf", version="2.2.0")
    changed = accounts.update_device(device.id, app=newer)
    assert changed.app == newer and changed.device == "console"
    assert accounts.update_device(device.id, device="Salon").app == newer  # not named: left as it is
    accounts.used(device.id, "2026-12-22T09:41:00Z")
    accounts.used("d_0000000000000000", "2026-12-22T09:41:00Z")  # revoked meanwhile: nothing to say
    came = {d.id: d.last_used for d in accounts.devices("lea")}
    assert came == {device.id: "2026-12-22T09:41:00Z", plain.id: None}


ACCOUNTS_CONTRACT: tuple[Callable[[Accounts], None], ...] = (
    users,
    updating_an_account_cuts_its_devices_back,
    an_account_has_a_rating_cap,
    changing_a_device,
    deleting_an_account_takes_its_devices_and_invitations,
    tokens,
    a_token_expires,
    invitations,
    an_expired_invitation_is_not_redeemed,
    revoking_an_invitation,
    codes_are_distinct,
    a_device_says_its_app_and_when_it_came,
    a_suspended_key_is_held_until_released,
    a_suspension_is_kept,
)


# Requests.


def _request(rid: str, user: str, title: str = "0100000000010000") -> StoredRequest:
    return StoredRequest(id=rid, user=user, platform="switch", title_id=title, status="open", created=_later(0))


def requests_are_kept_per_account(store: RequestStore) -> None:
    store.add(_request("r_1", "lea"))
    store.add(_request("r_2", "ada", "0100000000020000"))
    assert [r.id for r in store.requests("lea")] == ["r_1"]
    assert sorted(r.id for r in store.requests()) == ["r_1", "r_2"]
    assert store.requests("nobody") == []


def a_request_changes_status(store: RequestStore) -> None:
    store.add(_request("r_1", "lea"))
    done = store.set_status("r_1", "declined", reason="not for sale", updated="2026-11-07T10:00:00Z")
    assert done is not None and done.status == "declined" and done.reason == "not for sale"
    assert done.updated == "2026-11-07T10:00:00Z" and done.user == "lea" and done.title_id == "0100000000010000"
    assert store.requests("lea")[0].status == "declined"
    assert store.set_status("r_missing", "done") is None


def many_requests_are_decided_at_once(store: RequestStore) -> None:
    """For a store that is a RequestDecider; one that is not has nothing to show here."""
    if not isinstance(store, RequestDecider):
        return
    for rid, user in (("r_1", "lea"), ("r_2", "ada"), ("r_3", "lea")):
        store.add(_request(rid, user, f"01000000000{rid[-1]}0000"))
    store.set_status("r_2", "declined", reason="not for sale", updated="2026-11-07T10:00:00Z")
    asked = ["r_3", "r_missing", "r_2", "r_1", "r_3"]
    decided, final = store.decide(asked, "done", updated="2026-11-08T10:00:00Z")
    assert [(r.id, r.status, r.updated) for r in decided] == [
        ("r_3", "done", "2026-11-08T10:00:00Z"),
        ("r_1", "done", "2026-11-08T10:00:00Z"),
    ]
    assert [(r.id, r.status, r.reason) for r in final] == [("r_2", "declined", "not for sale")]
    kept = {r.id: r for r in store.requests()}
    assert kept == {r.id: r for r in (*decided, *final)}
    decided, final = store.decide(asked, "declined", reason="too late", updated="2026-11-09T10:00:00Z")
    assert decided == [] and [r.id for r in final] == ["r_3", "r_2", "r_1"]
    assert {r.id: r for r in store.requests()} == kept
    assert store.decide([], "done") == ([], [])


def a_request_is_removed_by_its_owner_only(store: RequestStore) -> None:
    store.add(_request("r_1", "lea"))
    assert store.remove("ada", "r_1") is None and len(store.requests()) == 1
    removed = store.remove("lea", "r_1")
    assert removed is not None and removed.id == "r_1" and store.requests() == []
    assert store.remove("lea", "r_1") is None


def forgetting_an_account(store: RequestStore) -> None:
    store.add(_request("r_1", "lea"))
    store.add(_request("r_2", "lea", "0100000000020000"))
    store.add(_request("r_3", "ada", "0100000000030000"))
    store.forget("lea")
    assert [r.id for r in store.requests()] == ["r_3"]
    store.forget("lea")  # nothing left: no error


REQUESTS_CONTRACT: tuple[Callable[[RequestStore], None], ...] = (
    requests_are_kept_per_account,
    a_request_changes_status,
    many_requests_are_decided_at_once,
    a_request_is_removed_by_its_owner_only,
    forgetting_an_account,
)

# Change log (made with keep=3).


def a_log_records_and_answers(log: ChangeLog) -> None:
    log.record("added", "a1", "switch")
    log.record("title", "switch/0100", "switch")
    log.record("added", "a2", "ps5")
    assert log.seq == 3 and log.floor == 0
    assert log.since(0, ("added",), None) == [("added", "a1"), ("added", "a2")]
    assert log.since(0, ("added", "title"), "switch") == [("added", "a1"), ("title", "switch/0100")]
    assert log.since(1, ("added",), None) == [("added", "a2")]


def a_log_forgets_the_oldest(log: ChangeLog) -> None:
    for n in range(5):
        log.record("added", f"a{n}", "switch")
    assert log.seq == 5 and log.floor == 2
    assert [k for _, k in log.since(0, ("added",), None)] == ["a2", "a3", "a4"]


CHANGELOG_CONTRACT: tuple[Callable[[ChangeLog], None], ...] = (a_log_records_and_answers, a_log_forgets_the_oldest)


# Sync (made with limit=3).

_NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)


def _item(key: str, value: object = 1, when: str = "2026-11-07T11:00:00.000Z", deleted: bool = False) -> syncing.Item:
    return syncing.Item(key, when, None if deleted else value, deleted)  # type: ignore[arg-type]


def _merge(
    store: SyncStore, items: list[syncing.Item], generation: str | None = None
) -> tuple[str, int, list[syncing.Item]]:
    generation = generation or store.overview("mira")[0]
    return store.merge("mira", "wishes", generation, items, if_match=None, now=_NOW, skew=300)


def _problem(status: int, call: Callable[[], object]) -> None:
    try:
        call()
    except ProblemError as e:
        assert e.status == status, f"expected {status}, got {e.status}"
    else:
        raise AssertionError(f"expected ProblemError {status}")


def sync_merges_and_reads(store: SyncStore) -> None:
    generation, rev, kept = _merge(store, [_item("a"), _item("b", {"x": [1, 2]})])
    assert rev == 2 and [i.rev for i in kept] == [1, 2]
    got = store.read("mira", "wishes", None)
    assert got[0] == generation and got[1] == 2
    assert [(i.key, i.value) for i in got[2]] == [("a", 1), ("b", {"x": [1, 2]})]
    assert [i.key for i in store.read("mira", "wishes", 1)[2]] == ["b"]


def sync_last_writer_wins(store: SyncStore) -> None:
    _merge(store, [_item("a", 1, "2026-11-07T11:00:00.000Z")])
    _, rev, kept = _merge(store, [_item("a", 0, "2026-11-07T10:00:00.000Z")])
    assert rev == 1 and kept[0].value == 1
    _, rev, kept = _merge(store, [_item("a", 2, "2026-11-07T11:30:00.000Z")])
    assert rev == 2 and kept[0].value == 2


def sync_keeps_deletions_for_a_reader_since(store: SyncStore) -> None:
    _merge(store, [_item("a"), _item("b")])
    _merge(store, [_item("a", deleted=True, when="2026-11-07T11:30:00.000Z")])
    assert [i.key for i in store.read("mira", "wishes", None)[2]] == ["b"]
    since = store.read("mira", "wishes", 2)[2]
    assert [(i.key, i.deleted) for i in since] == [("a", True)]
    assert store.overview("mira")[1]["wishes"] == (3, 1)


def sync_refuses_a_revision_never_given(store: SyncStore) -> None:
    _merge(store, [_item("a")])
    _problem(400, lambda: store.read("mira", "wishes", 9))


def sync_conflicts(store: SyncStore) -> None:
    generation, _, _ = _merge(store, [_item("a")])
    _problem(409, lambda: _merge(store, [_item("b")], generation="g_other"))
    _problem(
        412,
        lambda: store.merge("mira", "wishes", generation, [_item("b")], if_match='"nope"', now=_NOW, skew=300),
    )
    store.merge("mira", "wishes", generation, [_item("b")], if_match=f'"{generation}-1"', now=_NOW, skew=300)


def sync_limit(store: SyncStore) -> None:
    _merge(store, [_item("a"), _item("b"), _item("c")])
    _problem(413, lambda: _merge(store, [_item("d")]))
    _merge(store, [_item("a", 5, "2026-11-07T11:30:00.000Z")])


def sync_erase_changes_the_generation(store: SyncStore) -> None:
    generation, _, _ = _merge(store, [_item("a")])
    fresh = store.erase("mira", "wishes")
    assert fresh != generation and store.read("mira", "wishes", None)[2] == []
    _merge(store, [_item("a")], generation=fresh)
    again = store.erase("mira")
    assert again != fresh and store.overview("mira")[0] == again


def sync_forget(store: SyncStore) -> None:
    generation, _, _ = _merge(store, [_item("a")])
    store.forget("mira")
    fresh, overview = store.overview("mira")
    assert fresh != generation and overview["wishes"] == (0, 0)


SYNC_CONTRACT: tuple[Callable[[SyncStore], None], ...] = (
    sync_merges_and_reads,
    sync_last_writer_wins,
    sync_keeps_deletions_for_a_reader_since,
    sync_refuses_a_revision_never_given,
    sync_conflicts,
    sync_limit,
    sync_erase_changes_the_generation,
    sync_forget,
)


# File hashes.


def the_index_adds_changes_and_removes(index: IndexStore) -> None:
    assert index.sync("s", [Entry("a", 1, 10), Entry("b", 2, 10)]).added == 2
    [first] = index.pending(1)
    index.set_hash(first, "h")
    result = index.sync("s", [Entry("a", 1, 10), Entry("b", 3, 11), Entry("c", 1, 1)])
    assert (result.added, result.changed, result.removed) == (1, 1, 0)
    result = index.sync("s", [Entry("c", 1, 1)])
    assert result.removed == 2 and [r.path for r in index.rows()] == ["c"]


def the_queue_is_priority_then_smallest(index: IndexStore) -> None:
    index.sync(
        "s", [Entry("dlc", 1, 1, 2), Entry("big-base", 9, 1, 0), Entry("small-base", 2, 1, 0), Entry("up", 5, 1, 1)]
    )
    assert [r.path for r in index.pending()] == ["small-base", "big-base", "up", "dlc"]
    assert [r.path for r in index.pending(2)] == ["small-base", "big-base"]
    assert index.pending(10, ["other"]) == []


def a_hash_is_recorded_only_under_its_validators(index: IndexStore) -> None:
    index.sync("s", [Entry("a", 1, 10)])
    [row] = index.pending()
    index.sync("s", [Entry("a", 1, 11)])  # changed meanwhile
    assert index.set_hash(row, "h") is False
    assert index.hashed() == [] and index.counts() == {"hashed": 0, "pending": 1}
    [row] = index.pending()
    assert index.set_hash(row, "h") is True
    assert [r.sha256 for r in index.hashed("s")] == ["h"] and index.pending_bytes() == 0


def rehashing_queues_files_first(index: IndexStore) -> None:
    index.sync("s", [Entry("a", 1, 1), Entry("b", 2, 1)])
    for row in index.pending():
        index.set_hash(row, "h")
    assert index.rehash_files([("s", "b"), ("s", "missing")]) == 1
    assert [r.path for r in index.pending()] == ["b"] and index.counts() == {"hashed": 1, "pending": 1}


INDEX_CONTRACT: tuple[Callable[[IndexStore], None], ...] = (
    the_index_adds_changes_and_removes,
    the_queue_is_priority_then_smallest,
    a_hash_is_recorded_only_under_its_validators,
    rehashing_queues_files_first,
)

# Activity (SPEC.md § 5.8).


def _deed(n: int, user: str = "lea", at: str = "2026-12-22T09:00:00Z", **more: str) -> StoredActivity:
    made = StoredActivity(
        id=f"a_{n:016d}", user=user, kind="save", time=at, device="console", device_id="d_1", platform="switch"
    )
    return dataclasses.replace(made, **more)  # type: ignore[arg-type]


def activity_is_kept_per_account(store: ActivityStore) -> None:
    long_ago = "2026-01-01T00:00:00Z"
    first = _deed(1, title_id="0100ABCD00010000", name="Frostline Tales")
    assert store.add(first, long_ago) is True
    assert store.add(_deed(2, kind="signed_in"), long_ago) is True
    assert store.add(_deed(3, "ada", homebrew="org.example.paperlamp"), long_ago) is True
    found = store.activity("lea", long_ago)
    assert [i.id for i in found] == ["a_0000000000000002", "a_0000000000000001"]  # the newest first
    assert found[0].seq > found[1].seq and found[1].to_json() == first.to_json()
    store.forget("lea")
    assert list(store.activity("lea", long_ago)) == [] and len(store.activity("ada", long_ago)) == 1


def a_download_is_kept_once_a_day(store: ActivityStore) -> None:
    """L-5.8-11"""
    get = {"kind": "download", "title_id": "0100ABCD00010000"}
    assert store.add(_deed(1, **get), "2026-12-21T09:00:00Z") is True
    assert store.add(_deed(2, **get), "2026-12-21T09:00:00Z") is False
    assert store.add(_deed(3, **{**get, "device_id": "d_2"}), "2026-12-21T09:00:00Z") is True
    assert store.add(_deed(4, **{**get, "title_id": "0100ABCD00020000"}), "2026-12-21T09:00:00Z") is True
    assert store.add(_deed(5, "ada", **get), "2026-12-21T09:00:00Z") is True
    assert store.add(_deed(6, **{**get, "kind": "save"}), "2026-12-21T09:00:00Z") is True
    assert store.add(_deed(7, at="2026-12-23T10:00:00Z", **get), "2026-12-22T10:00:00Z") is True


def activity_is_erased_in_time(store: ActivityStore) -> None:
    """L-5.8-12"""
    store.add(_deed(1, at="2026-12-20T09:00:00Z"), "")
    store.add(_deed(2, at="2026-12-22T09:00:00Z"), "")
    assert [i.time for i in store.activity("lea", "2026-12-20T09:00:00Z")] == ["2026-12-22T09:00:00Z"]
    assert len(store.activity("lea", "")) == 2
    store.purge("2026-12-20T09:00:00Z")
    assert [i.time for i in store.activity("lea", "")] == ["2026-12-22T09:00:00Z"]


def activity_is_bounded(store: ActivityStore) -> None:
    store.add(_deed(0, "ada"), "")
    for n in range(1, ACTIVITY_LIMIT + 3):
        store.add(_deed(n), "")
    found = store.activity("lea", "")
    assert len(found) == ACTIVITY_LIMIT and found[-1].id == "a_0000000000000003"
    assert len(store.activity("ada", "")) == 1


ACTIVITY_CONTRACT: tuple[Callable[[ActivityStore], None], ...] = (
    activity_is_kept_per_account,
    a_download_is_kept_once_a_day,
    activity_is_erased_in_time,
    activity_is_bounded,
)


# Messages (SPEC.md § 5.9).


def _letter(n: int, user: str | None = "lea", sender: str = "account", **more: object) -> StoredMessage:
    made = StoredMessage(
        id=f"m_{n:016d}",
        sender=sender,
        by=user or "ada" if sender == "account" else "ada",
        user=user,
        client_id=f"client-{n:016d}",
        created="2026-12-22T09:00:00Z",
        body=f"Message {n}\nof two lines",
    )
    return dataclasses.replace(made, **more)  # type: ignore[arg-type]


def _ids(found: Sequence[StoredMessage]) -> list[int]:
    return [int(m.id[2:]) for m in found]


def a_message_is_kept_whole_and_once(store: MessageStore) -> None:
    """L-5.9-7, L-5.9-9"""
    full = _letter(
        1,
        sender="server",
        language="fr",
        reply_to="m_0",
        subject=Subject("title", "switch", "0100ABCD00010000"),
        level="important",
        expires="2027-01-01T00:00:00Z",
        author="Ada",
        device="console",
        display="banner",
        rich=[{"kind": "paragraph", "runs": [{"text": "Message 1\nof two lines", "bold": True}]}],
        actions=[{"kind": "link", "url": "https://games.example.org/", "label": "Été"}],
    )
    kept = store.add(full)
    assert kept == dataclasses.replace(full, seq=kept.seq) and kept.seq > 0
    assert store.add(dataclasses.replace(full, id="m_other", body="else")) == kept
    assert store.find("server", "ada", full.client_id) == kept
    assert store.find("account", "ada", full.client_id) is None and store.find("server", "lea", full.client_id) is None
    assert store.add(_letter(2)).seq > kept.seq
    assert _ids(store.view("lea")) == [1, 2] and list(store.view("ada")) == []


def an_announcement_reaches_the_accounts_there_are(store: MessageStore) -> None:
    """L-5.9-17"""
    store.add(_letter(1, None, "server"), ["lea", "ada"])
    store.add(_letter(2))
    assert _ids(store.view("lea")) == [1, 2] and _ids(store.view("ada")) == [1] and list(store.view("bob")) == []
    assert _ids(store.every()) == [1, 2] and _ids(store.every("lea")) == [2]


def removing_and_reading_are_the_accounts_own(store: MessageStore) -> None:
    """L-5.9-14, L-5.9-15"""
    everyone = store.add(_letter(1, None, "server"), ["lea", "ada"])
    mine = store.add(_letter(2))
    assert store.read_up_to("lea") == 0
    assert store.mark_read("lea", mine.seq) is True and store.mark_read("lea", everyone.seq) is False
    assert store.read_up_to("lea") == mine.seq and store.read_up_to("ada") == 0
    store.hide("lea", everyone.id)
    store.hide("ada", mine.id)  # not its own: nothing
    assert _ids(store.view("lea")) == [2] and _ids(store.view("ada")) == [1]
    store.hide("lea", mine.id)
    assert list(store.view("lea")) == [] and _ids(store.every()) == [1, 2]


def messages_are_erased_in_number_and_in_time(store: MessageStore) -> None:
    """L-5.9-19"""
    for n in range(1, 5):
        store.add(_letter(n))
        store.add(_letter(10 + n, None, "server"), ["lea"])
    store.trim("lea", 2)
    assert _ids(store.every()) == [11, 12, 3, 13, 4, 14]
    store.trim(None, 1)
    assert _ids(store.every()) == [3, 4, 14]
    store.add(_letter(5, created="2026-12-23T09:00:00Z", expires="2026-12-24T00:00:00Z"))
    store.purge("2026-12-22T09:00:00Z", "2026-12-23T23:59:59Z")
    assert _ids(store.every()) == [5]
    store.purge("2026-12-22T09:00:00Z", "2026-12-24T00:00:00Z")
    assert list(store.every()) == []
    assert store.find("account", "lea", _letter(5).client_id) is None


def an_account_deleted_leaves_no_message(store: MessageStore) -> None:
    store.add(_letter(1))
    last = store.add(_letter(2, None, "server"), ["lea", "ada"])
    store.mark_read("lea", last.seq)
    store.share_views("lea", True)
    store.saw("lea", [last.id], MINUTES[0])
    store.answer("lea", last.id, "yes", MINUTES[0])
    store.hide("lea", last.id)
    store.forget("lea")
    assert list(store.view("lea")) == [] and store.read_up_to("lea") == 0
    assert not store.shares_views("lea") and dict(store.answers("lea")) == {}
    assert list(store.recipients(last.id)) == [Recipient("ada")]
    assert _ids(store.view("ada")) == [2] and _ids(store.every()) == [2]


DAYS = ("2026-12-22T09:00:00Z", "2026-12-23T09:00:00Z", "2026-12-24T09:00:00Z")
MINUTES = ("2026-12-22T18:42:00Z", "2026-12-22T18:43:00Z")


def an_answer_is_the_accounts_last(store: MessageStore) -> None:
    """L-5.9-46"""
    said = store.add(_letter(1, None, "server"), ["lea", "ada"])
    asked = store.add(_letter(2, sender="server", created=DAYS[1]))
    assert dict(store.answers("lea")) == {}
    assert store.answer("lea", said.id, "yes", MINUTES[0]) is True
    assert store.answer("lea", said.id, "yes", MINUTES[1]) is False  # and its time stays
    assert store.answer("ada", said.id, "no", MINUTES[0]) is True and store.answer("lea", asked.id, "a", MINUTES[0])
    assert list(store.recipients(said.id)) == [
        Recipient("ada", choice="no", answered=MINUTES[0]),
        Recipient("lea", choice="yes", answered=MINUTES[0]),
    ]
    assert store.answer("lea", said.id, "no", MINUTES[1]) is True
    assert dict(store.answers("lea")) == {said.id: "no", asked.id: "a"} and dict(store.answers("ada")) == {
        said.id: "no"
    }
    assert store.answer("lea", "m_none", "yes", MINUTES[0]) is False
    store.purge(DAYS[0], DAYS[0])
    assert dict(store.answers("lea")) == {asked.id: "a"} and list(store.recipients(said.id)) == []


def what_was_seen_is_kept_for_who_agreed(store: MessageStore) -> None:
    """L-5.9-53, L-5.9-57, L-5.9-58"""
    said = store.add(_letter(1, None, "server"), ["lea", "ada"])
    store.saw("lea", [said.id], MINUTES[0])
    assert store.shares_views("lea") is False
    store.share_views("lea", True)
    store.share_views("lea", True)
    assert store.shares_views("lea") is True and store.shares_views("ada") is False
    assert list(store.recipients(said.id)) == [Recipient("ada"), Recipient("lea", views=True)]
    store.saw("lea", [said.id, "m_none"], MINUTES[0])
    store.saw("lea", {said.id}, MINUTES[1])  # the first time alone
    assert store.recipients(said.id)[1] == Recipient("lea", views=True, seen=MINUTES[0])
    store.share_views("lea", False)
    store.share_views("lea", True)
    assert store.recipients(said.id)[1] == Recipient("lea", views=True)
    store.saw("lea", [said.id], MINUTES[1])
    store.share_views("ada", True)
    store.stop_views()
    assert not store.shares_views("lea") and not store.shares_views("ada")
    store.share_views("lea", True)
    assert store.recipients(said.id)[1] == Recipient("lea", views=True)


def whom_a_message_was_written_to(store: MessageStore) -> None:
    """L-5.9-59: who removed it is listed as any other."""
    said = store.add(_letter(1, None, "server"), ["lea", "ada"])
    mine = store.add(_letter(2, sender="server"))
    store.answer("lea", said.id, "yes", MINUTES[0])
    store.hide("lea", said.id)
    store.hide("lea", mine.id)
    store.hide("bob", said.id)  # it never had it
    assert [r.user for r in store.recipients(said.id)] == ["ada", "lea"]
    assert store.recipients(said.id)[1].choice == "yes"
    assert [r.user for r in store.recipients(mine.id)] == ["lea"] and list(store.recipients("m_none")) == []


def an_image_goes_with_its_last_message(store: MessageStore) -> None:
    """L-5.9-36"""
    day, later, last = DAYS
    data = b"\x89PNG" + bytes(200)
    images = [StoredImage(sha256_hex(data + bytes([n])), "image/png", 128, 72, len(data) + 1) for n in range(3)]
    for n, image in enumerate(images[:2]):
        store.keep_image(image, data + bytes([n]), day)
    first, second, unknown = images
    assert store.image(first.sha256) == first and store.image_data(first.sha256) == data + b"\0"
    assert store.image(unknown.sha256) is None and store.image_data(unknown.sha256) is None
    try:
        store.add(_letter(9, sender="server", image=unknown.sha256))
    except LookupError:
        pass
    else:
        raise AssertionError("expected LookupError")
    assert list(store.every()) == []
    kept = store.add(_letter(1, sender="server", image=first.sha256))
    assert kept.image == first.sha256 and list(store.view("lea")) == [kept]
    store.add(_letter(2, None, "server", image=first.sha256, created=later), ["ada"])
    store.sweep_images(day)
    assert store.image(first.sha256) and store.image(second.sha256)  # it came at `day`, not before
    store.keep_image(second, data + b"\1", later)  # it comes again: a day more
    store.purge(day, day)
    store.sweep_images(later)
    assert store.image(first.sha256) and store.image(second.sha256)  # an announcement holds the first
    store.purge(later, day)
    store.sweep_images(day)
    assert store.image(first.sha256) is None and store.image(second.sha256)
    store.sweep_images(last)
    assert store.image(second.sha256) is None and store.image_data(second.sha256) is None


def the_consoles_a_message_was_chosen_for(store: MessageStore) -> None:
    """L-5.9-48, L-5.9-51"""
    shelf, notes = (
        Target("console-1", "org.example.shelf", "Switch"),
        Target("console-1", "org.example.notes", "Switch"),
    )
    other = Target("console-2", "org.example.shelf", "Deck")
    first = store.add(_letter(1, sender="server"), targets=[shelf, notes, other])
    hers = store.add(_letter(2, "ada", "server"), targets=[shelf])
    store.add(_letter(3, sender="server"))
    assert {i: [*t] for i, t in store.targets("lea").items()} == {first.id: [shelf, notes, other]}
    assert set(store.targets()) == {first.id, hers.id}
    store.untarget("lea", shelf.console, shelf.homebrew)
    assert {i: [*t] for i, t in store.targets().items()} == {first.id: [notes, other], hers.id: [shelf]}
    store.untarget()
    assert {i: [*t] for i, t in store.targets().items()} == {first.id: [], hers.id: []}
    store.forget("ada")
    assert set(store.targets()) == {first.id}


MESSAGES_CONTRACT: tuple[Callable[[MessageStore], None], ...] = (
    a_message_is_kept_whole_and_once,
    an_announcement_reaches_the_accounts_there_are,
    removing_and_reading_are_the_accounts_own,
    messages_are_erased_in_number_and_in_time,
    an_account_deleted_leaves_no_message,
    an_answer_is_the_accounts_last,
    what_was_seen_is_kept_for_who_agreed,
    whom_a_message_was_written_to,
    an_image_goes_with_its_last_message,
    the_consoles_a_message_was_chosen_for,
)


# An app's own backups (SPEC.md § 9.5).


def _backup(n: int, homebrew: str = "org.example.frostline") -> tuple[AppBackup, bytes]:
    data = b"LTNAPP01" + bytes([n]) * 120
    return AppBackup(
        platform="switch",
        homebrew=homebrew,
        backup_id=f"b_{n}",
        created="2026-12-22T09:00:00Z",
        size=len(data),
        sha256=sha256_hex(data),
        device="Living room Switch",
        device_id="d_1",
        encryption=AppEncryption(scheme="lantern-app-e2e-1", key_id="0a1b2c3d4e5f6071"),
    ), data


def _kept(store: AppBackupStore, user: str) -> list[str]:
    return [b.entry.backup_id for b in store.backups(user)]


def _bytes(store: AppBackupStore, user: str, backup_id: str) -> bytes | None:
    file = store.archive(user, backup_id)
    if file is None:
        return None
    return file.data if file.data is not None else Path(file.path).read_bytes()


def a_backup_is_kept_as_sent(store: AppBackupStore) -> None:
    """L-9.5-4, L-9.5-8"""
    assert list(store.backups("lea")) == [] and store.archive("lea", "b_1") is None
    for n in (2, 1, 3):
        store.keep("lea", *_backup(n))
    entry, data = _backup(2)
    first = store.backups("lea")[0]
    assert first.entry == entry and _bytes(store, "lea", "b_2") == data
    assert _kept(store, "lea") == ["b_2", "b_1", "b_3"]  # the order they came in
    orders = [b.seq for b in store.backups("lea")]
    assert orders == sorted(set(orders))
    assert list(store.backups("noa")) == [] and store.archive("noa", "b_2") is None


def a_backup_erased_is_gone(store: AppBackupStore) -> None:
    """L-9.5-11"""
    for n in (1, 2, 3):
        store.keep("lea", *_backup(n))
    store.keep("noa", *_backup(4))
    last = store.backups("lea")[-1].seq
    store.drop("lea", {"b_1", "b_3", "b_4", "b_none"})  # b_4 is another's: nothing
    assert _kept(store, "lea") == ["b_2"] and _kept(store, "noa") == ["b_4"]
    assert store.archive("lea", "b_1") is None and store.archive("noa", "b_4") is not None
    store.keep("lea", *_backup(5))
    assert store.backups("lea")[-1].seq > last  # an order is never given again


def an_account_deleted_leaves_no_backup(store: AppBackupStore) -> None:
    store.keep("lea", *_backup(1))
    store.keep("lea", *_backup(2, "org.example.lamp"))
    store.keep("noa", *_backup(3))
    store.forget("lea")
    store.forget("lea")
    assert _kept(store, "lea") == [] and store.archive("lea", "b_1") is None and _kept(store, "noa") == ["b_3"]


def parts_forgotten_leave_the_backups(store: AppBackupStore) -> None:
    """L-9.5-32, L-9.5-36"""
    entry, data = _backup(1)
    store.keep("lea", dataclasses.replace(entry, parts=["activity"], app_version="1.5.0"), data)
    assert store.backups("lea")[0].entry.parts == ["activity"]
    store.forget_parts()
    store.forget_parts()
    kept = store.backups("lea")[0].entry
    assert (kept.parts, kept.app_version) == (None, None) and _bytes(store, "lea", "b_1") == data


APP_BACKUPS_CONTRACT: tuple[Callable[[AppBackupStore], None], ...] = (
    a_backup_is_kept_as_sent,
    a_backup_erased_is_gone,
    an_account_deleted_leaves_no_backup,
    parts_forgotten_leave_the_backups,
)


# Save backups with their lineage (SPEC.md § 9.6).


def _lined(save_id: str, parents: list[str] | None) -> Save:
    return Save(
        platform="switch",
        title_id="0100ABCD00010000",
        save_id=save_id,
        created="2026-01-01T00:00:00Z",
        size=4,
        sha256=sha256_hex(b"save"),
        parents=parents,
    )


def a_save_keeps_its_line_and_its_device(store: LineageSaveStore) -> None:
    """L-9.6-1, L-9.6-3"""
    store.keep("lea", dataclasses.replace(_lined("s_1", []), sealed="c2VhbGVk"), b"save")
    store.keep_device("lea", "s_1", "d_1")
    store.keep("lea", _lined("s_2", None), b"save")
    store.keep("lea", _lined("s_3", ["s_1", "s_gone"]), b"save")
    kept = store.saves("lea")
    assert [(s.parents, s.sealed) for s in kept] == [([], "c2VhbGVk"), (None, None), (["s_1", "s_gone"], None)]
    assert dict(store.devices("lea")) == {"s_1": "d_1"} and dict(store.devices("noa")) == {}
    store.drop("lea", "s_1")
    assert dict(store.devices("lea")) == {}


def an_upload_keeps_its_line_and_its_device(store: LineageSaveStore) -> None:
    """L-9.6-1"""
    store.open_upload(UploadSession("u_1", "lea", _lined("s_1", ["s_0"]), "2099-01-01T00:00:00Z", device_id="d_1"))
    session = store.upload("u_1")
    assert session is not None and session.device_id == "d_1" and session.save.parents == ["s_0"]


SAVE_LINEAGE_CONTRACT: tuple[Callable[[LineageSaveStore], None], ...] = (
    a_save_keeps_its_line_and_its_device,
    an_upload_keeps_its_line_and_its_device,
)


# Telemetry (SPEC.md § 5.10).

_TELEMETRY = StoredTelemetry(
    user="lea",
    console="Q7rT2mXv9KpLw4ZsB1nYcE",
    homebrew="org.example.shelf",
    platform="switch",
    consent="Zk3vQ0s1T9bXhR7mWc2LpA",
    received="2026-12-22T19:30:00Z",
    device="Living room Switch",
    device_id="d_1",
    uses=("view", "history"),
    sections=("system",),
    refused=("play",),
    stopped=("messages",),
    size=64,
    since="2026-12-01",
    history_days=None,
    history_size=32,
)
_TELEMETRY_DOCUMENT: JSONObject = {"app": {"name": "Étagère", "version": "2.7.0"}, "system": {"version": "23.0.1"}}
_TELEMETRY_HISTORY = TelemetryHistory(
    ({"day": "2026-12-01", "part": "system", "after": {"version": "23.0.1"}},), {"2026-W51": {"0100ABCD00010000": 340}}
)


def an_entry_is_kept_whole(store: TelemetryStore) -> None:
    kept = store.save(_TELEMETRY, _TELEMETRY_DOCUMENT, _TELEMETRY_HISTORY)
    assert kept.seq > 0
    assert kept == dataclasses.replace(_TELEMETRY, seq=kept.seq)
    assert [*store.entries()] == [*store.entries("lea")] == [kept]
    assert [*store.entries("ada")] == []
    assert store.document(kept.key) == _TELEMETRY_DOCUMENT
    assert store.history(kept.key) == _TELEMETRY_HISTORY
    other = ("ada", *kept.key[1:])
    assert store.document(other) is None
    assert store.history(other) is None
    limited = dataclasses.replace(kept, history_days=30, since=None, refused=(), stopped=())
    assert store.save(limited, {"app": {}}, None) == limited
    assert [*store.entries()] == [limited]
    assert store.document(kept.key) == {"app": {}}
    assert store.history(kept.key) is None


def an_entry_received_again_comes_last(store: TelemetryStore) -> None:
    first = store.save(_TELEMETRY, {}, None)
    second = store.save(dataclasses.replace(_TELEMETRY, homebrew="org.example.frostline"), {}, None)
    assert second.seq > first.seq
    changed = store.save(dataclasses.replace(first, uses=("view",)), {}, None)  # a choice stopped: received no later
    assert [e.seq for e in store.entries()] == [first.seq, second.seq]
    again = store.save(dataclasses.replace(changed, seq=0), {}, None)
    assert again.seq > second.seq
    assert [e.homebrew for e in store.entries("lea")] == ["org.example.frostline", "org.example.shelf"]
    store.drop(again.key)
    assert store.save(_TELEMETRY, {}, None).seq > again.seq, "an order given once is not given again"


def an_agreement_that_ended_is_remembered(store: TelemetryStore) -> None:
    key = store.save(_TELEMETRY, _TELEMETRY_DOCUMENT, _TELEMETRY_HISTORY).key
    store.drop(key)
    assert store.ended(key) is None
    store.save(_TELEMETRY, _TELEMETRY_DOCUMENT, _TELEMETRY_HISTORY)
    store.drop(key, _TELEMETRY.consent)
    assert [*store.entries()] == []
    assert store.document(key) is None
    assert store.history(key) is None
    assert store.ended(key) == _TELEMETRY.consent
    assert store.ended(("ada", *key[1:])) is None
    store.save(dataclasses.replace(_TELEMETRY, consent="b8NwYf6JrD1uEo5SaHi7Mg"), {}, None)
    assert store.ended(key) is None


def an_account_deleted_leaves_no_telemetry(store: TelemetryStore) -> None:
    key = store.save(_TELEMETRY, {}, None).key
    store.save(dataclasses.replace(_TELEMETRY, homebrew="org.example.frostline"), {}, None)
    hers = store.save(dataclasses.replace(_TELEMETRY, user="ada"), {}, None)
    store.drop(key, _TELEMETRY.consent)
    store.forget("lea")
    assert [*store.entries()] == [hers]
    assert store.ended(key) is None


def the_rankings_are_kept(store: TelemetryStore) -> None:
    ranked = dataclasses.replace(_TELEMETRY, uses=("rankings",), since=None, rankings_accounts=3)
    kept = store.save(ranked, {}, None)
    assert [*store.entries()] == [kept]
    assert kept.rankings_accounts == 3
    assert store.rankings() is None
    for week in ("2026-W51", "2026-W52"):
        store.keep_rankings({"period": [week]})
        assert store.rankings() == {"period": [week]}
    store.forget("lea")
    assert store.rankings() == {"period": ["2026-W52"]}, "they name nobody"
    store.keep_rankings(None)
    assert store.rankings() is None


TELEMETRY_CONTRACT: tuple[Callable[[TelemetryStore], None], ...] = (
    an_entry_is_kept_whole,
    an_entry_received_again_comes_last,
    an_agreement_that_ended_is_remembered,
    an_account_deleted_leaves_no_telemetry,
    the_rankings_are_kept,
)


# Games left for a console (SPEC.md § 23).

_PICKUP = StoredPickup(
    id="pk_1",
    user="lea",
    platform="switch",
    title_id="0100ABCD00010000",
    console="d_1",
    state="waiting",
    created="2026-12-24T09:12:00Z",
    updated="2026-12-24T09:12:00Z",
    name="Frostline Tales",
    by="Lea's phone",
)
_SENT = SentPickups(
    user="lea",
    device="d_9",
    client_id="n5Yw0Kq2Zr8Tb1Lx",
    content="c1",
    ids=("pk_1",),
    refused=(PickupRefusal("0100ABCD00010000", "d_2", "console"),),
    at="2026-12-24T09:12:00Z",
)


def a_pickup_is_kept_whole(store: PickupStore) -> None:
    assert store.pickups("lea") == [] and list(store.users()) == []
    second = dataclasses.replace(_PICKUP, id="pk_2", name=None, by=None)
    made = store.leave([_PICKUP, second], _SENT)
    assert [dataclasses.replace(p, seq=0) for p in made] == [_PICKUP, second]
    assert 0 < made[0].seq < made[1].seq
    assert store.pickups("lea") == made and store.pickups("ada") == []
    assert store.sent("lea", "d_9", _SENT.client_id) == _SENT
    assert store.sent("lea", "d_8", _SENT.client_id) is None and store.sent("ada", "d_9", _SENT.client_id) is None
    assert set(store.users()) == {"lea"}


def a_pickup_changes_and_goes(store: PickupStore) -> None:
    """L-23.3-1: its state, its reason and its date alone change; one that is gone does not come back."""
    made = store.leave([_PICKUP, dataclasses.replace(_PICKUP, id="pk_2")], None)
    failed = dataclasses.replace(made[0], state="failed", reason="space", updated="2026-12-24T10:00:00Z")
    store.update([dataclasses.replace(failed, name="Another")])
    assert store.pickups("lea") == [failed, made[1]]
    store.remove("ada", {"pk_1"})
    assert len(store.pickups("lea")) == 2, "another account's"
    store.remove("lea", {"pk_1", "pk_0"})
    store.update([failed])
    assert store.pickups("lea") == [made[1]]
    store.remove("lea", {"pk_2"})
    assert store.leave([_PICKUP], None)[0].seq > made[1].seq, "an order given once is not given again"


def a_console_says_one_thing(store: PickupStore) -> None:
    """L-23.1-6"""
    store.set_console("lea", StoredConsole("d_1", "switch", "ask"))
    store.set_console("lea", StoredConsole("d_2", "vita", "none"))
    store.set_console("lea", StoredConsole("d_1", "switch", "auto"))
    kept = sorted(store.consoles("lea"), key=lambda c: c.device)
    assert kept == [StoredConsole("d_1", "switch", "auto"), StoredConsole("d_2", "vita", "none")]
    assert store.consoles("ada") == [] and set(store.users()) == {"lea"}
    store.drop_console("ada", "d_1")
    store.drop_console("lea", "d_1")
    assert store.consoles("lea") == [StoredConsole("d_2", "vita", "none")]


def what_a_request_was_answered_goes_in_time(store: PickupStore) -> None:
    store.leave([], _SENT)
    store.leave([], dataclasses.replace(_SENT, client_id="b" * 16, at="2026-12-25T09:12:00Z", ids=(), refused=()))
    store.forget_sent("ada", "2027-01-01T00:00:00Z")
    store.forget_sent("lea", _SENT.at)
    assert store.sent("lea", "d_9", _SENT.client_id) is None
    later = store.sent("lea", "d_9", "b" * 16)
    assert later is not None and later.ids == () and later.refused == ()


def an_account_deleted_leaves_no_pickup(store: PickupStore) -> None:
    """L-5.7-7"""
    store.leave([_PICKUP], _SENT)
    store.set_console("lea", StoredConsole("d_1", "switch", "ask"))
    hers = store.leave([dataclasses.replace(_PICKUP, id="pk_3", user="ada")], None)
    store.forget("lea")
    assert store.pickups("lea") == [] and store.consoles("lea") == []
    assert store.sent("lea", "d_9", _SENT.client_id) is None
    assert store.pickups("ada") == hers and set(store.users()) == {"ada"}


PICKUPS_CONTRACT: tuple[Callable[[PickupStore], None], ...] = (
    a_pickup_is_kept_whole,
    a_pickup_changes_and_goes,
    a_console_says_one_thing,
    what_a_request_was_answered_goes_in_time,
    an_account_deleted_leaves_no_pickup,
)

# What a server signed for when it is away (SPEC.md § 27): an empty store.

_LISTED = ["11" * 32, "22" * 32]
_PERMIT = StoredPermit("d_1", None, "k1", 1000, 2000, "aa" * 32)


def a_permit_is_followed_until_it_is_dropped(store: OfflineStore) -> None:
    """L-27.3-2: with its list, which goes with the last permit that has it."""
    other = dataclasses.replace(_PERMIT, device="d_2", platform="switch", key="k2")
    with store.changing() as state:
        assert state.permits() == [] and state.files(_PERMIT.root) == []
        state.add(_PERMIT, _LISTED)
        state.add(other, _LISTED)
    with store.changing() as state:
        kept = state.permits()
        assert [dataclasses.replace(p, id=0) for p in kept] == [_PERMIT, other]
        assert kept[0].id != kept[1].id and 0 not in {p.id for p in kept}
        assert state.files(_PERMIT.root) == _LISTED
        state.drop(kept[0])
        assert state.permits() == [kept[1]] and state.files(_PERMIT.root) == _LISTED
        state.drop(kept[1])
        assert state.permits() == [] and state.files(_PERMIT.root) == []


def what_is_withdrawn_is_put_later_never_earlier(store: OfflineStore) -> None:
    """L-27.3-2, L-27.3-4"""
    with store.changing() as state:
        assert state.withdrawn_at() == 0 and state.withdrawn() == Withdrawn(0, {}, {})
        state.withdraw(10, {"k1": 10}, {"11" * 32: 5})
        state.withdraw(12, {"k1": 9, "k2": 12}, {})
    with store.changing() as state:
        assert state.withdrawn() == Withdrawn(12, {"k1": 10, "k2": 12}, {"11" * 32: 5})
        assert not state.forget_withdrawn(13, 5) and state.withdrawn_at() == 12
        assert state.forget_withdrawn(13, 11)
        assert state.withdrawn() == Withdrawn(13, {"k2": 12}, {}) and state.withdrawn_at() == 13


def a_change_that_fails_leaves_nothing(store: OfflineStore) -> None:
    """A change is whole, or not at all: a permit whose withdrawal is half kept would never be taken back."""
    with contextlib.suppress(ZeroDivisionError), store.changing() as state:
        state.add(_PERMIT, _LISTED)
        state.withdraw(10, {"k1": 10}, {})
        state.keep_card(StoredCard("p1", "d_1", 100))
        raise ZeroDivisionError
    with store.changing() as state:
        assert state.permits() == [] and state.cards() == [] and state.withdrawn_at() == 0


def a_card_is_kept_for_its_peer(store: OfflineStore) -> None:
    """L-27.5-2"""
    with store.changing() as state:
        state.keep_card(StoredCard("p1", "d_1", 100))
        state.keep_card(StoredCard("p2", "d_1", 100))
        state.keep_card(StoredCard("p1", "d_1", 200))
        assert sorted(state.cards(), key=lambda c: c.peer) == [
            StoredCard("p1", "d_1", 200),
            StoredCard("p2", "d_1", 100),
        ]
        state.drop_card("p1")
        state.drop_card("p0")
        assert state.cards() == [StoredCard("p2", "d_1", 100)]


def an_account_has_a_value_that_says_nothing(store: OfflineStore) -> None:
    """L-27.1-4: the same each time, and another one for the next account of that name."""
    with store.changing() as state:
        lea, ada = state.account("lea"), state.account("ada")
        assert lea != ada and "lea" not in lea and state.account("lea") == lea
        state.forget_account("lea")
        assert state.account("lea") != lea and state.account("ada") == ada


OFFLINE_CONTRACT: tuple[Callable[[OfflineStore], None], ...] = (
    a_permit_is_followed_until_it_is_dropped,
    what_is_withdrawn_is_put_later_never_earlier,
    a_change_that_fails_leaves_nothing,
    a_card_is_kept_for_its_peer,
    an_account_has_a_value_that_says_nothing,
)

__all__ = [
    "ACCOUNTS_CONTRACT",
    "ACTIVITY_CONTRACT",
    "APP_BACKUPS_CONTRACT",
    "CHANGELOG_CONTRACT",
    "INDEX_CONTRACT",
    "MESSAGES_CONTRACT",
    "OFFLINE_CONTRACT",
    "PICKUPS_CONTRACT",
    "REQUESTS_CONTRACT",
    "SAVE_LINEAGE_CONTRACT",
    "SYNC_CONTRACT",
    "TELEMETRY_CONTRACT",
    "run_contract",
]
