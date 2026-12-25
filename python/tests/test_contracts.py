"""The contracts the toolkit publishes for a server's own stores, against the stores it ships, and against
stores that break them."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest

from lantern.server import (
    FileAppBackups,
    MemoryAccounts,
    MemoryActivity,
    MemoryAppBackups,
    MemoryMessages,
    MemoryOffline,
    MemoryPickups,
    MemoryRequests,
    MemoryTelemetry,
    SqliteActivity,
    SqliteJournal,
    SqliteMessages,
    SqliteOffline,
    SqlitePickups,
    SqliteSync,
    SqliteTelemetry,
)
from lantern.server.accounts import Accounts
from lantern.server.activity import ActivityStore
from lantern.server.app_backups import AppBackupStore
from lantern.server.contracts import (
    ACCOUNTS_CONTRACT,
    ACTIVITY_CONTRACT,
    APP_BACKUPS_CONTRACT,
    CHANGELOG_CONTRACT,
    INDEX_CONTRACT,
    MESSAGES_CONTRACT,
    OFFLINE_CONTRACT,
    PICKUPS_CONTRACT,
    REQUESTS_CONTRACT,
    SYNC_CONTRACT,
    TELEMETRY_CONTRACT,
    run_contract,
)
from lantern.server.file_index import IndexStore, SqliteIndex
from lantern.server.library import ChangeLog, MemoryJournal
from lantern.server.messages import MessageStore
from lantern.server.offline import OfflineStore
from lantern.server.pickups import PickupStore
from lantern.server.sqlite_requests import SqliteRequests
from lantern.server.sync import MemorySync, SyncStore
from lantern.server.telemetry import TelemetryStore
from lantern.server.title_requests import RequestStore, StoredRequest


@pytest.mark.parametrize("check", ACCOUNTS_CONTRACT, ids=lambda c: c.__name__)
def test_memory_accounts(check: Callable[[Accounts], None]) -> None:
    check(MemoryAccounts())


@pytest.mark.parametrize("check", REQUESTS_CONTRACT, ids=lambda c: c.__name__)
def test_memory_requests(check: Callable[[RequestStore], None]) -> None:
    check(MemoryRequests())


@pytest.mark.parametrize("check", REQUESTS_CONTRACT, ids=lambda c: c.__name__)
def test_sqlite_requests(check: Callable[[RequestStore], None], tmp_path: Path) -> None:
    with SqliteRequests(tmp_path / "requests.db") as store:
        check(store)


def test_run_contract_runs_every_check_on_a_fresh_store() -> None:
    made: list[MemoryRequests] = []

    def make() -> MemoryRequests:
        made.append(MemoryRequests())
        return made[-1]

    run_contract(REQUESTS_CONTRACT, make)
    assert len(made) == len(REQUESTS_CONTRACT)


@pytest.mark.parametrize("check", CHANGELOG_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_change_logs(check: Callable[[ChangeLog], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryJournal(keep=3))
    else:
        with SqliteJournal(tmp_path / "journal.db", keep=3) as log:
            check(log)


@pytest.mark.parametrize("check", SYNC_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_sync_stores(check: Callable[[SyncStore], None], kind: str, tmp_path: Path) -> None:
    # The contract merges on a fixed day while the stores read the real clock: a long retention keeps
    # its deletions from ageing out as the real days go by.
    retention = timedelta(days=36500)
    if kind == "memory":
        check(MemorySync(limit=3, retention=retention))
    else:
        with SqliteSync(tmp_path / "sync.db", limit=3, retention=retention) as store:
            check(store)


@pytest.mark.parametrize("check", INDEX_CONTRACT, ids=lambda c: c.__name__)
def test_the_file_index(check: Callable[[IndexStore], None]) -> None:
    with SqliteIndex(":memory:") as index:
        check(index)


class LeakyRequests(MemoryRequests):
    """A store that lets anyone remove a request: the contract must catch it."""

    def remove(self, user: str, request_id: str) -> StoredRequest | None:
        return self._requests.pop(request_id, None)


def test_a_store_that_breaks_the_contract_fails_it() -> None:
    with pytest.raises(AssertionError):
        run_contract(REQUESTS_CONTRACT, LeakyRequests)


class StubbornAccounts(MemoryAccounts):
    """A store whose revoked tokens still work."""

    def revoke(self, device_id: str) -> bool:
        return any(d.id == device_id for d in self.devices())


def test_accounts_that_keep_a_revoked_token_fail_the_contract() -> None:
    with pytest.raises(AssertionError):
        run_contract(ACCOUNTS_CONTRACT, StubbornAccounts)


@pytest.mark.parametrize("check", ACTIVITY_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_activity(check: Callable[[ActivityStore], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryActivity())
    else:
        with SqliteActivity(tmp_path / "activity.db") as store:
            check(store)


@pytest.mark.parametrize("check", MESSAGES_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_messages(check: Callable[[MessageStore], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryMessages())
    else:
        with SqliteMessages(tmp_path / "messages.db") as store:
            check(store)


@pytest.mark.parametrize("check", TELEMETRY_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_telemetry(check: Callable[[TelemetryStore], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryTelemetry())
    else:
        with SqliteTelemetry(tmp_path / "telemetry.db") as store:
            check(store)


@pytest.mark.parametrize("check", PICKUPS_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_pickups(check: Callable[[PickupStore], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryPickups())
    else:
        with SqlitePickups(tmp_path / "pickups.db") as store:
            check(store)


@pytest.mark.parametrize("check", OFFLINE_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_offline(check: Callable[[OfflineStore], None], kind: str, tmp_path: Path) -> None:
    if kind == "memory":
        check(MemoryOffline())
    else:
        with SqliteOffline(tmp_path / "offline.db") as store:
            check(store)


@pytest.mark.parametrize("check", APP_BACKUPS_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("kind", ["memory", "file"])
def test_app_backup_stores(check: Callable[[AppBackupStore], None], kind: str, tmp_path: Path) -> None:
    check(MemoryAppBackups() if kind == "memory" else FileAppBackups(tmp_path / "apps"))
