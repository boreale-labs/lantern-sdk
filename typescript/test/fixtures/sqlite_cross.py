#!/usr/bin/env python3
"""Reads and writes the SQLite files of the server stores, with the Python library's own stores, for the
TypeScript library's test that the same file opens on both sides (test/integration/sqlite-cross.test.ts).

    python3 test/fixtures/sqlite_cross.py read  accounts|activity|events|groups|journal|messages|rich-messages|message-targets|requests|sync|telemetry|rankings|offline PATH
    python3 test/fixtures/sqlite_cross.py write accounts|activity|events|groups|journal|messages|rich-messages|message-targets|requests|sync|telemetry|rankings|offline PATH

`read` prints one JSON document of what the store holds; `write` fills the file with the data the TypeScript
test expects to read. Every name, key and game in it is fictional.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPOSITORY / "python" / "src"))

from lantern._generated.models import ClientApp, Rating, RatingCap  # noqa: E402
from lantern.server.activity import StoredActivity  # noqa: E402
from lantern.server.events import LibraryChange  # noqa: E402
from lantern.server.groups import StoredGroupDocument  # noqa: E402
from lantern.server.messages import StoredImage, StoredMessage, Subject, Target  # noqa: E402
from lantern.server.rankings import Rankings  # noqa: E402
from lantern.server.sqlite_accounts import SqliteAccounts  # noqa: E402
from lantern.server.offline import SqliteOffline, StoredCard, StoredPermit  # noqa: E402
from lantern.server.sqlite_activity import SqliteActivity  # noqa: E402
from lantern.server.sqlite_events import SqliteEventHub  # noqa: E402
from lantern.server.sqlite_groups import SqliteGroups  # noqa: E402
from lantern.server.sqlite_journal import SqliteJournal  # noqa: E402
from lantern.server.sqlite_messages import SqliteMessages  # noqa: E402
from lantern.server.sqlite_requests import SqliteRequests  # noqa: E402
from lantern.server.sqlite_sync import SqliteSync  # noqa: E402
from lantern.server.sqlite_telemetry import SqliteTelemetry  # noqa: E402
from lantern.server.telemetry import StoredTelemetry, TelemetryHistory  # noqa: E402
from lantern.server.title_requests import StoredRequest  # noqa: E402
from lantern.sync import Item  # noqa: E402

KEY = bytes([107]) * 32
LATER = "2099-01-01T00:00:00Z"
NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)


def cap(value: RatingCap | None) -> object:
    return None if value is None else value.to_json()


def read_accounts(path: str) -> object:
    with SqliteAccounts(path) as accounts:
        return {
            "users": [
                {"name": u.name, "scopes": list(u.scopes), "state": u.state, "rating_cap": cap(u.rating_cap)}
                for u in accounts.users()
            ],
            "devices": [
                {
                    "id": d.id,
                    "user": d.user,
                    "device": d.device,
                    "scopes": list(d.scopes),
                    "key": None if d.key is None else d.key.hex(),
                    "rating_cap": cap(d.rating_cap),
                    "suspended": d.suspended,
                    "app": None if d.app is None else d.app.to_json(),
                    "last_used": d.last_used,
                    "token_hash": d.token_hash,
                }
                for d in accounts.devices()
            ],
            "invitations": [
                {"user": i.user, "scopes": list(i.scopes), "devices": i.devices, "rating_cap": cap(i.rating_cap), "note": i.note}
                for i in accounts.invitations()
            ],
        }


def write_accounts(path: str) -> None:
    with SqliteAccounts(path) as accounts:
        accounts.create_user("lea", ["saves", "library"])
        accounts.update_user("lea", rating_cap=RatingCap(age=7, unrated="hide"))
        accounts.create_user("ada", ["library"], "frozen")
        accounts.issue("lea", "console", ["library", "saves"], key=KEY, rating_cap=RatingCap(age=12), app=ClientApp(name="Paper Shelf", version="2.1.0"))
        _, other = accounts.issue("ada", "tablet", ["library"])
        accounts.update_device(other.id, suspended=True, device="tablet 2")
        accounts.used(other.id, "2026-11-07T11:59:00Z")
        accounts.create_invitation("lea", ["library"], LATER, 2, rating_cap=RatingCap(age=10), note="for Noor")


def read_events(path: str) -> object:
    with SqliteEventHub(path) as hub:
        return {"seq": hub.seq, "floor": hub.floor, "events": [dataclasses.asdict(e) for e in hub.after(0)]}


def write_events(path: str) -> None:
    title = "0100000000000001"
    changes = [
        LibraryChange("apps", "switch", title),
        LibraryChange("homebrew", "switch", None, (Rating(system="pegi", rating="12", extra={"since": 2026}),)),
    ]
    with SqliteEventHub(path, keep=2) as hub:
        hub.emit("sync", {"schema": 1}, lambda _: "s_1", scope="sync.read", user="lea")
        data = {"schema": 1, "title_id": title, "device": "Console d'été"}
        hub.emit("save", data, lambda _: "s_2", scope="saves", user="lea", platform="switch", title_id=title)
        hub.emit("library", {"schema": 1}, lambda _: "s_3", scope="library", changes=changes)


def read_journal(path: str) -> object:
    with SqliteJournal(path) as journal:
        return {
            "seq": journal.seq,
            "floor": journal.floor,
            "changes": journal.since(0, ("added", "title"), None),
            "switch": journal.since(0, ("added", "title"), "switch"),
        }


def write_journal(path: str) -> None:
    with SqliteJournal(path, keep=10) as journal:
        journal.record("added", "a1", "switch")
        journal.record("title", "switch/0100", "switch")
        journal.record("added", "a2", "ps5")


def read_groups(path: str) -> object:
    with SqliteGroups(path) as store:
        return {
            "documents": sorted([d.homebrew, d.device, d.name, d.seq, d.sealed, d.change] for d in store.documents("lea")),
            "change": store.change(),
            "seen": store.seen("d1"),
        }


def write_groups(path: str) -> None:
    with SqliteGroups(path) as store:
        store.keep([StoredGroupDocument("lea", "org.example.frostline", "d1", "presence", 7, "TFROR1JQMDE=")])
        store.saw("d1", "2026-11-07T11:00:00Z")


def read_requests(path: str) -> object:
    with SqliteRequests(path) as store:
        return [r.to_json() | {"user": r.user} for r in store.requests()]


def write_requests(path: str) -> None:
    with SqliteRequests(path) as store:
        store.add(StoredRequest("r1", "lea", "switch", "0100000000000001", "open", "2026-11-07T11:00:00Z", name="Frostline"))
        store.add(StoredRequest("r2", "ada", "ps5", "CUSA00001", "open", "2026-11-07T11:30:00Z"))
        store.set_status("r2", "declined", reason="not this year", updated="2026-11-07T11:45:00Z")


def read_sync(path: str) -> object:
    with SqliteSync(path) as store:
        generation, collections = store.overview("mira")
        _, rev, items = store.read("mira", "wishes", None)
        return {
            "generation": generation,
            "collections": {k: list(v) for k, v in collections.items() if v != (0, 0)},
            "rev": rev,
            "items": [{"key": i.key, "value": i.value, "updated": i.updated, "rev": i.rev} for i in items],
        }


def write_sync(path: str) -> None:
    with SqliteSync(path) as store:
        generation, _ = store.overview("mira")
        store.merge(
            "mira",
            "wishes",
            generation,
            [Item("a", "2026-11-07T11:00:00.000Z", {"x": [1, 2]}), Item("b", "2026-11-07T11:00:00.000Z", 1)],
            if_match=None,
            now=NOW,
            skew=300,
        )


def read_activity(path: str) -> object:
    with SqliteActivity(path) as store:
        return [i.to_json() | {"user": i.user, "device_id": i.device_id} for i in store.activity("lea", "")]


def write_activity(path: str) -> None:
    with SqliteActivity(path) as store:
        made = StoredActivity(
            id="a_1",
            user="lea",
            kind="download",
            time="2026-11-07T11:00:00Z",
            device="console",
            device_id="d_1",
            platform="switch",
            title_id="0100000000000001",
            name="Frostline",
        )
        store.add(made, "")
        store.add(StoredActivity("a_2", "lea", "signed_out", "2026-11-07T11:30:00Z", "tablet", "d_2"), "")


def without_unset_parts(message: dict[str, object]) -> dict[str, object]:
    """What a message holds beyond its text (§ 5.9), which the other library does not keep yet, only where there is."""
    parts = ("display", "rich", "image", "actions")
    return {k: v for k, v in message.items() if k not in parts or v is not None}


def read_messages(path: str) -> object:
    with SqliteMessages(path) as store:
        return {
            "every": [without_unset_parts(dataclasses.asdict(m)) for m in store.every()],
            "lea": [m.id for m in store.view("lea")],
            "ada": [m.id for m in store.view("ada")],
            "read": store.read_up_to("lea"),
        }


def write_messages(path: str) -> None:
    with SqliteMessages(path) as store:
        store.add(
            StoredMessage(
                id="m_1",
                sender="account",
                by="lea",
                user="lea",
                client_id="client-0000000001",
                created="2026-11-07T11:00:00Z",
                body="Is it coming?\nThanks",
                language="en",
                subject=Subject("title", "switch", "0100000000000001"),
                device="console",
            )
        )
        store.add(
            StoredMessage(
                id="m_2",
                sender="server",
                by="ada",
                user=None,
                client_id="client-0000000002",
                created="2026-11-07T11:30:00Z",
                body="Tonight.",
                level="important",
                expires=LATER,
                author="Ada",
            ),
            ["lea", "ada"],
        )
        store.mark_read("lea", 1)
        store.hide("lea", "m_1")


def read_rich_messages(path: str) -> object:
    """What messages hold beyond a text: their parts, their image, and what the accounts said of them."""
    with SqliteMessages(path) as store:
        said = store.every()
        return {
            "parts": [{"display": m.display, "rich": m.rich, "image": m.image, "actions": m.actions} for m in said],
            "images": [
                {**dataclasses.asdict(kept), "data": (store.image_data(kept.sha256) or b"").decode()}
                for m in said
                if m.image is not None and (kept := store.image(m.image)) is not None
            ],
            "recipients": [[dataclasses.asdict(r) for r in store.recipients(m.id)] for m in said],
            "lea": store.answers("lea"),
        }


def write_rich_messages(path: str) -> None:
    with SqliteMessages(path) as store:
        data = b"a picture"
        image = StoredImage(hashlib.sha256(data).hexdigest(), "image/png", 128, 72, len(data))
        store.keep_image(image, data, "2026-11-07T11:00:00Z")
        store.add(
            StoredMessage(
                id="m_1",
                sender="server",
                by="ada",
                user=None,
                client_id="client-0000000001",
                created="2026-11-07T11:30:00Z",
                body="Été",
                level="quiet",
                display="list",
                rich=[{"kind": "paragraph", "runs": [{"text": "Été", "bold": True}]}],
                image=image.sha256,
                actions=[{"kind": "answer", "choices": [{"id": "yes", "label": "Oui"}, {"id": "no", "label": "Non"}]}],
            ),
            ["lea", "ada"],
        )
        store.share_views("lea", True)
        store.saw("lea", ["m_1"], "2026-11-07T11:31:00Z")
        store.answer("lea", "m_1", "yes", "2026-11-07T11:32:00Z")
        store.hide("lea", "m_1")


def read_message_targets(path: str) -> object:
    """The consoles for which the messages chosen by telemetry were (§ 5.9)."""
    with SqliteMessages(path) as store:
        return {i: [dataclasses.asdict(t) for t in found] for i, found in store.targets().items()}


def write_message_targets(path: str) -> None:
    with SqliteMessages(path) as store:
        shelf, notes = "org.example.exampleshelf", "org.example.frostline-notes"
        salon = Target("k7Xc2Rj9TqLw4VbZs81NfA", shelf, "Console du salon d'été")
        other = Target("Hq3mUe5YpB0dWt6KoGx9Cr", notes, "Deck")
        for n, targets in ((1, [salon, other]), (2, [other]), (3, None)):
            made = StoredMessage(f"m_{n}", "server", "ada", "lea", f"client-000000000{n}", "2026-11-07T11:30:00Z", "Hello")
            store.add(made, targets=targets)
        store.untarget("lea", other.console, other.homebrew)


def read_telemetry(path: str) -> object:
    with SqliteTelemetry(path) as store:
        found = [(e, store.history(e.key)) for e in store.entries()]
        return {
            "entries": [dataclasses.asdict(e) for e, _ in found],
            "documents": [store.document(e.key) for e, _ in found],
            "histories": [None if h is None else h.to_json() for _, h in found],
            "ended": store.ended(("lea", "Hq3mUe5YpB0dWt6KoGx9Cr", "org.example.exampleshelf")),
        }


def write_telemetry(path: str) -> None:
    with SqliteTelemetry(path) as store:
        entry = StoredTelemetry(
            user="lea",
            console="k7Xc2Rj9TqLw4VbZs81NfA",
            homebrew="org.example.exampleshelf",
            platform="switch",
            consent="Zk3vQ0s1T9bXhR7mWc2LpA",
            received="2026-12-22T19:30:00Z",
            device="Console du salon",
            device_id="d_1",
            uses=("view", "history"),
            sections=("system",),
            refused=("apps", "play"),
            stopped=("messages",),
            size=75,
            since="2026-12-01",
            history_days=None,
            history_size=120,
        )
        document = {"app": {"name": "Étagère", "version": "2.7.0"}, "system": {"version": "23.0.1"}}
        changes = ({"day": "2026-12-01", "part": "system", "after": {"version": "23.0.1"}},)
        store.save(entry, document, TelemetryHistory(changes, {"2026-W51": {"0100ABCD00010000": 340}}))
        plain = dataclasses.replace(entry, homebrew="org.example.frostline-notes", since=None, history_days=30, history_size=0)
        store.save(plain, {"app": {}}, None)
        gone = dataclasses.replace(entry, console="Hq3mUe5YpB0dWt6KoGx9Cr")
        store.save(gone, document, None)
        store.drop(gone.key, gone.consent)


def read_rankings(path: str) -> object:
    """What the rankings add to that file: the number of accounts a user was told, and the last count."""
    with SqliteTelemetry(path) as store:
        return {"told": [e.rankings_accounts for e in store.entries()], "rankings": store.rankings()}


def write_rankings(path: str) -> None:
    with SqliteTelemetry(path) as store:
        entry = StoredTelemetry(
            user="lea",
            console="k7Xc2Rj9TqLw4VbZs81NfA",
            homebrew="org.example.exampleshelf",
            platform="switch",
            consent="Zk3vQ0s1T9bXhR7mWc2LpA",
            received="2026-12-22T19:30:00Z",
            device="Console du salon",
            device_id="d_1",
            uses=("rankings",),
            sections=("play",),
            size=75,
            rankings_accounts=3,
        )
        store.save(entry, {"app": {}}, None)
        found = {"most-played": (("switch", "0100ABCD00010000"),)}
        store.keep_rankings(Rankings("2026-12-21", ("2026-W48", "2026-W51"), 3, found).to_json())


def read_offline(path: str) -> object:
    with SqliteOffline(path) as store, store.changing() as state:
        permits = [dataclasses.astuple(p) + (state.files(p.root),) for p in state.permits()]
        gone = state.withdrawn()
        return {
            "permits": permits,
            "withdrawn": [gone.iat, dict(gone.keys), dict(gone.files)],
            "cards": [dataclasses.astuple(c) for c in state.cards()],
            "account": state.account("lea"),
        }


def write_offline(path: str) -> None:
    with SqliteOffline(path) as store, store.changing() as state:
        state.add(StoredPermit("t1", "switch", "aa" * 32, 100, 200, "bb" * 32), ["11" * 32, "22" * 32])
        state.add(StoredPermit("t2", None, "cc" * 32, 110, 210, "dd" * 32), [])
        state.withdraw(150, {"ee" * 32: 200}, {"11" * 32: 210})
        state.keep_card(StoredCard("0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", "t1", 300))


READ = {
    "activity": read_activity,
    "messages": read_messages,
    "rich-messages": read_rich_messages,
    "message-targets": read_message_targets,
    "accounts": read_accounts,
    "events": read_events,
    "journal": read_journal,
    "groups": read_groups,
    "requests": read_requests,
    "sync": read_sync,
    "telemetry": read_telemetry,
    "rankings": read_rankings,
    "offline": read_offline,
}
WRITE = {
    "activity": write_activity,
    "messages": write_messages,
    "rich-messages": write_rich_messages,
    "message-targets": write_message_targets,
    "accounts": write_accounts,
    "events": write_events,
    "journal": write_journal,
    "groups": write_groups,
    "requests": write_requests,
    "sync": write_sync,
    "telemetry": write_telemetry,
    "rankings": write_rankings,
    "offline": write_offline,
}

if __name__ == "__main__":
    action, kind, path = sys.argv[1:4]
    if action == "read":
        print(json.dumps(READ[kind](path)))
    else:
        WRITE[kind](path)
