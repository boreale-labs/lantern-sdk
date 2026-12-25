"""Permits, for when the server is away (SPEC.md § 27): the vectors, what a holder makes of hostile requests, what a
server withdraws, then the clients, synchronous and asynchronous, that go on with a mirror or a console nearby."""

from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import GRANT_SEED, UID, build_library, demo_accounts, make_lantern
from lantern import ed25519, offline, schema, signatures
from lantern.http import Headers
from lantern.models import RatingCap
from lantern.offline import Holder, OfflineSource
from lantern.server import MemoryOffline, OfflineSettings, SqliteOffline
from lantern.server import offline as server_offline
from lantern.server.offline import MirrorQuery
from lantern.signatures import DeviceKey
from test_server_auth import call, code
from test_server_auth import doc as read
from test_write_after_delete import Held

V = json.loads((SPEC / "vectors" / "offline.json").read_text(encoding="utf-8"))
SERVER, KEY, NOW = V["uid"], base64.b64decode(V["key"]["public_key"]), V["time"]


def named(case: dict[str, Any]) -> str:
    return str(case["name"])


# The vectors.


@pytest.mark.parametrize("tree", V["trees"], ids=lambda t: str(len(t["files"])))
def test_a_tree(tree: dict[str, Any]) -> None:
    """L-27.4-4"""
    files, root = tree["files"], tree["root"]
    assert offline.files_root(files) == root
    for i, (sha, text) in enumerate(zip(files, tree["proofs"], strict=True)):
        assert offline.file_proof(files, sha) == text
        proof = offline.read_proof(text)
        assert proof is not None and proof[0] == i
        assert offline.proof_leads(sha, i, len(files), proof[1], root)
        assert not offline.proof_leads("0" * 64, i, len(files), proof[1], root)
    with pytest.raises(ValueError, match="does not list"):
        offline.file_proof(files, "0" * 64)


@pytest.mark.parametrize("case", V["permits"], ids=named)
def test_what_a_client_keeps(case: dict[str, Any]) -> None:
    """L-27.2-2"""
    device_key = base64.b64decode(case["device_key"])
    found = offline.permit_problem(
        case["permit"], case["files"], uid=SERVER, key=KEY, device_key=device_key, lifetime=V["lifetime"], now=NOW
    )
    assert found == case["problem"]


@pytest.mark.parametrize("case", V["requests"], ids=named)
def test_what_a_holder_serves(case: dict[str, Any]) -> None:
    """L-27.4-1 to L-27.4-6, L-27.4-11, L-27.5-6"""
    holder = Holder(
        SERVER,
        KEY,
        lambda: (200, case["withdrawn"], case["server_time"]),
        account=case["account"],
        spki=case["holder_spki"],
        hosts=case["holder_names"] or (),
        clock=lambda: NOW,
    )
    asked = case["method"], case["uri"], Headers(case["headers"]), case["sha256"]
    why = holder.why_not(*asked)
    assert (why is None) == case["serves"], why
    assert holder.why_not(*asked) is not None, "the same nonce twice"


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("case", V["visits"], ids=named)
def test_a_holder_asks_its_server(case: dict[str, Any], restart: bool) -> None:
    """L-27.4-5, L-27.4-6, L-27.4-7: a restart changes nothing of it."""
    after = 0
    answer: offline.Asked = (None, None, None)
    kept: dict[str, Any] = {}

    def make() -> Holder:
        return Holder(
            SERVER,
            KEY,
            lambda: answer,
            kept=json.loads(json.dumps(kept)),
            save=kept.update,
            spki=case["holder_spki"],
            clock=lambda: NOW + after,
            elapsed=lambda: after,
        )

    holder = make()
    for step in case["steps"]:
        after = step["after"]
        answer = (step["status"], step["withdrawn"], NOW + after)
        if restart and after and after % 60 == 0:
            holder = make()
        why = holder.why_not("GET", case["uri"], Headers(step["headers"]), case["sha256"])
        assert (why is None) == step["serves"], (after, why)


@pytest.mark.parametrize("case", V["cards"], ids=named)
def test_a_card(case: dict[str, Any]) -> None:
    """L-27.5-7, L-27.5-8"""
    found = offline.vouched_for(
        case["card"], uid=SERVER, key=KEY, peer=case["peer"], presented=case["presented_spki"], now=NOW
    )
    assert found == case["vouched_for"]


def test_what_a_client_does() -> None:
    """L-27.6-1, L-27.6-2, L-27.6-5"""
    for c in V["server"]:
        assert offline.without_server(c["status"], c["code"]) == c["does"], c
    for c in V["holders"]:
        assert offline.after_holder(c["status"], c["signed_at"], c["date"], c["again"]) == c["does"], c


def test_the_statements_of_the_vectors_are_made_again() -> None:
    seed = bytes.fromhex(V["key"]["seed"])
    permit = offline.read_permit(V["permit"], SERVER, KEY)
    assert permit is not None
    assert offline.make_permit(seed, permit) == V["permit"]
    card = offline.read_card(V["cards"][0]["card"], SERVER, KEY)
    assert card is not None
    assert offline.make_card(seed, card) == V["cards"][0]["card"]
    doc = V["requests"][0]["withdrawn"]
    withdrawn = offline.read_withdrawn(doc, SERVER, KEY)
    assert withdrawn is not None
    assert offline.make_withdrawn(seed, SERVER, withdrawn) == doc


# The server.

BASE = "/api/lantern/v1"
OFFLINE = BASE + "/offline"
DAY = 86400
PUBLIC = ed25519.public_key(GRANT_SEED)
PEER, SPKI = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23", "77ab01c4" * 8


class Shelf:
    """A server that signs permits: `lea` with a console and a child's one, `mila` with one, all bound to a key."""

    def __init__(self, store: Any = None, accounts: Any = None, **options: Any) -> None:
        self.library = options.pop("library", None) or build_library()
        self.accounts = accounts or demo_accounts()
        self.settings = options.setdefault("offline_settings", OfflineSettings(peers=True))
        self.app = make_lantern(self.library, accounts=self.accounts, offline=store or MemoryOffline(), **options)
        self.who: dict[str, tuple[str, DeviceKey | None]] = {}
        self.ids: dict[str, str] = {}
        for user in ("lea", "mila"):
            self.accounts.create_user(user, ("library", "cheats"))
        self.pair("lea", "salon")
        self.pair("lea", "kid", rating_cap=RatingCap(age=3))
        self.pair("mila", "attic")

    def pair(self, user: str, device: str, *, bound: bool = True, scopes: Any = ("library",), **more: Any) -> None:
        key = DeviceKey.generate() if bound else None
        token, made = self.accounts.issue(user, device, scopes, key=key.public if key else None, **more)
        self.who[device], self.ids[device] = (token, key), made.id

    def key(self, device: str) -> DeviceKey:
        key = self.who[device][1]
        assert key is not None
        return key

    def __call__(self, device: str, path: str, method: str = "GET", body: Any = None, **more: Any) -> Any:
        token, key = self.who[device]
        return call(self.app, method, path, body=body, token=token, key=key, **more)

    def permit(self, device: str, query: str = "") -> tuple[offline.PermitPayload, list[str], str]:
        """(what a new permit states, its list, its text), checked as a client does."""
        r = self(device, OFFLINE + query)
        assert r.status == 200, r.body
        assert r.headers["Cache-Control"] == "no-store"  # L-27.1-6
        doc = read(r)
        assert schema.validate("offline", doc) == []
        listed = read(self(device, doc["files"]["url"] + query))
        assert schema.validate("offline-files", listed) == []
        problem = offline.permit_problem(
            doc["permit"],
            listed["files"],
            uid=UID,
            key=PUBLIC,
            device_key=self.key(device).public,
            lifetime=self.settings.lifetime,
            now=time.time(),
        )
        assert problem is None
        payload = offline.read_permit(doc["permit"], UID, PUBLIC)
        assert payload is not None and doc["files"]["count"] == payload.count
        return payload, listed["files"], doc["permit"]

    def withdrawn(self, device: str = "attic") -> offline.Withdrawn:
        doc = read(self(device, OFFLINE + "/withdrawn"))
        assert schema.validate("offline-withdrawn", doc) == []
        found = offline.read_withdrawn(doc, UID, PUBLIC)
        assert found is not None
        return found


def test_who_has_a_permit() -> None:
    """L-27-1, L-27.1-2: not without a token, nor with one that no key binds; nor when its owner turned it off."""
    shelf = Shelf()
    shelf.pair("lea", "phone", bound=False)
    shelf.pair("lea", "cheats", scopes=("cheats",))
    hello = read(shelf("salon", "/.well-known/lantern"))
    assert schema.validate("handshake", hello) == []
    assert hello["features"]["offline"] == 1 and hello["offline"] == {"lifetime": 7 * DAY, "peers": True}
    for who in ("phone", "cheats"):
        hello = read(shelf(who, "/.well-known/lantern"))
        assert hello["features"]["offline"] == 0 and "offline" not in hello
        assert code(shelf(who, OFFLINE)) == "forbidden"
        assert code(shelf(who, OFFLINE + "/withdrawn")) == "forbidden"
    assert code(call(shelf.app, "GET", OFFLINE)) == "unauthorized"
    assert "offline" not in read(call(shelf.app, "GET", "/.well-known/lantern"))
    shelf.settings.on = False
    assert read(shelf("salon", "/.well-known/lantern"))["features"]["offline"] == 0
    assert shelf("salon", OFFLINE).status == 404
    with pytest.raises(ValueError, match="grant_seed"):
        make_lantern(offline=MemoryOffline())
    with pytest.raises(ValueError, match="lifetime"):
        shelf.settings.lifetime = 60


def test_only_what_the_device_may_read() -> None:
    """L-27.1-1, L-27.1-4, L-27.1-7, L-27.2-1: by its rating cap and its platform; one value for an account."""
    shelf = Shelf()
    whole, files, _ = shelf.permit("salon")
    capped, fewer, _ = shelf.permit("kid")
    assert set(fewer) < set(files)
    for sha in files:
        assert shelf("kid", f"{BASE}/grants/sha256/{sha}").status == (200 if sha in fewer else 404)
    assert set(shelf.permit("salon", "?platform=switch")[1]) < set(files)
    assert shelf("kid", f"{OFFLINE}/files/{whole.root}").status == 404
    assert shelf("salon", f"{OFFLINE}/files/{'0' * 64}").status == shelf("salon", f"{OFFLINE}/files/x").status == 404
    assert whole.account == capped.account != shelf.permit("attic")[0].account
    assert "lea" not in whole.account and whole.exp - whole.iat == 7 * DAY


def test_a_device_revoked() -> None:
    """L-27.3-1 to L-27.3-4: withdrawn at the next request, once, and forgotten when its permits have ended."""
    store = MemoryOffline()
    shelf = Shelf(store)
    payload = shelf.permit("salon")[0]
    kid = shelf.permit("kid")[0]
    before = shelf.withdrawn()
    assert (before.keys, before.files) == ({}, {})
    shelf.accounts.revoke(shelf.ids["salon"])
    now = shelf.withdrawn()
    name = signatures.keyid(shelf.key("salon").public)
    assert list(now.keys) == [name] and now.files == {} and now.iat > before.iat
    assert now.ends(payload, "0" * 64) and not now.ends(kid, "0" * 64)
    assert shelf.withdrawn() == now
    for days, left in ((29, 1), (31, 0)):
        with store.changing() as state:
            state.forget_withdrawn(int(time.time()), int(time.time()) + (days - 30) * DAY)
            assert len(state.withdrawn().keys) == left


@pytest.mark.parametrize("how", ["frozen", "deleted", "scope", "cap"])
def test_a_right_taken_from_an_account(how: str) -> None:
    """L-27.3-1: whatever took it away."""
    shelf = Shelf()
    first = shelf.permit("salon")[0]
    attic = shelf.permit("attic")[0]
    if how == "frozen":
        shelf.accounts.update_user("lea", state="frozen")
    elif how == "deleted":
        shelf.app.delete_account("lea")
    elif how == "scope":
        shelf.accounts.update_user("lea", scopes=("cheats",))
    else:
        shelf.accounts.update_user("lea", rating_cap=RatingCap(age=3))
    found = shelf.withdrawn()
    assert found.ends(first, "0" * 64) and not found.ends(attic, "0" * 64)
    if how == "cap":
        again = shelf.permit("salon")[0]
        assert not found.ends(again, "0" * 64) and again.count < first.count  # L-27.3-3
    if how == "deleted":
        shelf.accounts.create_user("lea", ("library",))
        shelf.pair("lea", "new")
        assert shelf.permit("new")[0].account != first.account


def test_a_file_that_leaves_and_comes_back() -> None:
    """L-27.3-1 to L-27.3-3: the file is withdrawn for all, and the next permit is later."""
    shelf = Shelf()
    first, files, _ = shelf.permit("salon")
    apps = shelf.library.apps()
    gone = next(a for a in apps if sum(b.sha256 == a.sha256 for b in apps) == 1 and a.size)
    away = {gone.sha256}
    whole = shelf.library.apps
    shelf.app.offline_away = lambda: away
    shelf.library.apps = lambda *a, **k: [x for x in whole(*a, **k) if x.sha256 != gone.sha256]  # type: ignore[method-assign]
    assert shelf.withdrawn().files == {}  # its disk was unplugged: nothing is withdrawn for that
    shelf.app.offline_away = lambda: None  # a scan is under way: what is held is not known
    assert shelf("salon", OFFLINE).status == 503
    shelf.app.offline_away = None
    found = shelf.withdrawn()
    assert list(found.files) == [gone.sha256] and not found.keys
    assert found.ends(first, gone.sha256) and not found.ends(first, next(f for f in files if f != gone.sha256))
    del shelf.library.apps
    later = shelf.permit("salon")[0]
    assert later.root == first.root and not shelf.withdrawn().ends(later, gone.sha256)


def test_what_was_signed_outlives_a_restart(tmp_path: Path) -> None:
    """L-27.3-2"""
    path = tmp_path / "offline.db"
    with SqliteOffline(path) as store:
        shelf = Shelf(store)
        first = shelf.permit("salon")[0]
        shelf.accounts.revoke(shelf.ids["salon"])
    with SqliteOffline(path) as store:
        shelf.app.permits.store = store  # type: ignore[union-attr]
        found = shelf.withdrawn()
    assert found.ends(first, "0" * 64)
    with SqliteOffline(path) as store:
        shelf.app.permits.store = store  # type: ignore[union-attr]
        assert shelf.withdrawn() == found


def test_a_shorter_lifetime_forgets_no_permit() -> None:
    """L-27.3-1: a permit replaced by a shorter one is followed until its own end."""
    store = MemoryOffline()
    shelf = Shelf(store)
    shelf.settings.lifetime = 30 * DAY
    long = shelf.permit("salon")[0]
    shelf.settings.lifetime = 3600
    assert shelf.permit("salon")[0].exp < long.exp
    with store.changing() as state:
        (followed,) = state.permits()
    assert followed.exp == long.exp


def test_the_same_device_keeps_a_permit_for_each_platform() -> None:
    shelf = Shelf()
    one, two = shelf.permit("salon", "?platform=switch")[0], shelf.permit("salon", "?platform=3ds")[0]
    assert one.root != two.root
    for root in (one.root, two.root):
        assert shelf("salon", f"{OFFLINE}/files/{root}").status == 200


def test_a_console_asks_for_its_card() -> None:
    """L-27.5-1 to L-27.5-4"""
    shelf, card = Shelf(), OFFLINE + "/card"
    body = {"schema": 1, "peer": PEER, "spki": SPKI}
    for _ in range(2):
        doc = read(shelf("salon", card, "PUT", body))
        assert schema.validate("offline-card", doc) == []
        assert offline.vouched_for(doc["card"], uid=UID, key=PUBLIC, peer=PEER, presented=SPKI, now=time.time())
        assert not offline.vouched_for(
            doc["card"], uid=UID, key=PUBLIC, peer=PEER, presented=SPKI, now=time.time() + 8 * DAY
        )
    stolen = shelf("attic", card, "PUT", body)
    assert stolen.status == 409 and b"salon" not in stolen.body and b"lea" not in stolen.body
    for wrong in ({"peer": "me"}, {"spki": "77AB"}, {"spki": SPKI.upper()}, {"peer": None}):
        assert shelf("salon", card, "PUT", {**body, **wrong}).status == 400
    for who in ("attic", "salon", "salon"):
        assert shelf(who, card, "DELETE").status == 204
    assert shelf("attic", card, "PUT", body).status == 200
    shelf.settings.peers = False
    assert shelf("attic", card, "PUT", body).status == 403


def test_the_mirrors_named() -> None:
    """L-27.1-5, L-19.7-4: over HTTPS alone, one at home for who is at home; one that is wrong costs nothing else."""
    named = [
        OfflineSource("http://192.0.2.4/lantern"),
        OfflineSource("https://north.example.org/lantern", SPKI),
        OfflineSource("https://south.example.org/lantern", "nope"),
        OfflineSource("https://192.168.1.9/lantern"),
    ]
    asked: list[MirrorQuery] = []

    def mirrors(query: MirrorQuery) -> list[OfflineSource]:
        asked.append(query)
        return named

    shelf = Shelf(offline_mirrors=mirrors)
    north: dict[str, Any] = {"url": "https://north.example.org/lantern", "spki": SPKI}
    assert read(shelf("salon", OFFLINE + "?platform=switch"))["mirrors"] == [north]
    assert asked[0].platform == "switch" and asked[0].address == "192.0.2.7"
    near = read(shelf("salon", OFFLINE, remote="192.168.1.20"))["mirrors"]
    assert near == [north, {"url": "https://192.168.1.9/lantern"}]
    named[:] = [None]  # type: ignore[list-item]
    assert "mirrors" not in read(shelf("salon", OFFLINE))


def test_a_permit_asked_as_its_account_goes() -> None:
    """L-5.7-7, L-27.1-4, L-27.3-1: it opens nothing, and the next account of that name is another."""
    shelf, answers = Shelf(), []
    held = Held(shelf.accounts, "lea")
    writer = threading.Thread(target=lambda: answers.append(shelf("salon", OFFLINE)), daemon=True)
    writer.start()
    assert held.reached.wait(10)
    eraser = threading.Thread(target=lambda: shelf.app.delete_account("lea"), daemon=True)
    eraser.start()
    eraser.join(0.3)
    held.let_go.set()
    for thread in (writer, eraser):
        thread.join(10)
        assert not thread.is_alive()
    (r,) = answers
    assert r.status == 200
    old = offline.read_permit(read(r)["permit"], UID, PUBLIC)  # it had begun: it ends as it would have
    assert old is not None and old.count == 0
    shelf.accounts.create_user("lea", ("library",))
    shelf.pair("lea", "salon")
    assert shelf.permit("salon")[0].account != old.account


def test_what_is_read_before_a_change_withdraws_nothing_new() -> None:
    """A holder's question that began before a console was paired, or a game added, does not take back its permit."""
    shelf = Shelf()
    app = shelf.app
    assert app.permits is not None
    rights = app._rights
    others: list[threading.Thread] = []

    def pairs() -> None:
        shelf.pair("lea", "new")
        shelf.permit("new")

    def slow() -> Any:
        found = rights()
        if not others:  # meanwhile, another request: served whole now, if nothing makes it wait
            others.append(threading.Thread(target=pairs, daemon=True))
            others[0].start()
            others[0].join(0.3)
        return found

    app._rights = slow  # type: ignore[method-assign]
    assert shelf.withdrawn().keys == {}
    others[0].join(10)
    assert shelf.withdrawn().keys == {} and not others[0].is_alive()


def test_each_list_is_compared_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A file added changes what every device may read: that is no work at each question of a holder."""
    store = MemoryOffline()
    shelf = Shelf(store)
    shelf.permit("salon")
    shelf.permit("attic")
    shelf.library.add_app_file(
        data=b"a new game",
        platform="switch",
        title_id="0100AB1200090000",
        app_id="0100AB1200090000",
        type="base",
        version_code=0,
        version_name="1.0.0",
        name="Zephyr Cove",
        format="nsp",
        added="2026-12-20T12:00:00Z",
    )
    read_lists: list[str] = []
    files = store.files

    def counted(root: str) -> list[str]:
        read_lists.append(root)
        return files(root)

    monkeypatch.setattr(store, "files", counted)
    for _ in range(3):
        assert shelf.withdrawn().files == {}
    assert len(read_lists) == 1


def test_a_list_cut_short_forgets_no_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """L-27.3-1: a file of an earlier permit, past the 100,000 of the new one, is still followed."""
    store = MemoryOffline()
    shelf = Shelf(store)
    whole = shelf.permit("salon")[1]
    monkeypatch.setattr(server_offline, "FILES_LIMIT", 3)
    assert shelf.permit("salon")[1] == whole[:3]
    with store.changing() as state:
        assert {f for p in state.permits() for f in state.files(p.root)} == set(whole)


def test_a_request_refused_fills_no_memory() -> None:
    """L-27.4-8: the nonces of what is not served are not remembered, and the answer is the same."""
    shelf = Shelf()
    permit, files, text = shelf.permit("salon")
    shelf.accounts.revoke(shelf.ids["salon"])
    nonces = signatures.NonceCache(600, limit=1)
    listed = read(shelf("attic", OFFLINE + "/withdrawn"))
    holder = Holder(UID, PUBLIC, lambda: (200, listed, None), spki=SPKI, nonces=nonces)
    kept = offline.KeptPermit(UID, PUBLIC, text, tuple(files), permit.exp, permit.iat, permit.root, permit.account)
    uri = f"https://north.example.org/lantern/v1/blobs/sha256/{files[0]}"
    for _ in range(3):
        headers = Headers(kept.headers(shelf.key("salon"), files[0], "GET", uri, SPKI))
        assert holder.why_not("GET", uri, headers, files[0]) == "withdrawn"
