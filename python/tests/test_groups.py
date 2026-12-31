"""One account's devices together (SPEC.md § 28): the group key and what a reader concludes (vectors/groups.json),
the server's letterbox, and two consoles through it."""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import make_lantern, serve
from fakes import FakeTransport, doc, hello
from lantern import e2e, groups, schema
from lantern.asks import services_plan
from lantern.client import LanternClient
from lantern.errors import Forbidden, LanternError
from lantern.server import LanternApp, MemoryGroups, SqliteGroups
from lantern.signatures import DeviceKey
from test_account_messages import Shelf
from test_server_auth import call
from test_server_auth import doc as read

VECTORS: dict[str, Any] = json.loads((Path(SPEC) / "vectors" / "groups.json").read_text(encoding="utf-8"))
HOMEBREW = "org.example.frostline"
SAVE_KEY = e2e.SaveKey(bytes(range(32)))
KEY = groups.GroupKey.from_save_key(SAVE_KEY, HOMEBREW)
SCOPES = ("library", "saves", "groups")
needs_crypto = pytest.mark.skipif(not e2e.available(), reason="sealing needs the crypto extra")


def key_of(case: dict[str, Any]) -> groups.GroupKey:
    return groups.GroupKey.from_save_key(e2e.SaveKey(bytes.fromhex(case["save_key"])), case["homebrew"])


@pytest.mark.parametrize("case", VECTORS["keys"])
def test_the_group_key(case: dict[str, Any]) -> None:
    key = key_of(case)
    assert (key.key.hex(), key.key_id) == (case["group_key"], case["key_id"])
    assert case["group_key"] not in repr(key)


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["sealed"], ids=lambda c: c["name"])
def test_a_sealed_document(case: dict[str, Any]) -> None:
    """L-28-18, and the plaintext as this library writes it."""
    key = key_of(case)
    plain = case["plaintext"].encode()
    sent = key.seal(case["device_id"], case["document"], case["seq"], plain, nonce=bytes.fromhex(case["nonce"]))
    assert base64.b64encode(sent.sealed).decode() == case["sealed"]
    assert key.open_text(case["device_id"], case["document"], case["seq"], case["sealed"]) == plain
    assert groups.key_id_of(sent.sealed) == key.key_id
    said = json.loads(plain)
    mine = (
        groups.presence(said["member"], said["every"])
        if "every" in said
        else groups.document(said["member"], said["doc"])
    )
    assert mine == plain
    read_back = groups.read_plaintext(case["document"], plain)
    assert read_back == groups.Plaintext(said["member"], said.get("every"), said.get("doc"))


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["refused"], ids=lambda c: c["name"])
def test_what_does_not_open(case: dict[str, Any]) -> None:
    """L-28-18"""
    with pytest.raises(e2e.RefusedBackup):
        key_of(case).open_text(case["device_id"], case["document"], case["seq"], case["sealed"])


@needs_crypto
def test_a_new_nonce_each_time() -> None:
    """L-28-16"""
    one, two = (KEY.seal("d_1", "state", 1, b"{}") for _ in range(2))
    assert one.sealed[16:40] != two.sealed[16:40]


@pytest.mark.parametrize(
    "plain",
    [
        b"not json",
        b'{"schema":2,"member":"a1","doc":null}',  # L-28-20
        b'{"schema":1,"member":"A B","doc":null}',
        b'{"schema":1,"member":"a1"}',
        b'{"schema":1,"member":"a1","doc":3}',
    ],
)
def test_a_document_read_as_absent(plain: bytes) -> None:
    assert groups.read_plaintext("state", plain) is None


def test_what_a_reader_concludes() -> None:
    """L-28-21, L-28-22, L-28-24, L-28-26 to L-28-28, L-28-31, L-28-33, L-28-34, L-28-40"""
    for c in VECTORS["takes"]:
        assert groups.takes(c["highest"], c["seq"]) == c["takes"], c["name"]
    for c in VECTORS["seqs"]:
        assert groups.next_seq(c["last"], c["now"]) == c["seq"], c["name"]
    for c in VECTORS["aways"]:
        assert groups.is_away(c["every"], c["quiet"]) == c["away"], c["name"]
    for c in VECTORS["resends"]:
        assert groups.to_resend(c["sent"], c["listed"]) == c["again"], c["name"]
    for c in VECTORS["answers"]:
        said = groups.read_answer(c["status"], c["code"], took_part=c["took_part"], offered=c["offered"])
        assert said == c["is"], c["name"]
    for c in VECTORS["members"]:
        did = groups.judge_member(c["confirmed"], c["devices"], c["own"], c["member"], c["device_id"])
        assert did == c["does"], c["name"]
    for c in VECTORS["minutes"]:
        assert groups.day_count(c["taken"], *c["told"]) == c["keeps"], c["name"]


class Home(Shelf):
    """`lea` with two consoles bound to their keys, `noa` with one, a token without a key."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.keys: dict[str, DeviceKey] = {}
        for name in ("lea", "noa"):
            self.accounts.update_user(name, scopes=SCOPES)
        for user, device in (("lea", "salon"), ("lea", "kid"), ("noa", "noas")):
            self.keys[device] = DeviceKey.generate()
            self.pair(user, device, SCOPES, key=self.keys[device].public)

    def client(self, url: str, device: str) -> LanternClient:
        client = LanternClient(url, token=self.tokens[device], key=self.keys[device])
        client.handshake()
        return client


@pytest.fixture(params=["memory", "sqlite"])
def home(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Home]:
    store = MemoryGroups() if request.param == "memory" else SqliteGroups(tmp_path / "groups.db")
    yield Home(groups=store)
    if isinstance(store, SqliteGroups):
        store.close()


def sealed(client_key: groups.GroupKey, device: str, seq: int, name: str = "presence") -> groups.SealedDocument:
    plain = groups.presence("a1", 60) if name == "presence" else groups.document("a1", {"schema": 1, "used_min": 42})
    return client_key.seal(device, name, seq, plain)


@needs_crypto
def test_two_consoles(home: Home) -> None:
    """L-28-6, L-28-7, L-28-8: each takes what the other left, since what it last read."""
    pytest.importorskip("flask")
    with (
        serve("flask", home.app) as url,
        home.client(url, "salon") as salon,
        home.client(url, "kid") as kid,
        home.client(url, "noas") as noas,
    ):
        assert salon.offers("groups") and salon.core.groups_open()
        first = salon.group_exchange(HOMEBREW)
        (me,) = first.devices
        assert me.current and me.documents == []
        salon_id = me.device_id
        sent = [sealed(KEY, salon_id, 100), sealed(KEY, salon_id, 101, "day")]
        answer = salon.group_exchange(HOMEBREW, sent, since=first.since)
        assert schema.validate("group-exchange", answer.to_json()) == []
        assert {d.name: (d.seq, d.sealed) for d in answer.devices[0].documents} == {
            "presence": (100, None),
            "day": (101, None),
        }
        taken = kid.group_exchange(HOMEBREW)
        other = taken.devices[1]
        assert other.device_id == salon_id and other.seen and not other.current
        opened = {
            d.name: groups.read_plaintext(d.name, KEY.open_text(salon_id, d.name, d.seq, d.sealed or ""))
            for d in other.documents
        }
        assert opened["presence"] == groups.Plaintext("a1", every=60)
        assert opened["day"] == groups.Plaintext("a1", doc={"schema": 1, "used_min": 42})
        # Nothing new since: listed, without documents. An older turn is ignored, not refused.
        salon.group_exchange(HOMEBREW, [sealed(KEY, salon_id, 99)])
        again = kid.group_exchange(HOMEBREW, since=taken.since)
        assert again.devices[1].documents == []
        salon.group_exchange(HOMEBREW, [sealed(KEY, salon_id, 102)])
        assert [d.seq for d in kid.group_exchange(HOMEBREW, since=taken.since).devices[1].documents] == [102]
        assert len(kid.group_exchange(HOMEBREW, since="g_999999").devices[1].documents) == 2  # unknown: all
        assert len(noas.group_exchange(HOMEBREW).devices) == 1  # another account's
        salon.group_leave(HOMEBREW)
        assert len(kid.group_exchange(HOMEBREW).devices) == 1
        salon.group_exchange(HOMEBREW, [sealed(KEY, salon_id, 103)])
        kid.group_erase(HOMEBREW)
        (left,) = salon.group_exchange(HOMEBREW).devices
        assert left.documents == []


def test_who_is_offered_it(home: Home) -> None:
    """L-28-1, L-28-2: the scope, a token bound to a key, a store, and the save key's family."""
    home.pair("lea", "bearer", SCOPES)
    assert read(home("bearer", "GET", ""))["features"]["groups"] == 0
    assert read(home("bearer", "POST", f"/groups/{HOMEBREW}", {"schema": 1, "documents": []}))["code"] == "forbidden"
    assert make_lantern(accounts=home.accounts, groups=None).offered("groups") is False
    assert make_lantern(accounts=home.accounts, encrypted_saves=False).offered("groups") is False
    with pytest.raises(ValueError, match="accounts"):
        make_lantern(groups=MemoryGroups())


@needs_crypto
def test_the_owner_and_the_accesses(home: Home) -> None:
    """L-28-5, L-28-12: closed to new ones, a device signed out, an account deleted, the family turned off."""
    pytest.importorskip("flask")
    app: LanternApp = home.app
    store = app.groups
    assert store is not None
    with (
        serve("flask", app) as url,
        home.client(url, "salon") as salon,
        home.client(url, "kid") as kid,
        home.client(url, "noas") as noas,
    ):
        for client in (salon, kid, noas):
            device = client.group_exchange(HOMEBREW).devices[0].device_id
            if client is not noas:
                client.group_exchange(HOMEBREW, [sealed(KEY, device, 1)])
        app.groups_new = False
        noas.handshake()
        assert not noas.core.groups_open()
        assert noas.hello is not None and noas.hello.limits is not None and noas.hello.limits.groups_new is False
        device = noas.group_exchange(HOMEBREW).devices[0].device_id  # it still reads
        with pytest.raises(Forbidden):
            noas.group_exchange(HOMEBREW, [sealed(KEY, device, 1)])
        salon_id = salon.group_exchange(HOMEBREW).devices[0].device_id
        salon.group_exchange(HOMEBREW, [sealed(KEY, salon_id, 2)])  # one that takes part goes on
        assert app.revoke_device(home.ids["salon"])
        assert [d.device for d in store.documents("lea")] == [home.ids["kid"]]
        app.groups_on = False
        assert store.users() == set() and not app.offered("groups")
        app.groups_on = True
        app.groups_new = True
        kid.group_exchange(HOMEBREW, [sealed(KEY, home.ids["kid"], 3)])
        app.delete_account("lea")
        assert store.users() == set()


@needs_crypto
def test_the_limits(home: Home) -> None:
    """L-28-9, L-28-10: 16 names, 8 homebrews, 16,384 bytes, and nothing in clear."""
    pytest.importorskip("flask")
    with serve("flask", home.app) as url, home.client(url, "salon") as salon:
        device = salon.group_exchange(HOMEBREW).devices[0].device_id
        salon.group_exchange(HOMEBREW, [sealed(KEY, device, 1, f"n{i}") for i in range(16)])
        with pytest.raises(LanternError, match="16"):
            salon.group_exchange(HOMEBREW, [sealed(KEY, device, 1, "one_more")])
        for i in range(7):
            other = f"org.example.frostline-{i}"
            key = groups.GroupKey.from_save_key(SAVE_KEY, other)
            salon.group_exchange(other, [sealed(key, device, 1)])
        ninth = groups.GroupKey.from_save_key(SAVE_KEY, "org.example.ninth")
        with pytest.raises(LanternError, match="8 homebrews"):
            salon.group_exchange(ninth.homebrew, [sealed(ninth, device, 1)])
        with pytest.raises(ValueError, match="not sealed"):
            salon.group_exchange(HOMEBREW, [groups.SealedDocument("state", 1, b"{" * 60)])
        with pytest.raises(ValueError, match="bytes at most"):
            KEY.seal(device, "state", 1, bytes(16384))
    with pytest.raises(ValueError, match="homebrew"):
        salon.core.group_path("../x")


def test_a_client_of_a_server_without_it() -> None:
    """L-28-2"""
    with LanternClient(
        "https://shelf.example.org", token="et_t", transport=FakeTransport(lambda r: doc(200, hello()))
    ) as client:
        client.handshake()
        with pytest.raises(LanternError, match="groups"):
            client.group_exchange(HOMEBREW)
        with pytest.raises(LanternError, match="groups"):
            client.group_leave(HOMEBREW)


def test_a_service_off_until_proposed() -> None:
    """L-5.12-1: proposed or left optional, never required."""
    home = Home(groups=MemoryGroups())
    assert home.app.services_asked() == ([], [])
    home.app.services = {"groups": "proposed"}
    assert home.app.services_asked() == ([], ["groups"])
    hello_doc = read(call_hello(home.app))
    assert hello_doc["asks"]["services"] == {"required": [], "proposed": ["groups"]}
    assert services_plan(hello_doc["asks"], offers=("groups",)).pair
    with pytest.raises(ValueError, match="never required"):
        home.app.services = {"groups": "required"}


def call_hello(app: LanternApp) -> Any:
    return call(app, "GET", "/.well-known/lantern")
