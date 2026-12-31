"""An app's own backups (SPEC.md § 9.5): the vectors of lantern-app-e2e-1, the server called directly, its stores,
and both clients over HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import hashlib
import io
import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_KEY, DEMO_TOKEN, UID, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport, hello
from fakes import doc as answer_doc
from lantern import IntegrityError, LanternError, e2e
from lantern.client import AsyncLanternClient, LanternClient
from lantern.client.transport import Request
from lantern.digest import format_digest
from lantern.http import Headers
from lantern.server import (
    AppBackupLimits,
    FileAppBackups,
    LanternApp,
    MemoryAppBackups,
    ServerRequest,
    ServerResponse,
)
from lantern.server.http import ProblemError
from test_conformance import free_udp, suite
from test_requirements import sent, spellings
from test_server_auth import BASE, code
from test_server_auth import doc as read

VECTORS: Any = json.loads((SPEC / "vectors" / "app-backups.json").read_text(encoding="utf-8"))
FROSTLINE, LAMP = "org.example.frostline", "org.example.lamp"
needs_crypto = pytest.mark.skipif(not e2e.available(), reason="encrypted backups need the crypto extra")
KEY_ID = "0a1b2c3d4e5f6071"
APPS = ("library", "app_backups")


def content_of(case: dict[str, Any]) -> bytes:
    c = case["content"]
    return bytes.fromhex(c) if isinstance(c, str) else bytes(i % 251 for i in range(c["size"]))


def looks_sealed(mark: int = 0, size: int = 200, key_id: str = KEY_ID) -> bytes:
    """What a server takes for an encrypted backup: it can check no more than its first bytes."""
    return b"LTNAPP01" + bytes.fromhex(key_id) + bytes([mark]) * (size - 16)


# The scheme, by the vectors.


@pytest.mark.parametrize("case", VECTORS["wrapping"], ids=lambda c: f"{c['key_id'][:4]}-{c['homebrew']}")
def test_the_wrapping_key_of_each_homebrew(case: dict[str, Any]) -> None:
    key = e2e.SaveKey(bytes.fromhex(case["save_key"]))
    assert key.key_id == case["key_id"]
    assert key.app_wrapping_key(case["homebrew"]).hex() == case["wrapping_key"]
    assert key.app_wrapping_key(case["homebrew"]) != key.wrapping_key


def test_the_constants() -> None:
    assert (VECTORS["magic"].encode(), VECTORS["chunk"], VECTORS["header"]) == (e2e.APP_MAGIC, e2e.CHUNK, e2e.HEADER)


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["backups"], ids=lambda c: c["name"])
def test_the_backups_of_the_vectors(case: dict[str, Any]) -> None:
    key, homebrew, content = e2e.SaveKey(bytes.fromhex(case["save_key"])), case["homebrew"], content_of(case)
    header = e2e.make_header(key, bytes.fromhex(case["file_key"]), bytes.fromhex(case["wrap_nonce"]), homebrew=homebrew)
    assert header.hex() == case["header"]
    data = e2e.encrypt(key, content, header=header, homebrew=homebrew)
    assert (len(data), hashlib.sha256(data).hexdigest()) == (case["size"], case["sha256"])
    if "encrypted" in case:
        assert data.hex() == case["encrypted"]
    step = e2e.CHUNK + e2e.TAG
    chunks = [data[i : i + step] for i in range(e2e.HEADER, len(data), step)]
    assert [c[-e2e.TAG :].hex() for c in chunks] == case["chunk_tags"]
    assert e2e.key_id_of(data, app=True) == key.key_id
    assert e2e.decrypt(key, data, homebrew=homebrew) == content


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["refused"], ids=lambda c: c["name"])
def test_what_a_reader_refuses(case: dict[str, Any]) -> None:
    """L-9.4-1"""
    out: list[bytes] = []
    with pytest.raises(e2e.RefusedBackup):
        e2e.decrypt_stream(
            e2e.SaveKey(bytes.fromhex(case["save_key"])),
            io.BytesIO(bytes.fromhex(case["data"])),
            out.append,
            homebrew=case["homebrew"],
        )
    assert out == []


@needs_crypto
def test_an_apps_backup_is_no_save_and_no_other_apps() -> None:
    """L-9.4-3: and a new file key and nonce for each."""
    key = e2e.SaveKey.generate()
    one, two = (e2e.encrypt(key, b"play history", homebrew=FROSTLINE) for _ in range(2))
    assert one[:16] == two[:16] and one[16:88] != two[16:88]
    with pytest.raises(e2e.RefusedBackup, match="LTNE2E01"):
        e2e.decrypt(key, one)
    with pytest.raises(e2e.RefusedBackup, match="another homebrew"):
        e2e.decrypt(key, one, homebrew=LAMP)
    for bad in ("frostline", "org.example.Frost line", ""):
        with pytest.raises(ValueError, match="not a homebrew id"):
            e2e.encrypt(key, b"x", homebrew=bad)
    assert e2e.encryption_header(key.key_id, app=True) == f"lantern-app-e2e-1; key_id={key.key_id}"


# The server.


class Shelf:
    """A server with two accounts that hold the scope, `lea` (two consoles) and `noa`, and `sam`, who has saves
    but not this scope."""

    def __init__(self, **options: Any) -> None:
        self.accounts = demo_accounts()
        self.app = make_lantern(build_library(), accounts=self.accounts, **options)
        self.tokens: dict[str, str] = {}
        self.ids: dict[str, str] = {}
        for user, device, scopes in (
            ("lea", "lea", APPS),
            ("lea", "lea-2", APPS),
            ("noa", "noa", APPS),
            ("sam", "sam", ("library", "saves", "admin")),
        ):
            if self.accounts.user(user) is None:
                self.accounts.create_user(user, scopes)
            self.tokens[device], made = self.accounts.issue(user, device, scopes)
            self.ids[device] = made.id

    def __call__(
        self, who: str | None, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None
    ) -> ServerResponse:
        path, _, query = path.partition("?")
        h = Headers({"Host": "lantern.example.org", **(headers or {})})
        if who is not None:
            h["Authorization"] = f"Bearer {self.tokens[who]}"
        params = dict(p.split("=", 1) for p in query.split("&") if p)
        return self.app.handle(
            ServerRequest(method, BASE + path, params, h, body, scheme="https", target=BASE + path, remote="192.0.2.7")
        )

    def send(
        self, who: str, data: bytes, homebrew: str = FROSTLINE, platform: str = "switch", **changes: Any
    ) -> ServerResponse:
        headers: dict[str, str | None] = {
            "Content-Type": "application/octet-stream",
            "Content-Digest": format_digest(hashlib.sha256(data).hexdigest()),
            "Lantern-Save-Encryption": f"lantern-app-e2e-1; key_id={KEY_ID}",
            "Lantern-Platform": platform,
            **{k.replace("_", "-"): v for k, v in changes.items()},
        }
        return self(who, "POST", f"/app-backups/{homebrew}", data, {k: v for k, v in headers.items() if v is not None})

    def ids_of(self, who: str, query: str = "") -> list[str]:
        r = self(who, "GET", "/app-backups" + query)
        assert r.status == 200
        return [i["backup_id"] for i in read(r)["items"]]

    def hello(self, who: str | None) -> Any:
        headers = {"Host": "lantern.example.org"}
        if who is not None:
            headers["Authorization"] = f"Bearer {self.tokens[who]}"
        r = self.app.handle(
            ServerRequest(
                "GET",
                "/.well-known/lantern",
                {},
                Headers(
                    {"Host": "lantern.example.org"} | ({"Authorization": f"Bearer {self.tokens[who]}"} if who else {})
                ),
                b"",
                scheme="https",
                target="/.well-known/lantern",
                remote="192.0.2.7",
            )
        )
        return read(r)


def test_off_until_its_owner_turns_it_on() -> None:
    """L-9.5-1"""
    shelf = Shelf(app_backups_mode="off")
    assert LanternApp(build_library(), uid=UID, name="S", accounts=demo_accounts()).app_backups_mode == "off"
    assert shelf.hello("lea")["features"].get("app_backups", 0) == 0
    assert "app_backup_size" not in shelf.hello("lea").get("limits", {})
    assert shelf.send("lea", looks_sealed()).status == 404
    assert shelf("lea", "GET", "/app-backups").status == 404

    shelf.app.app_backups_mode = "open"
    assert shelf.hello("lea")["features"]["app_backups"] == 1
    kept = read(shelf.send("lea", looks_sealed()))["backup_id"]

    shelf.app.app_backups_mode = "off"  # what was kept is no longer given, and is not erased
    for method, path in (("GET", "/app-backups"), ("GET", f"/app-backups/{FROSTLINE}/{kept}")):
        assert shelf("lea", method, path).status == 404
    shelf.app.app_backups_mode = "open"
    assert shelf.ids_of("lea") == [kept]


def test_the_scope_saves_does_not_give_it() -> None:
    """L-9.5-1"""
    shelf = Shelf()
    for who in ("sam", None):
        said = shelf.hello(who)
        assert said["features"].get("app_backups", 0) == 0
        assert not {"app_backup_size", "app_backups_kept", "app_backups_new"} & set(said.get("limits", {}))
    assert shelf("sam", "GET", "/app-backups").status == 403
    assert shelf(None, "GET", "/app-backups").status == 401


def test_the_limits_it_gives() -> None:
    """L-9.5-7"""
    shelf = Shelf(app_backup_limits=AppBackupLimits(size=1 << 20, kept=3))
    limits = shelf.hello("lea")["limits"]
    assert (limits["app_backup_size"], limits["app_backups_kept"]) == (1 << 20, 3)
    assert "app_backups_new" not in limits
    assert shelf.app.body_limit >= 1 << 20
    assert shelf.send("lea", looks_sealed(size=1 << 20)).status == 201
    r = shelf.send("lea", looks_sealed(size=(1 << 20) + 1))
    assert r.status == 413 and code(r) == "too_large"
    bads: tuple[dict[str, int], ...] = ({"size": 1000}, {"size": 65 << 20}, {"kept": 0}, {"total": 1 << 20})
    for bad in bads:
        with pytest.raises(ValueError, match="app backup limits"):
            AppBackupLimits(**bad)


def test_an_entry_says_no_more_than_the_specification() -> None:
    """L-9.5-8"""
    shelf = Shelf()
    data = looks_sealed(1)
    r = shelf.send("lea", data)
    assert r.status == 201
    entry = read(r)
    made = entry.pop("created")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", made)
    assert entry == {
        "schema": 1,
        "platform": "switch",
        "homebrew": FROSTLINE,
        "backup_id": entry["backup_id"],
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "device": "lea",
        "device_id": shelf.ids["lea"],
        "encryption": {"scheme": "lantern-app-e2e-1", "key_id": KEY_ID},
    }
    got = shelf("lea", "GET", f"/app-backups/{FROSTLINE}/{entry['backup_id']}")
    assert got.status == 200 and got.headers["Content-Type"] == "application/octet-stream"
    assert b"".join(got.body if not isinstance(got.body, bytes) else [got.body]) == data


def test_what_is_not_encrypted_is_refused_and_not_kept() -> None:
    """L-9.5-5, L-9.5-6: and the answer does not say back what was sent."""
    shelf = Shelf()
    clear = b'{"history": "Mira played Frostline for nine hours"}' * 4
    good = looks_sealed()
    for answer in (
        shelf.send("lea", clear),
        shelf.send("lea", good, Lantern_Save_Encryption=None),
        shelf.send("lea", good, Lantern_Save_Encryption=f"lantern-save-e2e-1; key_id={KEY_ID}"),
        shelf.send("lea", good, Lantern_Save_Encryption="lantern-app-e2e-1"),
        shelf.send("lea", good, Lantern_Save_Encryption="lantern-app-e2e-1; key_id=nine hours"),
        shelf.send("lea", good, Lantern_Save_Encryption="lantern-app-e2e-1; key_id=ffffffffffffffff"),
        shelf.send("lea", b"LTNE2E01" + good[8:]),
        shelf.send("lea", good[:103]),
        shelf.send("lea", b""),
        shelf.send("lea", good, Content_Digest=None),
        shelf.send("lea", good, Content_Digest="md5=:AAAA:"),
        shelf.send("lea", good, homebrew="frostline"),
        shelf.send("lea", good, platform=""),
    ):
        assert answer.status == 400, answer.body
        assert isinstance(answer.body, bytes) and b"nine hours" not in answer.body
    wrong = shelf.send("lea", good, Content_Digest=format_digest("0" * 64))
    assert wrong.status == 422 and code(wrong) == "digest_mismatch"
    assert shelf.ids_of("lea") == []
    assert shelf.send("lea", good[:104]).status == 201


def test_the_same_bytes_again_are_the_same_backup() -> None:
    """L-9.5-9: for that homebrew, by that device, while they are kept."""
    shelf = Shelf()
    first = shelf.send("lea", looks_sealed())
    again = shelf.send("lea", looks_sealed())
    assert (first.status, again.status) == (201, 200) and read(first) == read(again)
    others = [
        shelf.send("lea", looks_sealed(), LAMP),
        shelf.send("lea-2", looks_sealed()),
        shelf.send("noa", looks_sealed()),
    ]
    assert [r.status for r in others] == [201, 201, 201]
    assert len(shelf.ids_of("lea")) == 3
    path = f"/app-backups/{FROSTLINE}/{read(first)['backup_id']}"
    assert shelf("lea", "DELETE", path).status == 204
    assert shelf.send("lea", looks_sealed()).status == 201


def test_the_oldest_of_one_homebrew_and_device_goes() -> None:
    """L-9.5-10"""
    shelf = Shelf(app_backup_limits=AppBackupLimits(kept=2))
    other = [
        read(shelf.send("lea", looks_sealed(9), LAMP))["backup_id"],
        read(shelf.send("lea-2", looks_sealed(9)))["backup_id"],
        read(shelf.send("lea", looks_sealed(9), platform="android"))["backup_id"],
    ]
    mine = [read(shelf.send("lea", looks_sealed(n)))["backup_id"] for n in range(4)]
    assert shelf.ids_of("lea") == [mine[3], mine[2], *reversed(other)]
    assert shelf("lea", "GET", f"/app-backups/{FROSTLINE}/{mine[0]}").status == 404


def test_an_account_that_is_full_loses_nothing() -> None:
    """L-9.5-10"""
    shelf = Shelf(app_backup_limits=AppBackupLimits(size=1 << 20, kept=2, total=(1 << 20) + 500))
    small = read(shelf.send("lea", looks_sealed(1), LAMP))["backup_id"]
    big = read(shelf.send("lea", looks_sealed(2, 1 << 20)))["backup_id"]
    r = shelf.send("lea", looks_sealed(3, 1000))
    assert r.status == 413 and code(r) == "too_large" and shelf.ids_of("lea") == [big, small]
    assert shelf.send("noa", looks_sealed(3, 1000)).status == 201  # another account's room is its own
    assert shelf.send("lea", looks_sealed(4, 200)).status == 201


def test_closed_to_new_ones() -> None:
    """L-9.5-22: what is there is still listed, given and erased."""
    shelf = Shelf()
    kept = [read(shelf.send("lea", looks_sealed(n)))["backup_id"] for n in range(2)]
    shelf.app.app_backups_mode = "closed"
    said = shelf.hello("lea")
    assert said["features"]["app_backups"] == 1 and said["limits"]["app_backups_new"] is False
    for data in (looks_sealed(7), looks_sealed(0), b"clear"):
        r = shelf.send("lea", data)
        assert r.status == 403 and code(r) == "forbidden"
    assert shelf.ids_of("lea") == kept[::-1]
    path = f"/app-backups/{FROSTLINE}/"
    assert shelf("lea", "GET", path + kept[0]).status == 200
    assert shelf("lea", "DELETE", path + kept[0]).status == 204
    assert shelf("lea", "DELETE", path[:-1]).status == 204
    assert shelf.ids_of("lea") == []


def test_no_one_elses_is_listed_given_or_erased() -> None:
    """L-9.5-4, L-9.5-11: an administrator's neither."""
    shelf = Shelf()
    mine = read(shelf.send("lea", looks_sealed()))["backup_id"]
    path = f"/app-backups/{FROSTLINE}/{mine}"
    assert shelf.ids_of("noa") == []
    assert shelf("noa", "GET", path).status == 404 and shelf("noa", "DELETE", path).status == 404
    assert shelf("noa", "DELETE", f"/app-backups/{FROSTLINE}").status == 204
    assert shelf("sam", "GET", path).status == 403
    assert shelf.ids_of("lea-2") == [mine]  # the account's own other console sees it
    assert shelf("lea", "GET", f"/app-backups/{LAMP}/{mine}").status == 404
    assert shelf("lea", "GET", path, headers={"Lantern-Platform": "android"}).status == 404
    assert shelf("lea-2", "DELETE", path).status == 204
    assert shelf("lea", "GET", path).status == 404 and shelf("lea", "DELETE", path).status == 404


def test_the_listing_and_erasing_a_homebrews() -> None:
    """L-9.5-4, L-9.5-11"""
    shelf = Shelf()
    ids = [read(shelf.send("lea", looks_sealed(n), LAMP if n % 2 else FROSTLINE))["backup_id"] for n in range(5)]
    android = read(shelf.send("lea", looks_sealed(9), platform="android"))["backup_id"]
    assert shelf.ids_of("lea") == [android, *reversed(ids)]
    assert shelf.ids_of("lea", f"?homebrew={LAMP}") == [ids[3], ids[1]]
    assert shelf.ids_of("lea", "?platform=android") == [android]
    assert shelf("lea", "GET", "/app-backups?homebrew=lamp").status == 400
    page = read(shelf("lea", "GET", "/app-backups?page_size=4"))
    assert page["total"] == 6 and len(page["items"]) == 4
    rest = shelf.ids_of("lea", f"?page_size=4&cursor={page['next']}")
    assert rest == [ids[1], ids[0]]
    assert shelf("lea", "GET", f"/app-backups?homebrew={LAMP}&cursor={page['next']}").status == 400
    erased = shelf("lea", "DELETE", f"/app-backups/{FROSTLINE}", headers={"Lantern-Platform": "switch"})
    assert erased.status == 204 and shelf.ids_of("lea") == [android, ids[3], ids[1]]
    assert shelf("lea", "DELETE", f"/app-backups/{FROSTLINE}").status == 204
    assert shelf("lea", "DELETE", f"/app-backups/{FROSTLINE}").status == 204  # none left: no error
    assert shelf.ids_of("lea") == [ids[3], ids[1]]


@pytest.mark.parametrize("mode", ["open", "closed", "off"])
def test_an_account_deleted_takes_them_along(mode: str) -> None:
    """L-5.7-6: also while the family is closed or off."""
    store = MemoryAppBackups()
    shelf = Shelf(app_backups=store)
    shelf.send("lea", looks_sealed())
    shelf.send("noa", looks_sealed())
    shelf.app.app_backups_mode = mode
    shelf.app.delete_account("lea")
    assert list(store.backups("lea")) == [] and len(store.backups("noa")) == 1


def test_the_options_of_the_server() -> None:
    library = build_library()
    with pytest.raises(ValueError, match="give accounts too"):
        LanternApp(library, uid=UID, name="S", app_backups=MemoryAppBackups())
    with pytest.raises(ValueError, match="needs app_backups"):
        LanternApp(library, uid=UID, name="S", accounts=demo_accounts(), app_backups_mode="open")
    app = LanternApp(library, uid=UID, name="S", accounts=demo_accounts(), app_backups=MemoryAppBackups())
    with pytest.raises(ValueError, match="off, open, closed"):
        app.app_backups_mode = "on"


# The store in a folder.


def test_the_folder_survives_a_restart_and_keeps_what_it_does_not_know(tmp_path: Path) -> None:
    folder = tmp_path / "apps"
    shelf = Shelf(app_backups=FileAppBackups(folder))
    first = read(shelf.send("lea", looks_sealed(1)))["backup_id"]
    index = folder / "index.json"
    doc = json.loads(index.read_text())
    assert doc["schema"] == 1 and (folder / "data" / first).read_bytes() == looks_sealed(1)
    doc["later"] = {"a": 1}
    doc["backups"][0]["colour"] = "amber"
    doc["backups"].append("not an entry")
    index.write_text(json.dumps(doc))

    store = FileAppBackups(folder)
    assert [b.entry.backup_id for b in store.backups("lea")] == [first]
    entry = store.backups("lea")[0].entry
    store.keep("lea", dataclasses.replace(entry, backup_id="b_second"), looks_sealed(2))
    doc = json.loads(index.read_text())
    assert doc["later"] == {"a": 1} and doc["backups"][0]["colour"] == "amber" and "not an entry" in doc["backups"]
    assert "colour" not in store.backups("lea")[0].entry.to_json()
    store.drop("lea", {first})
    assert [p.name for p in (folder / "data").iterdir()] == ["b_second"]
    store.drop("lea", {"b_second"})
    assert FileAppBackups(folder).index["count"] == 2  # an order is never given again


def test_an_index_of_a_newer_schema_is_never_written_over(tmp_path: Path) -> None:
    newer = json.dumps({"schema": 2, "backups": {"in": "another form"}})
    (tmp_path / "index.json").write_text(newer)
    store = FileAppBackups(tmp_path)
    assert list(store.backups("lea")) == [] and store.archive("lea", "b_1") is None
    shelf = Shelf(app_backups=store)
    assert shelf.send("lea", looks_sealed()).status == 503
    with pytest.raises(ProblemError):
        store.forget("lea")
    assert (tmp_path / "index.json").read_text() == newer and not (tmp_path / "data").exists()


@pytest.mark.parametrize("text", ["{", "[]", '{"schema": "1"}', '{"schema": true}'])
def test_an_index_that_is_none_is_said(text: str, tmp_path: Path) -> None:
    (tmp_path / "index.json").write_text(text)
    with pytest.raises(LanternError, match=r"index\.json"):
        FileAppBackups(tmp_path)


def test_a_backup_whose_bytes_are_gone_gives_404(tmp_path: Path) -> None:
    shelf = Shelf(app_backups=FileAppBackups(tmp_path))
    kept = read(shelf.send("lea", looks_sealed()))["backup_id"]
    (tmp_path / "data" / kept).unlink()
    assert shelf("lea", "GET", f"/app-backups/{FROSTLINE}/{kept}").status == 404


# The clients.


def fake_server(**limits: Any) -> Callable[[Request], Any]:
    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            return answer_doc(body=hello(features={"library": 1, "app_backups": 1}, limits=limits))
        raise AssertionError(f"{r.method} {r.url} should not have left")

    return answer


def client_of(t: FakeTransport) -> LanternClient:
    return LanternClient(
        "http://127.0.0.1:8080", transport=t, user_agent="LanternTest/1.0", platform="switch", token="et_lea"
    )


def test_nothing_leaves_when_it_should_not() -> None:
    """L-9.5-2, L-9.5-23: where the family is absent or closed; nor bytes in clear, nor too many."""
    absent = client_of(FakeTransport(lambda r: answer_doc(body=hello())))
    assert absent.app_backups_open() is False
    with pytest.raises(LanternError, match="does not offer"):
        absent.send_app_backup(FROSTLINE, looks_sealed())
    closed = client_of(FakeTransport(fake_server(app_backup_size=1 << 20, app_backups_kept=2, app_backups_new=False)))
    assert closed.offers("app_backups") is True and closed.app_backups_open() is False
    with pytest.raises(LanternError, match="takes no new backup"):
        closed.send_app_backup(FROSTLINE, looks_sealed())
    c = client_of(FakeTransport(fake_server(app_backup_size=1 << 20, app_backups_kept=2)))
    assert c.app_backups_open() is True
    for clear in (b"{}", b"Mira's lists" * 20, b"LTNE2E01" + looks_sealed()[8:], looks_sealed(size=103)):
        with pytest.raises(e2e.RefusedBackup):
            c.send_app_backup(FROSTLINE, clear)
    with pytest.raises(ValueError, match="1048576 bytes at most"):
        c.send_app_backup(FROSTLINE, looks_sealed(size=(1 << 20) + 1))
    for bad in ("frostline", "../saves", ""):
        with pytest.raises(ValueError, match="homebrew"):
            c.send_app_backup(bad, looks_sealed())
        with pytest.raises(ValueError, match="homebrew"):
            c.delete_app_backups(bad)
    c.core.platform = None
    with pytest.raises(ValueError, match="needs a platform"):
        c.send_app_backup(FROSTLINE, looks_sealed())


@needs_crypto
def test_the_server_never_gets_the_key_the_phrase_or_the_content(caplog: pytest.LogCaptureFixture) -> None:
    """L-9.4-2, L-9.5-3: neither in what the client sends, nor in what either side logs or keeps."""
    caplog.set_level(logging.DEBUG)
    key, content = e2e.SaveKey.generate(), b"Mira's fictional play history" * 9
    store = MemoryAppBackups()
    app = make_lantern(build_library(), accounts=demo_accounts(), app_backups=store)
    requests: list[Request] = []
    with serve("flask", app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        inner = c.transport.send

        def send(request: Request, *, timeout: float) -> Any:
            requests.append(request)
            return inner(request, timeout=timeout)

        c.transport.send = send  # type: ignore[method-assign]
        sealed = e2e.encrypt(key, content, homebrew=FROSTLINE)
        kept = c.send_app_backup(FROSTLINE, sealed)
        assert c.open_app_backup(FROSTLINE, kept, key) == content
    post = next(r for r in requests if r.method == "POST")
    said = {k.lower(): v for k, v in post.headers.items() if k.lower().startswith(("lantern-", "content-"))}
    said.pop("content-length", None)
    assert said.keys() == {"content-type", "content-digest", "lantern-save-encryption", "lantern-platform"}
    archive = store.archive("mira", kept.backup_id)
    assert archive is not None and archive.data == sealed
    seen = sent(requests) + caplog.text + json.dumps([b.entry.to_json() for b in store.backups("mira")])
    assert key.key_id in seen
    phrase = key.phrase()
    secrets = [phrase, phrase.replace("-", ""), *phrase.split("-"), key.qr(), content.decode(), content.hex()]
    file_key = e2e.open_header(key, sealed[: e2e.HEADER], homebrew=FROSTLINE)
    for secret in (key.raw, key.app_wrapping_key(FROSTLINE), key.wrapping_key, file_key):
        secrets += spellings(secret)
    assert not [s for s in secrets if s in seen]


@needs_crypto
def test_a_backup_that_does_not_open_is_not_downloaded() -> None:
    """L-9.5-15: another key's, by its id; nor another homebrew's, nor one of a scheme unknown."""
    from lantern.models import AppBackup, AppEncryption

    key = e2e.SaveKey.generate()
    entry = AppBackup(
        platform="switch",
        homebrew=FROSTLINE,
        backup_id="b_1",
        created="2026-12-22T09:00:00Z",
        size=200,
        sha256="0" * 64,
        device="Living room Switch",
        device_id="d_1",
        encryption=AppEncryption(scheme=e2e.APP_SCHEME, key_id=key.key_id),
    )
    t = FakeTransport(fake_server())
    c = client_of(t)
    other = AppEncryption(scheme="lantern-app-e2e-9", key_id=key.key_id)
    for homebrew, backup, with_key, words in (
        (FROSTLINE, entry, e2e.SaveKey.generate(), f"of the key {key.key_id}"),
        (LAMP, entry, key, "another homebrew"),
        (FROSTLINE, dataclasses.replace(entry, encryption=other), key, "not a backup encrypted with"),
        (FROSTLINE, dataclasses.replace(entry, size=(64 << 20) + 1), key, "at most"),
    ):
        with pytest.raises(e2e.RefusedBackup, match=words):
            c.open_app_backup(homebrew, backup, with_key)
    assert t.requests == []


@needs_crypto
def test_another_backup_given_in_its_place_is_refused() -> None:
    key = e2e.SaveKey.generate()
    store = MemoryAppBackups()
    app = make_lantern(build_library(), accounts=demo_accounts(), app_backups=store)
    with serve("flask", app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        mine = c.send_app_backup(FROSTLINE, e2e.encrypt(key, b"mine", homebrew=FROSTLINE))
        lamp = c.send_app_backup(LAMP, e2e.encrypt(key, b"lamp", homebrew=LAMP))
        with pytest.raises(IntegrityError):
            c.open_app_backup(FROSTLINE, dataclasses.replace(mine, sha256=lamp.sha256), key)
        # A server that lies in its entry as well: the bytes open for the homebrew they were made for alone.
        file = store.archive("mira", lamp.backup_id)
        assert file is not None and file.data is not None
        store.keep("mira", dataclasses.replace(lamp, homebrew=FROSTLINE, backup_id="b_lie"), file.data)
        lie = next(b for b in c.iter_app_backups(FROSTLINE) if b.backup_id == "b_lie")
        with pytest.raises(e2e.RefusedBackup, match="another homebrew"):
            c.open_app_backup(FROSTLINE, lie, key)


@needs_crypto
@pytest.mark.parametrize("kind", ["flask", "fastapi"])
def test_the_client(kind: str) -> None:
    """L-9.5-9"""
    pytest.importorskip("uvicorn" if kind == "fastapi" else "flask")
    key, content = e2e.SaveKey.generate(), b"lists and settings" * 5000
    app = make_lantern(build_library(), accounts=demo_accounts())
    with serve(kind, app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        assert c.app_backups_open() is True
        sealed = e2e.encrypt(key, content, homebrew=FROSTLINE)
        kept = c.send_app_backup(FROSTLINE, sealed)
        assert c.send_app_backup(FROSTLINE, sealed) == kept
        for n in range(3):
            c.send_app_backup(LAMP, e2e.encrypt(key, bytes([n]), homebrew=LAMP))
        assert c.app_backups(page_size=2).total == 4
        assert [b.homebrew for b in c.iter_app_backups(page_size=2)] == [LAMP] * 3 + [FROSTLINE]
        assert c.open_app_backup(FROSTLINE, c.app_backups(FROSTLINE).items[0], key) == content
        assert c.account().totals.app_backups == 4
        app.app_backups_mode = "closed"
        c.handshake()
        assert c.app_backups_open() is False
        c.delete_app_backup(kept)
        c.delete_app_backups(LAMP)
        c.delete_app_backups(LAMP)
        assert c.app_backups().items == []


@needs_crypto
def test_the_client_awaited() -> None:
    key = e2e.SaveKey.generate()
    app = make_lantern(build_library(), accounts=demo_accounts())

    async def use(url: str) -> None:
        async with AsyncLanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            assert await c.app_backups_open() is True
            sealed = e2e.encrypt(key, b"history", homebrew=FROSTLINE)
            kept = await c.send_app_backup(FROSTLINE, sealed)
            assert await c.send_app_backup(FROSTLINE, sealed) == kept
            assert [b async for b in c.iter_app_backups(FROSTLINE)] == (await c.app_backups()).items
            assert await c.open_app_backup(FROSTLINE, kept, key) == b"history"
            with pytest.raises(e2e.RefusedBackup):
                await c.open_app_backup(FROSTLINE, kept, e2e.SaveKey.generate())
            await c.delete_app_backup(kept)
            await c.delete_app_backups(FROSTLINE)
            assert (await c.app_backups()).total == 0

    with serve("flask", app) as url:
        asyncio.run(use(url))


# What a backup holds, and reading part of one.


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["partial"], ids=lambda c: c["name"])
def test_the_partial_reads_of_the_vectors(case: dict[str, Any]) -> None:
    """L-9.5-24"""
    b = next(b for b in VECTORS["backups"] if b["name"] == case["backup"])
    key = e2e.SaveKey(bytes.fromhex(b["save_key"]))
    data = e2e.encrypt(
        key,
        content_of(b),
        header=e2e.make_header(
            key, bytes.fromhex(b["file_key"]), bytes.fromhex(b["wrap_nonce"]), homebrew=b["homebrew"]
        ),
        homebrew=b["homebrew"],
    )
    if case["name"] == "A chunk given for another":
        one = e2e.app_chunk_range(len(data), 0)[1] + 1
        data = data[: e2e.HEADER] + data[one:].ljust(one - e2e.HEADER, b"\0") + data[one:]
    elif case["size"] > len(data):
        data += bytes(case["size"] - len(data))
    chunks = {int(i): data[a : z + 1] for i, (a, z) in case["ranges"].items()}
    size, last = case["size"], e2e.app_chunk_count(case["size"]) - 1

    def open_all() -> dict[str, str]:
        if last not in chunks:
            raise e2e.RefusedBackup("the last chunk was not read")
        reader = e2e.AppBackupChunks(key, data[: e2e.HEADER], size, chunks[last], homebrew=b["homebrew"])
        return {str(i): hashlib.sha256(reader.chunk(i, c)).hexdigest() for i, c in chunks.items()}

    if case["opens"]:
        assert open_all() == case["sha256"]
    else:
        with pytest.raises(e2e.RefusedBackup):
            open_all()


@needs_crypto
def test_a_part_is_read_by_ranges() -> None:
    """L-9.5-24"""
    key, content = e2e.SaveKey.generate(), bytes(i % 251 for i in range(3 * e2e.CHUNK + 100))
    app = make_lantern(build_library(), accounts=demo_accounts(), app_backups=MemoryAppBackups())
    with serve("flask", app) as url, LanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
        kept = c.send_app_backup(FROSTLINE, e2e.encrypt(key, content, homebrew=FROSTLINE))
        ranges: list[str] = []
        inner = c.transport.send

        def send(request: Request, *, timeout: float) -> Any:
            ranges.extend(v for k, v in request.headers.items() if k.lower() == "range")
            return inner(request, timeout=timeout)

        c.transport.send = send  # type: ignore[method-assign]
        reader = c.app_backup_reader(FROSTLINE, kept, key)
        assert reader.size == len(content) and len(ranges) == 2
        for offset, length in ((0, 10), (e2e.CHUNK - 5, 10), (len(content) - 7, 50), (len(content), 4), (0, 0)):
            assert reader.read(offset, length) == content[offset : offset + length]
        assert len(ranges) == 4  # chunk 0, then chunk 1: what was opened is not asked again
        assert reader.read(0, reader.size) == content
        assert len(ranges) == 5
        with pytest.raises(e2e.RefusedBackup, match="of the key"):
            c.app_backup_reader(FROSTLINE, kept, e2e.SaveKey(key.raw[::-1]))


@needs_crypto
def test_a_part_read_awaited() -> None:
    key = e2e.SaveKey.generate()
    app = make_lantern(build_library(), accounts=demo_accounts(), app_backups=MemoryAppBackups())

    async def use(url: str) -> None:
        async with AsyncLanternClient(url, platform="switch", token=DEMO_TOKEN, key=DEMO_KEY) as c:
            kept = await c.send_app_backup(FROSTLINE, e2e.encrypt(key, b"history", homebrew=FROSTLINE))
            reader = await c.app_backup_reader(FROSTLINE, kept, key)
            assert await reader.read(2, 3) == b"sto"

    with serve("flask", app) as url:
        asyncio.run(use(url))


TOLD = {"Lantern_App_Backup_Parts": "activity, settings", "Lantern_App_Version": "1.5.0"}


@pytest.mark.parametrize("asked", [None, "optional", "proposed", "required"])
def test_what_it_holds_is_kept_when_asked(asked: str | None) -> None:
    """L-9.5-32, L-9.5-33, L-9.5-35, L-9.5-37"""
    shelf = Shelf(app_backup_parts=asked)
    assert shelf.hello("lea")["limits"].get("app_backup_parts") == asked
    assert shelf.send("lea", looks_sealed(1)).status == (403 if asked == "required" else 201)
    entry = read(shelf.send("lea", looks_sealed(2), **TOLD))
    assert entry.get("parts") == (["activity", "settings"] if asked else None)
    assert entry.get("app_version") == ("1.5.0" if asked else None)
    for n, bad in enumerate(
        (
            {"Lantern_App_Version": "1.5.0"},
            {"Lantern_App_Backup_Parts": "activity"},
            {**TOLD, "Lantern_App_Backup_Parts": "Activity"},
            {**TOLD, "Lantern_App_Backup_Parts": "activity, activity"},
            {**TOLD, "Lantern_App_Backup_Parts": ",".join(f"p{n}" for n in range(33))},
            {**TOLD, "Lantern_App_Version": "a" * 65},
        ),
        3,
    ):
        assert shelf.send("lea", looks_sealed(n), **bad).status == (400 if asked else 201)


@pytest.mark.parametrize("folder", [False, True])
def test_a_server_that_asks_no_more_erases_what_it_was_told(folder: bool, tmp_path: Path) -> None:
    """L-9.5-36"""
    store = FileAppBackups(tmp_path / "apps") if folder else MemoryAppBackups()
    shelf = Shelf(app_backups=store, app_backup_parts="optional")
    backup_id = read(shelf.send("lea", looks_sealed(1), **TOLD))["backup_id"]
    shelf.app.app_backup_parts = None
    kept = store.backups("lea")[0].entry
    assert (kept.backup_id, kept.parts, kept.app_version) == (backup_id, None, None)
    with pytest.raises(ValueError, match="app_backup_parts"):
        shelf.app.app_backup_parts = "always"


def test_parts_leave_only_when_asked_for_and_agreed() -> None:
    """L-9.5-26, L-9.5-28, L-9.5-31"""
    limits = {"app_backup_size": 1 << 20, "app_backups_kept": 2}
    for asked, told in ((None, False), ("a_new_value", False), ("optional", True), ("required", True)):
        t = FakeTransport(fake_server(**limits, **({} if asked is None else {"app_backup_parts": asked})))
        c = client_of(t)
        with contextlib.suppress(LanternError, AssertionError):
            c.send_app_backup(FROSTLINE, looks_sealed(), parts=["activity"], app_version="1.5.0")
        post = next(r for r in t.requests if r.method == "POST")
        assert ("Lantern-App-Backup-Parts" in post.headers) is told
        assert c.app_backup_parts() == (asked if told else None)
    required = client_of(FakeTransport(fake_server(**limits, app_backup_parts="required")))
    with pytest.raises(LanternError, match="unless told"):
        required.send_app_backup(FROSTLINE, looks_sealed())
    for bad in (
        {"parts": ["activity"]},
        {"app_version": "1"},
        {"parts": [], "app_version": "1"},
        {"parts": ["Name"], "app_version": "1"},
        {"parts": ["a", "a"], "app_version": "1"},
    ):
        with pytest.raises(ValueError, match="parts are"):
            required.send_app_backup(FROSTLINE, looks_sealed(), **bad)


# The conformance suite of the specification, on what its run of every level does not reach.


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    file = tmp_path / "demo.key"
    file.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    return file


@pytest.mark.conformance
@pytest.mark.parametrize("mode", ["closed", "off"])
def test_the_suite_when_closed_or_off(mode: str, key_file: Path) -> None:
    """L-9.5-1, L-9.5-22"""
    pytest.importorskip("flask")
    run, out = suite(), io.StringIO()
    app = make_lantern(build_library(), accounts=demo_accounts(), app_backups_mode=mode)
    with serve("flask", app) as url:
        args = [url, "--token", DEMO_TOKEN, "--key", str(key_file), "--discover-port", str(free_udp())]
        run.main(args, out=out)
    report = out.getvalue()
    mine = re.findall(r"^(\w+)\s+§ \S+\s+(app-backups\.\S+|features\.app_backups)", report, re.M)
    assert mine and "FAIL" not in {s for s, _ in mine}, report
    assert (("PASS", "app-backups.closed") in mine) is (mode == "closed"), report
