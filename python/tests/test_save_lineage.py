"""Saves between consoles (SPEC.md § 9.6): the vectors, what the clients send, and the server's rules."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import make_lantern, serve
from lantern import e2e
from lantern.client import AsyncLanternClient, LanternClient
from lantern.digest import format_digest
from lantern.errors import LanternError
from lantern.models import Save
from lantern.server import (
    FileSaveStore,
    LanternApp,
    LineageSaveStore,
    MemoryAccounts,
    MemorySaveStore,
    SaveLimits,
    ServerResponse,
)
from lantern.server.contracts import SAVE_LINEAGE_CONTRACT
from test_server_auth import BASE, call
from test_server_auth import code as problem_code
from test_server_auth import doc as read

VECTORS: Any = json.loads((SPEC / "vectors" / "save-lineage.json").read_text(encoding="utf-8"))
KEY = e2e.SaveKey(bytes.fromhex(VECTORS["save_key"]))
TID, SAVES = "0100ABCD00010000", "/api/lantern/v1/saves/0100ABCD00010000"
ZIP = b"PK\x05\x06" + bytes(18)
needs_crypto = pytest.mark.skipif(not e2e.available(), reason="encrypted backups need the crypto extra")


def entry(save_id: str = "s_1", parents: list[str] | None = None, **more: Any) -> Save:
    fields: dict[str, Any] = {"platform": "switch", "title_id": TID, "created": "2026-01-01T00:00:00Z", "size": 1}
    return Save(save_id=save_id, parents=parents, **{**fields, "sha256": "00" * 32, **more})


# The vectors.


@pytest.mark.parametrize("case", VECTORS["contents"], ids=lambda c: c["name"])
def test_content_sha256(case: dict[str, Any]) -> None:
    files = [(p, len(bytes.fromhex(h)), hashlib.sha256(bytes.fromhex(h)).hexdigest()) for p, h in case["files"].items()]
    assert e2e.content_sha256(files) == e2e.content_sha256(reversed(files)) == case["content_sha256"]


def test_content_sha256_refuses_what_is_no_file() -> None:
    for files in ([("a", 1, "00" * 32), ("a", 1, "00" * 32)], [("a", -1, "00" * 32)], [("a", 1, "00")]):
        with pytest.raises(ValueError):
            e2e.content_sha256(files)


@needs_crypto
def test_sealed_block() -> None:
    v = VECTORS["sealed"]
    doc = json.loads(v["block"])
    block = e2e.SaveBlock(doc["sha256"], doc["parents"], doc["person"], doc["name"], doc["content_sha256"])
    e = v["entry"]
    sealed = e2e.seal_block(
        KEY,
        e["platform"],
        e["title_id"],
        block,
        file_key=bytes.fromhex(v["file_key"]),
        wrap_nonce=bytes.fromhex(v["wrap_nonce"]),
    )
    assert sealed == v["sealed"]
    listed = entry(parents=e["parents"], sha256=e["sha256"], sealed=sealed)
    assert e2e.read_block(KEY, listed) == block
    assert e2e.read_block(e2e.SaveKey(bytes(32)), listed) is None
    assert e2e.read_block(KEY, dataclasses.replace(listed, sealed=None)) is None
    for bad in ("", "é", "!!", base64.b64encode(b"LTNSEAL1").decode()):
        assert e2e.read_block(KEY, dataclasses.replace(listed, sealed=bad)) is None
    again = e2e.seal_block(KEY, "switch", TID, block)
    assert again != sealed and e2e.read_block(KEY, dataclasses.replace(listed, sealed=again)) == block
    with pytest.raises(ValueError, match="1024"):
        e2e.seal_block(KEY, "switch", TID, dataclasses.replace(block, name="x" * 1024))


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["refused"], ids=lambda c: c["name"])
def test_refused_blocks(case: dict[str, Any]) -> None:
    e = case["entry"]
    listed = entry(parents=e.get("parents"), sha256=e["sha256"], sealed=case["sealed"])
    listed = dataclasses.replace(listed, platform=e["platform"], title_id=e["title_id"])
    assert e2e.read_block(KEY, listed) is None


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_conclusions(case: dict[str, Any]) -> None:
    found = e2e.conclude([entry(b["save_id"], b.get("parents")) for b in case["backups"]], case["base"])
    assert found.verdict == case["concludes"]
    if found.verdict == "ask":
        assert list(found.heads) == case["of"]
    else:
        assert found.save_id == case["of"]


def test_a_person_id_is_new_each_time() -> None:
    first, second = e2e.new_person_id(), e2e.new_person_id()
    assert first != second and len(first) == 32 and set(first) <= set("0123456789abcdef")


# The server and the clients.


def app_of(tmp_path: Path | None = None, store: Any = None, **options: Any) -> LanternApp:
    if store is None:
        store = MemorySaveStore() if tmp_path is None else FileSaveStore(tmp_path / "saves")
    accounts = MemoryAccounts()
    accounts.create_user("lea", ("library", "saves"))
    return make_lantern(accounts=accounts, saves=store, **options)


def device(app: LanternApp, name: str = "one") -> str:
    token = f"et_{name}-0123456789abcdef0123456789abcdef"
    assert app.accounts is not None
    app.accounts.add_token(token, "lea", f"Lea's {name}", ("library", "saves"))  # type: ignore[attr-defined]
    return token


def post(app: LanternApp, token: str, data: bytes = ZIP, **headers: str) -> ServerResponse:
    sent = {"lantern-platform": "switch", "content-digest": format_digest(hashlib.sha256(data).hexdigest())}
    sent.update({k.replace("_", "-"): v for k, v in headers.items()})
    return call(app, "POST", SAVES, raw=data, token=token, **sent)  # type: ignore[arg-type]


def listed(app: LanternApp, token: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = read(call(app, "GET", "/api/lantern/v1/saves", token=token))["saves"]
    return found


def kept(app: LanternApp, token: str, parents: str | None = None, data: bytes = ZIP) -> str:
    response = post(app, token, data, **({} if parents is None else {"lantern_save_parents": parents}))
    assert response.status == 201, response.body
    return str(read(response)["save_id"])


def limits(app: LanternApp, token: str) -> dict[str, Any]:
    found: dict[str, Any] = read(call(app, "GET", "/.well-known/lantern", token=token))["limits"]
    return found


@pytest.mark.parametrize("folder", [False, True], ids=["memory", "file"])
def test_parents_are_kept_as_sent(folder: bool, tmp_path: Path) -> None:
    app = app_of(tmp_path if folder else None)
    token = device(app)
    assert limits(app, token)["save_lineage"] is True
    assert limits(app, token)["saves_total_size"] == 2 << 30
    kept(app, token)
    kept(app, token, "none")
    kept(app, token, "s_gone, s_too")
    saves = listed(app, token)
    assert [s.get("parents", "absent") for s in saves] == [["s_gone", "s_too"], [], "absent"]
    assert not any("device_id" in s for s in saves)


def test_what_is_refused() -> None:
    app = app_of()
    token = device(app)
    for bad in ("", "s1,s1", "s 1", ",".join(f"s{i}" for i in range(9))):
        assert post(app, token, lantern_save_parents=bad).status == 400, bad
    good = base64.b64encode(b"LTNSEAL1" + bytes(96)).decode()
    assert post(app, token, lantern_save_sealed=good).status == 400  # in clear
    header = b"LTNE2E01" + KEY_BYTES + bytes(100)
    encrypted = {"lantern_save_encryption": e2e.encryption_header(KEY_BYTES.hex())}
    block = base64.b64encode(b"LTNSEAL1" + KEY_BYTES + bytes(88)).decode()
    assert post(app, token, header, lantern_save_sealed=block, **encrypted).status == 201
    assert listed(app, token)[0]["sealed"] == block
    for bad in (
        base64.b64encode(b"LTNSEAL1" + KEY_BYTES + bytes(87)).decode(),  # 103 bytes
        base64.b64encode(b"LTNSEAL1" + bytes(96)).decode(),  # another key's
        base64.b64encode(b"LTNSEAL1" + KEY_BYTES + bytes(1200)).decode(),  # over 1,536 characters
        "not Base64",
    ):
        assert post(app, token, header, lantern_save_sealed=bad, **encrypted).status == 400, bad[:40]
    assert len(listed(app, token)) == 1


KEY_BYTES = bytes(range(8))


@pytest.mark.parametrize("folder", [False, True], ids=["memory", "file"])
def test_heads_and_each_devices_newest_are_kept(folder: bool, tmp_path: Path) -> None:
    app = app_of(tmp_path if folder else None, save_limits=SaveLimits(kept=2))
    phone, deck = device(app, "one"), device(app, "two")
    base = kept(app, phone, "none")
    fork = kept(app, deck, base)
    silent = kept(app, deck)  # the deck's newest now: the fork stays as a head
    first = kept(app, phone, base)
    tip = kept(app, phone, first)
    ids = {s["save_id"] for s in listed(app, phone)}
    assert ids == {fork, silent, tip}  # the base and the middle of the phone's line are gone


def test_an_old_store_keeps_working() -> None:
    class Old:
        """A store of an app's own, from before lineage."""

        def __init__(self) -> None:
            self.inner = MemorySaveStore()

        def __getattr__(self, name: str) -> Any:
            if name in ("keep_device", "devices"):
                raise AttributeError(name)
            return getattr(self.inner, name)

    store = Old()
    assert not isinstance(store, LineageSaveStore)
    app = app_of(store=store, save_limits=SaveLimits(kept=1))
    token = device(app)
    assert "save_lineage" not in limits(app, token)
    kept(app, token, "none")
    kept(app, token, "s1,s1")  # ignored, as by an older server
    assert ["parents" in s for s in listed(app, token)] == [False]


def test_the_accounts_bound(tmp_path: Path) -> None:
    assert SaveLimits(size=3 << 30).total == 3 << 30
    size = len(ZIP)
    app = app_of(tmp_path, save_limits=SaveLimits(body=size, size=size, total=2 * size, chunk=10))
    token = device(app)
    first = kept(app, token, "none")
    doc = {"schema": 1, "size": size, "sha256": hashlib.sha256(ZIP).hexdigest(), "parents": []}
    opened = [call(app, "POST", SAVES + "/uploads", body=doc, token=token, lantern_platform="switch") for _ in range(2)]
    assert [r.status for r in opened] == [201, 201]
    kept(app, token, "none")  # full now
    refused = post(app, token)
    assert refused.status == 413 and problem_code(refused) == "too_large"
    again = call(app, "POST", SAVES + "/uploads", body=doc, token=token, lantern_platform="switch")
    assert again.status == 413
    address = read(opened[0])["upload"]
    path = address[address.index(BASE) :]
    for offset in range(0, size, 10):
        chunk = {"content_type": "application/offset+octet-stream", "upload_offset": str(offset)}
        last = call(app, "PATCH", path, raw=ZIP[offset : offset + 10], token=token, **chunk)  # type: ignore[arg-type]
    assert last.status == 413
    assert call(app, "HEAD", path, token=token).status == 404  # nothing of it is kept
    assert len(listed(app, token)) == 2 and first in {s["save_id"] for s in listed(app, token)}


def test_cors_names_the_headers() -> None:
    app = app_of(cors_origins=["*"])
    response = call(
        app,
        "OPTIONS",
        SAVES,
        origin="https://site.example.org",
        access_control_request_method="POST",
        access_control_request_headers="lantern-save-parents, lantern-save-sealed",
    )
    assert response.headers["Access-Control-Allow-Headers"] == "Lantern-Save-Parents, Lantern-Save-Sealed"


@needs_crypto
@pytest.mark.parametrize("awaited", [False, True], ids=["sync", "async"])
def test_both_clients_send_every_way(awaited: bool, tmp_path: Path) -> None:
    archive = tmp_path / "save.zip"
    archive.write_bytes(ZIP)
    key = e2e.SaveKey.generate()

    def sealer(sha256: str) -> str:
        return e2e.seal_block(key, "switch", TID, e2e.SaveBlock(sha256, [], name="Lea"))

    app = app_of()
    token = device(app)
    with serve("flask", app) as url:

        def send(client: Any) -> list[tuple[str, dict[str, Any]]]:
            where: dict[str, Any] = {"platform": "switch"}
            line: dict[str, Any] = {**where, "parents": ["s_a", "s_b"]}
            own: dict[str, Any] = {**where, "parents": [], "sealed": sealer}
            return [
                ("save", {"args": (TID, ZIP), "kw": line}),
                ("save", {"args": (TID, ZIP), "kw": {**where, "parents": []}}),
                ("upload_save", {"args": (TID, archive), "kw": line}),
                ("upload_save", {"args": (TID, archive), "kw": where}),
                ("save_encrypted", {"args": (TID, ZIP, key), "kw": own}),
                ("upload_encrypted_save", {"args": (TID, archive, key), "kw": own}),
            ]

        async def run_async() -> list[Save]:
            async with AsyncLanternClient(url, token=token) as client:
                return [await getattr(client, n)(*c["args"], **c["kw"]) for n, c in send(client)]

        if awaited:
            made = asyncio.run(run_async())
            client = LanternClient(url, token=token)
        else:
            client = LanternClient(url, token=token)
            made = [getattr(client, n)(*c["args"], **c["kw"]) for n, c in send(client)]
        assert [s.parents for s in made] == [["s_a", "s_b"], [], ["s_a", "s_b"], None, [], []]
        assert [s.sealed is not None for s in made] == [False] * 4 + [True] * 2
        for s in made[4:]:
            block = e2e.read_block(key, s)
            assert block is not None and block.name == "Lea"
        hello = client.handshake()
        assert hello.limits is not None and hello.limits.save_lineage is True
        assert hello.limits.saves_total_size == 2 << 30
        for bad in (["a,b"], "ab", ["none"]):
            with pytest.raises(ValueError):
                client.save(TID, ZIP, parents=bad, platform="switch")
        with pytest.raises(ValueError, match="Base64"):
            client.save(TID, ZIP, sealed="a\r\nb", platform="switch")
        with pytest.raises(LanternError):  # 400: sealed goes with an encrypted backup
            client.save(TID, ZIP, sealed=sealer("00" * 32), platform="switch")


@pytest.mark.parametrize("check", SAVE_LINEAGE_CONTRACT, ids=lambda c: c.__name__)
@pytest.mark.parametrize("folder", [False, True], ids=["memory", "file"])
def test_the_stores_pass_the_contract(check: Any, folder: bool, tmp_path: Path) -> None:
    check(FileSaveStore(tmp_path / "saves") if folder else MemorySaveStore())


# The copy a backup is (L-9.6-11 to L-9.6-13).


@needs_crypto
@pytest.mark.parametrize("case", VECTORS["copies"], ids=lambda c: c["name"])
def test_copies(case: dict[str, Any]) -> None:
    v, e = VECTORS["sealed"], VECTORS["sealed"]["entry"]
    listed = entry(parents=e["parents"], sha256=e["sha256"], sealed=case["sealed"])
    block = e2e.read_block(KEY, listed)
    assert block is not None and block.name == "Lea"
    assert (block.copy, block.copy_parents) == (case["copy"], case["copy_parents"])
    if block.copy is not None and block.copy_parents:  # made again from the fields: the same bytes
        fixed = {"file_key": bytes.fromhex(v["file_key"]), "wrap_nonce": bytes.fromhex(v["wrap_nonce"])}
        assert e2e.seal_block(KEY, e["platform"], e["title_id"], block, **fixed) == case["sealed"]


@needs_crypto
def test_the_oldest_copy_parents_go_first_then_the_field() -> None:
    ids = [f"{n:032x}" for n in range(10)]

    def sealed(**more: Any) -> e2e.SaveBlock:
        block = e2e.SaveBlock("00" * 32, ["s_03"], copy="a" * 32, **more)
        listed = entry(parents=["s_03"], sealed=e2e.seal_block(KEY, "switch", TID, block))
        read = e2e.read_block(KEY, listed)
        assert read is not None and read.copy == "a" * 32
        return read

    assert sealed(copy_parents=ids).copy_parents == ids[:8]
    assert sealed(copy_parents=ids, name="x" * 700).copy_parents == ids[:4]
    assert sealed(copy_parents=ids, name="x" * 840).copy_parents is None
    assert sealed(copy_parents=[]).copy_parents == []
    for bad in ({"copy": "A" * 32}, {"copy_parents": [*ids[:8], "no"]}):
        with pytest.raises(ValueError, match="hex"):
            e2e.seal_block(KEY, "switch", TID, e2e.SaveBlock("00" * 32, **bad))
