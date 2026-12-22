"""The console a package is made for (SPEC.md § 6.1, § 8.2) and the server's icon (§ 4.2), against the vectors of the
specification and the demo server."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import build_library, demo_about, demo_accounts, demo_png, make_lantern
from fakes import FakeTransport, doc, hello
from lantern import consoles, static
from lantern.client import LanternClient
from lantern.icon import ICON_LIMIT, icon_problem
from lantern.models import Homebrew, Package, ServerIcon
from lantern.server import MemoryLibrary, ServerAbout
from test_server import BASE, call, problem
from test_server import body as read
from test_server_auth import mira

CONSOLES = json.loads((SPEC / "vectors/consoles.json").read_bytes())
ICONS = json.loads((SPEC / "vectors/server-icon.json").read_bytes())["cases"]


@pytest.mark.parametrize("case", CONSOLES["programs"], ids=lambda c: c["name"])
def test_what_a_program_states(case: dict[str, Any]) -> None:
    """L-6.1-10"""
    assert consoles.program_console(base64.b64decode(case["head"])) == case["console"]


def package(**more: Any) -> Package:
    base = {"file": "/f", "format": "zip", "sha256": "0" * 64, "size": 1, "manifest_sha256": "0" * 64, **more}
    return Package.from_json(base)


@pytest.mark.parametrize("case", CONSOLES["cases"], ids=lambda c: c["name"])
def test_what_is_said_before_and_after_the_download(case: dict[str, Any]) -> None:
    """L-6.1-12, L-6.1-15"""
    given = package(**case["package"])
    assert consoles.console_check(given, case["device"]) == case["before"]
    assert consoles.console_check(given, case["device"], case["file"]) == case["after"]


@pytest.mark.parametrize("case", CONSOLES["picks"], ids=lambda c: c["name"])
def test_the_package_picked(case: dict[str, Any]) -> None:
    """L-8.2-13"""
    whole = {"platform": "switch", "id": "org.example.a", "name": "A", "version": "1", "build": 1, **case["entry"]}

    def full(p: dict[str, Any]) -> dict[str, Any]:
        return {"file": "/f", "format": "zip", "size": 1, "manifest_sha256": "0" * 64, **p}

    whole["package"] = full(whole["package"])
    if "console_packages" in whole:
        whole["console_packages"] = [full(p) for p in whole["console_packages"]]
    picked = consoles.pick_for_console(Homebrew.from_json(whole), case["device"])
    assert picked.sha256 == case["takes"]
    assert consoles.console_check(picked, case["device"]) == case["says"]


@pytest.mark.parametrize("case", ICONS, ids=lambda c: c["name"])
def test_an_icon_is_checked_before_it_is_decoded(case: dict[str, Any]) -> None:
    """L-4.2-13, L-4.2-15"""
    icon = ServerIcon(url="/i", **case["icon"])
    assert icon_problem(icon, base64.b64decode(case["data"])) == case["problem"]


def test_what_a_server_says_of_itself() -> None:
    """L-4.2-11: the same with and without a token, in the language asked for."""
    app = make_lantern(build_library(), accounts=demo_accounts())
    plain = read(call(app, "GET", BASE))
    assert plain["about"]["provider"] == "Mira" and plain["about"]["website"]["external"] is True
    assert plain["language"] == "en" and plain["about"]["text"].startswith("A small shelf")
    french = read(call(app, "GET", BASE, Accept_Language="fr-CA, en;q=0.5"))
    assert french["language"] == "fr" and french["about"]["text"].startswith("Une petite")
    assert read(mira(app, "GET", BASE))["about"]["provider"] == "Mira"


def test_the_icon_is_served_to_whoever_asks() -> None:
    """L-4.2-14"""
    app = make_lantern(build_library(), public=False, accounts=demo_accounts())
    url = read(call(app, "GET", BASE))["about"]["icon"]["url"]
    cases: list[dict[str, Any]] = [{}, {"Authorization": "Bearer et_unknown"}]
    for headers in cases:
        r = call(app, "GET", url, **headers)
        assert r.status == 200 and r.headers["Content-Type"] == "image/png"
        assert r.headers["Cache-Control"] == "public, max-age=31536000, immutable"
        assert r.headers.get("Vary") is None or "Authorization" not in r.headers["Vary"]
        again = call(app, "GET", url, If_None_Match=r.headers["ETag"], **headers)
        assert again.status == 304 and again.headers["Cache-Control"].startswith("public")
    problem(call(app, "GET", url.replace(".png", ".jpg")), 404, "not_found")
    problem(call(app, "POST", url), 405, "bad_request")


@pytest.mark.parametrize(
    "bad",
    [
        {"provider": "a\nb"},
        {"provider": " "},
        {"text": {}},
        {"text": "x" * 5000},
        {"website": "http://shelf.example.org/"},
        {"account_url": "javascript:alert(1)"},
        {"icon": b"<svg/>"},
        {"icon": demo_png(32)},
    ],
)
def test_an_about_that_no_client_would_read(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ServerAbout(**bad)


def icon_client(icon: dict[str, Any] | None, data: bytes) -> tuple[LanternClient, FakeTransport]:
    about = {"about": {"icon": icon}} if icon is not None else {}

    def answer(request: Any) -> Any:
        if request.url.endswith("/.well-known/lantern"):
            return doc(200, hello(**about))
        return 200, {"Content-Type": "image/png"}, data

    transport = FakeTransport(answer)
    return LanternClient("https://lantern.example.org/", transport=transport, token="et_secret"), transport


def test_a_client_reads_the_icon() -> None:
    """L-4.2-13, L-4.2-15: checked, asked without the token, and never an error."""
    data = demo_png()
    sha256 = hashlib.sha256(data).hexdigest()
    icon = {"url": "/i.png", "sha256": sha256, "type": "image/png", "width": 96, "size": len(data)}
    client, transport = icon_client(icon, data)
    assert client.server_icon() == data
    assert "Authorization" not in transport.requests[-1].headers
    assert icon_client(icon, data + b"x")[0].server_icon() is None
    assert icon_client(None, b"")[0].server_icon() is None
    for refused in ({**icon, "url": "https://elsewhere.example.org/i.png"}, {**icon, "size": ICON_LIMIT + 1}):
        client, transport = icon_client(refused, data)
        assert client.server_icon() is None and len(transport.requests) == 1  # not even asked for


def test_a_static_library_has_its_icon_and_its_consoles(tmp_path: Path) -> None:
    """L-21.2: `about` without the page of the accounts, the icon among the files; every package of a homebrew."""
    library = build_library()
    static.export(library, tmp_path, uid="7e0d1c2b-3a4f-4b5c-8d6e-0f1a2b3c4d5e", name="Shelf", about=demo_about())
    lib = static.StaticLibrary(tmp_path)
    hello = lib.handshake()
    assert hello.about is not None and hello.about.account_url is None and hello.about.provider == "Mira"
    assert hello.features["account"] == hello.features["messages"] == 0
    assert lib.server_icon() == demo_png()
    icon = hello.about.icon
    assert icon is not None
    (tmp_path / icon.url).write_bytes(b"\x89PNG")
    assert static.StaticLibrary(tmp_path).server_icon() is None


def test_the_generator_takes_about_and_consoles(tmp_path: Path) -> None:
    source, out = tmp_path / "in", tmp_path / "out"
    source.mkdir()
    (source / "shelf.png").write_bytes(demo_png())
    (source / "a.nsp").write_bytes(b"game")
    app = {
        "path": "a.nsp",
        "platform": "switch",
        "title_id": "0500ABCDEF120000",
        "app_id": "0500ABCDEF120000",
        "type": "base",
        "version_code": 0,
        "name": "Frostline Tales",
        "format": "nsp",
        "consoles": ["switch2"],
    }
    meta = {"schema": 1, "about": {"provider": "Lea", "text": "Shelf", "icon": "shelf.png"}, "apps": [app]}
    (source / static.METADATA).write_text(json.dumps(meta), encoding="utf-8")
    assert static.main([str(source), "--out", str(out)]) == 0
    lib = static.StaticLibrary(out)
    assert lib.server_icon() == demo_png()
    assert [a.consoles for a in lib.iter_apps("switch")] == [["switch2"]]
    meta["about"] = {"icon": "../secret.png"}
    (source / static.METADATA).write_text(json.dumps(meta), encoding="utf-8")
    assert static.main([str(source), "--out", str(out)]) == 2


def test_a_library_refuses_a_console_its_platform_has_not(tmp_path: Path) -> None:
    """L-6.1-11"""
    path = tmp_path / "a.nsp"
    path.write_bytes(b"game")
    fields: dict[str, Any] = {
        "title_id": "0500ABCDEF120000",
        "app_id": "0500ABCDEF120000",
        "type": "base",
        "version_code": 0,
        "name": "A",
        "format": "nsp",
    }
    with pytest.raises(ValueError, match="consoles"):
        MemoryLibrary(base="/").add_app_file(path, platform="switch", consoles=["switch3"], **fields)


def test_a_console_not_of_its_form_is_not_known() -> None:
    """L-6.1-12: absent, not refused, and never the first console."""
    assert consoles.consoles_of(package()) is None
    assert consoles.consoles_of(dataclasses.replace(package(), consoles=["Switch 2!"])) is None
    assert consoles.console_check(package(consoles=["steam-box"]), "switch1") == "other"
