"""Requirements of the specification that no other test names, checked across the server's routes, and what never
leaves the device on the client's side."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import zipfile
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

import lantern
from demo import DEMO_KEY, build_library, demo_accounts, make_lantern
from fakes import FakeTransport, hello
from fakes import doc as answer_doc
from lantern import e2e, schema
from lantern import signatures as sig
from lantern.client import LanternClient, Request
from lantern.http import Headers
from lantern.models import Homebrew
from lantern.server import LanternApp, ServerRequest, check_homebrew
from lantern.server.http import BODY_LIMIT
from test_server import body as read
from test_server import call, problem
from test_server_auth import BASE, HOST, KEY, mira, start
from test_server_auth import call as call_auth

READS = ("", "/apps", "/homebrew", "/cheats", "/sections", "/changes", "/titles/0100AB1200010000", "/titles/changes")


@pytest.fixture(scope="module")
def app() -> LanternApp:
    return make_lantern(build_library(delta=True))


# The documents, their type and their language (SPEC.md § 2, § 3.2, § 12).


@pytest.mark.parametrize("path", READS)
def test_every_document_is_typed_and_has_its_schema(app: LanternApp, path: str) -> None:
    """L-2-4, L-3.2-1, L-3.2-5: JSON of the schema 1, sent as such, valid against the document's JSON Schema."""
    r = call(app, "GET", BASE + path)
    assert r.status == 200 and r.headers["Content-Type"] == "application/json"
    assert isinstance(r.body, bytes) and json.loads(r.body.decode("utf-8"))["schema"] == 1
    names = {"": "handshake", "/homebrew": "homebrew-page", "/titles/0100AB1200010000": "title"}
    name = names.get(path, path[1:].replace("titles/", "title-"))
    assert schema.validate(name, read(r)) == []


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
def test_an_unknown_route_is_a_problem(app: LanternApp, method: str) -> None:
    """L-12-3, L-2-4, L-2.2-2, L-2.2-3: whatever the method, and in a language it names."""
    for path in ("/nothing", "/apps/", "/APPS", "/apps/x/y"):
        r = call(app, method, BASE + path)
        doc = problem(r, 404, "not_found")
        assert r.headers["Content-Language"] == doc["language"]


def test_a_language_the_server_does_not_have_is_answered_in_english(app: LanternApp) -> None:
    """L-2.2-1"""
    assert problem(call(app, "GET", BASE + "/nothing", Accept_Language="fr"), 404, "not_found")["language"] == "en"


@pytest.mark.parametrize(
    ("content_type", "taken"),
    [
        ("application/json", True),
        ("application/json; charset=utf-8", True),
        ('Application/JSON;Charset="UTF-8"', True),
        ("application/json; charset=iso-8859-1", False),
        ("application/json; charset=utf-16", False),
        ("application/jsonp", False),
        ("text/plain", False),
        ("application/x-www-form-urlencoded", False),
        ("", False),
    ],
)
def test_a_request_document_is_json_in_utf_8(app: LanternApp, content_type: str, taken: bool) -> None:
    """L-2.4-7"""
    doc = {"schema": 1, "installed": [], "want": ["base"]}
    r = call(app, "POST", BASE + "/apps/missing", body=doc, Lantern_Platform="switch", Content_Type=content_type)
    if taken:
        assert r.status == 200
    else:
        problem(r, 400, "bad_request")


def test_a_request_beyond_the_limits_is_refused(app: LanternApp) -> None:
    """L-13-3: 400 or 413, and never a failure of the server."""

    def ask(raw: bytes) -> Any:
        return call(app, "POST", BASE + "/apps/missing", body=raw, Lantern_Platform="switch")

    head = b'{"schema":1,"installed":[],"want":["base"],"x":'
    assert ask(head + b"[" * 14 + b"]" * 14 + b"}").status == 200  # a field it does not know, within the limits
    for hostile in (
        b"[" * 64 + b"]" * 64,
        b"[" * 100_000 + b"]" * 100_000,
        b'"' + b"a" * 70_000 + b'"',
        b"1e400",
        b"9" * 5000,
        b'"\\ud800"',
        b'"\xff"',
    ):
        problem(ask(head + hostile + b"}"), 400, "bad_request")
    problem(ask(b" " * (BODY_LIMIT + 1)), 413, "too_large")


def test_a_digest_in_a_path_is_64_lower_case_digits() -> None:
    """L-2.3-4"""
    app = make_lantern(build_library(delta=True))
    sha = next(a["sha256"] for a in read(call(app, "GET", BASE + "/apps"))["items"] if a.get("chunks"))
    assert re.fullmatch("[0-9a-f]{64}", sha)
    for route in ("/chunks/sha256/", "/grants/sha256/"):
        assert call(app, "GET", BASE + route + sha).status == 200
        for other in (sha.upper(), sha[:-1], sha + "0", "g" * 64):
            problem(call(app, "GET", BASE + route + other), 404, "not_found")


# Caching (SPEC.md § 14).


@pytest.mark.parametrize("path", READS)
def test_an_etag_is_answered_by_304_with_the_headers_of_the_200(app: LanternApp, path: str) -> None:
    """L-14-1, L-14-3"""
    whole = call(app, "GET", BASE + path)
    tag = whole.headers["ETag"]
    for held in (tag, "W/" + tag, f'"another", {tag}', "*"):
        r = call(app, "GET", BASE + path, If_None_Match=held)
        assert r.status == 304 and r.body == b"", held
        for name in ("ETag", "Vary", "Cache-Control"):
            assert r.headers[name] == whole.headers[name], (held, name)
    assert call(app, "GET", BASE + path, If_None_Match='"another"').status == 200


def test_another_document_has_another_etag(app: LanternApp) -> None:
    """L-14-4, L-14-2, L-4.3-6, L-2.1-1: a page, a platform and an encoding each make another document, which
    `Vary` names."""
    answers = [
        call(app, "GET", BASE + "/apps"),
        call(app, "GET", BASE + "/apps", query={"page_size": "2"}),
        call(app, "GET", BASE + "/apps", Lantern_Platform="switch"),
        call(app, "GET", BASE + "/apps", Lantern_Platform="android"),
        call(app, "GET", BASE + "/apps", Accept_Encoding="gzip"),
    ]
    assert answers[-1].headers["Content-Encoding"] == "gzip"
    assert len({r.headers["ETag"] for r in answers}) == len(answers)
    for r in answers:
        varies = {v.strip() for v in r.headers["Vary"].split(",")}
        assert {"Authorization", "Lantern-Platform", "Accept-Language", "Accept-Encoding"} <= varies


# Platforms, families and entries (SPEC.md § 4.2, § 4.3, § 8.1).


def test_with_a_platform_named_nothing_of_another_is_given(app: LanternApp) -> None:
    """L-4.3-1"""
    on: Any = {"Lantern_Platform": "android"}
    for path, items in (("/apps", "items"), ("/homebrew", "items"), ("/cheats", "cheats"), ("/changes", "added")):
        assert {e["platform"] for e in read(call(app, "GET", BASE + path, **on))[items]} <= {"android"}, path
    mine = {a["id"] for a in read(call(app, "GET", BASE + "/apps", **on))["items"]}
    shelves = read(call(app, "GET", BASE + "/sections", **on))["sections"]
    assert mine and {a for s in shelves for a in s["apps"]} <= mine
    problem(call(app, "GET", BASE + "/titles/0100AB1200010000", **on), 404, "not_found")
    assert read(call(app, "GET", BASE + "/titles", query={"ids": "0100AB1200010000"}, **on))["titles"] == []
    only_switch = next(
        e["id"] for e in read(call(app, "GET", BASE + "/homebrew"))["items"] if e["id"] == "org.example.mothclock"
    )
    problem(call(app, "GET", f"{BASE}/homebrew/{only_switch}", **on), 404, "not_found")


def test_a_family_at_zero_never_answers_2xx(app: LanternApp) -> None:
    """L-4.2-7"""
    features = read(call(app, "GET", BASE))["features"]
    routes = {
        "saves": ("GET", "/saves"),
        "requests": ("GET", "/requests"),
        "pairing": ("POST", "/pairing"),
        "admin": ("GET", "/admin/users"),
        "sync": ("GET", "/sync"),
    }
    for family, (method, path) in routes.items():
        assert features[family] == 0
        r = call(app, method, BASE + path, body={"schema": 1} if method == "POST" else None)
        assert r.status in (401, 403, 404), family


def test_a_homebrew_entry_is_the_one_of_the_listing(app: LanternApp) -> None:
    """L-8.1-3, L-8.1-2: but for the manifests, and without the `category` of an earlier draft."""
    listed = read(call(app, "GET", BASE + "/homebrew", query={"page_size": "100"}))["items"]
    assert listed
    for e in listed:
        own = read(call(app, "GET", f"{BASE}/homebrew/{e['id']}", Lantern_Platform=e["platform"]))
        assert own.pop("schema") == 1 and "category" not in own
        for package in [own["package"], *own.get("packages", [])]:
            package.pop("manifest", None)
        assert own == e


# Pairing and signatures (SPEC.md § 5).


def test_what_pairing_offers_is_the_same_for_every_caller() -> None:
    """L-4.2-5, L-5.4-1"""
    app = make_lantern(build_library(), accounts=demo_accounts(), public=False)
    for r in (call_auth(app, "GET", BASE), mira(app, "GET", BASE)):
        features = read(r)["features"]
        assert features["pairing"] == features["signatures"] == 1


def test_a_pairing_ends_within_ten_minutes_and_its_poll_is_not_guessed() -> None:
    """L-5.2-6, L-5.2-7"""
    app = make_lantern(build_library(), accounts=demo_accounts())
    assert app.desk is not None
    now = [1000.0]
    app.desk.clock = lambda: now[0]
    first, second = start(app), start(app)
    secrets = [c["poll"].rsplit("/", 1)[1].removeprefix("p_") for c in (first, second)]
    assert secrets[0] != secrets[1]
    assert all(len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))) >= 16 for s in secrets)  # 128 bits
    assert 0 < first["expires"] <= 600
    assert call_auth(app, "GET", first["poll"], key=KEY).status == 202
    now[0] += first["expires"] + 1
    problem(call_auth(app, "GET", first["poll"], key=KEY), 410, "gone")


def test_verify_complete_gives_the_page_its_code_and_approves_nothing() -> None:
    """L-5.2-10"""
    app = make_lantern(build_library(), accounts=demo_accounts())
    code = start(app)
    assert code["verify_complete"].startswith(f"https://{HOST}/")
    page = call_auth(app, "GET", code["verify_complete"].removeprefix(f"https://{HOST}"))
    assert page.status == 200 and isinstance(page.body, bytes) and code["code"].encode() in page.body
    assert call_auth(app, "GET", code["poll"], key=KEY).status == 202  # still waiting


def test_an_algorithm_that_is_not_the_keys_is_refused() -> None:
    """L-5.4-15, L-5.4-13"""
    app = make_lantern(build_library(), accounts=demo_accounts())
    good = KEY.document()
    for key in ({**good, "alg": "ml-dsa-65"}, {**good, "alg": "Ed25519"}, {"public_key": good["public_key"]}):
        asked = {"schema": 1, "device": "Lea's console", "scopes": ["library"], "key": key}
        problem(call_auth(app, "POST", BASE + "/pairing", body=asked), 400, "bad_request")
    assert start(app)["poll"]  # ed25519 is taken
    h = Headers({"Host": HOST, "Authorization": "Bearer et_demo-0123456789abcdef0123456789abcdef"})
    sig.sign_request(DEMO_KEY, "GET", f"https://{HOST}{BASE}/apps", h, None)
    h["Signature-Input"] = h["Signature-Input"].replace('alg="ed25519"', 'alg="ml-dsa-65"')
    r = app.handle(ServerRequest("GET", BASE + "/apps", {}, h, b"", scheme="https", target=BASE + "/apps"))
    problem(r, 401, "signature_invalid")


# Streams (SPEC.md § 18.1).


def test_a_stream_is_never_compressed(app: LanternApp) -> None:
    """L-18.1-7"""
    r = call(app, "GET", BASE + "/events", Accept_Encoding="zstd, br, gzip")
    try:
        assert r.status == 200 and r.headers["Content-Type"].startswith("text/event-stream")
        assert "Content-Encoding" not in r.headers
    finally:
        r.close()


# What the client keeps to itself (SPEC.md § 5.4, § 7.1, § 9.4).


def sent(requests: list[Request]) -> str:
    """Everything the client sent, as text."""
    out = []
    for r in requests:
        body = r.body if isinstance(r.body, bytes) else b""
        out.append(f"{r.method} {r.url}\n{dict(r.headers)}\n{body.decode('latin-1')}\n{body.hex()}")
    return "\n".join(out)


def spellings(secret: bytes) -> list[str]:
    return [
        secret.hex(),
        secret.hex().upper(),
        base64.b64encode(secret).decode().rstrip("="),
        base64.urlsafe_b64encode(secret).decode().rstrip("="),
        secret.decode("latin-1"),
    ]


def test_the_private_key_stays_on_the_device() -> None:
    """L-5.4-4, L-5.4-14: a pairing sends the public key alone, and signs with ed25519."""
    root = "http://127.0.0.1:8080"
    code = {
        "schema": 1,
        "code": "KQ4M-7TXD",
        "verify": f"{root}/pair",
        "verify_complete": f"{root}/pair?code=KQ4M-7TXD",
        "poll": "/api/lantern/v1/pairing/p_secret",
        "interval": 1,
        "expires": 600,
    }
    token = {"schema": 1, "token": "et_new", "scopes": ["library"], "bound": True}
    page = {"schema": 1, "items": [], "total": 0, "next": None}

    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            features = {"library": 1, "pairing": 1, "signatures": 1}
            return answer_doc(body=hello(features=features, auth={"bearer_only": True, "skew": 300}))
        if r.url.endswith("/pairing"):
            return answer_doc(body=code)
        return answer_doc(body=token if "/pairing/" in r.url else page)

    t = FakeTransport(answer)
    c = LanternClient(root, transport=t, user_agent="LanternTest/1.0")
    c.wait_for_pairing(c.pair("Lea's console", ["library"], key=KEY), sleep=lambda s: None)
    c.apps()
    assert 'alg="ed25519"' in t.requests[-1].headers["Signature-Input"]
    everything = sent(t.requests)
    assert KEY.public_b64 in everything
    assert not [s for s in spellings(KEY.seed) if s in everything]


def test_only_the_id_of_the_save_key_leaves_the_device(tmp_path: Path) -> None:
    """L-9.4-2: neither the save key, nor the wrapping key, nor the phrase, nor the archive in clear."""
    pytest.importorskip("cryptography")
    key = e2e.SaveKey.generate()
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("save/slot1.bin", b"Mira's fictional progress")
    archive = out.getvalue()
    features = {"library": 1, "saves": 1, "encrypted_saves": 1}

    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            return answer_doc(body=hello(features=features))
        body = r.body if isinstance(r.body, bytes) else b""
        entry = {
            "schema": 1,
            "platform": "switch",
            "title_id": "0100ABCD00010000",
            "save_id": "s_1",
            "created": "2026-10-30T09:12:00Z",
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        return answer_doc(201, entry)

    t = FakeTransport(answer)
    c = LanternClient(
        "http://127.0.0.1:8080", transport=t, user_agent="LanternTest/1.0", platform="switch", token="et_lea"
    )
    c.save_encrypted("0100ABCD00010000", archive, key, kind="account")
    everything = sent(t.requests)
    assert key.key_id in everything
    header = next(r.body for r in t.requests if isinstance(r.body, bytes) and r.body.startswith(e2e.MAGIC))
    secrets = [*spellings(key.raw), *spellings(key.wrapping_key), key.phrase(), key.phrase().replace("-", "")]
    secrets += spellings(e2e.open_header(key, header[: e2e.HEADER]))  # the file's own key
    assert not [s for s in secrets if s in everything]
    assert "fictional progress" not in everything


def test_a_file_elsewhere_is_asked_for_without_a_credential() -> None:
    """L-7.1-4, L-2-8: an `external` image, on a host that is not the server's."""
    t = FakeTransport(lambda r: (200, {"Content-Type": "image/png"}, b"abc"))
    c = LanternClient("http://127.0.0.1:8080", transport=t, user_agent="LanternTest/1.0", token="et_lea", key=KEY)
    with pytest.raises(lantern.IntegrityError):
        c.fetch("https://images.example.org/cover.png", sha256="0" * 64, size=3)
    names = {n.lower() for n in t.requests[0].headers}
    assert not names & {"authorization", "signature", "signature-input", "lantern-grant", "cookie"}
    assert "et_lea" not in sent(t.requests)


def test_the_problem_of_a_later_version_is_read_by_its_status() -> None:
    """L-12-4"""
    later = {"schema": 1, "type": "about:blank", "title": "x", "status": 429, "code": "try_tomorrow"}
    c = LanternClient("http://127.0.0.1:8080", transport=FakeTransport(lambda r: answer_doc(429, later)))
    with pytest.raises(lantern.SlowDown) as e:
        c.handshake()
    assert e.value.code is None


# The packages of a homebrew entry (SPEC.md § 8.2).


def test_the_other_packages_of_an_entry() -> None:
    """L-8.2-7, L-8.2-9: each of `packages` names its architectures; a platform with one architecture names none."""
    entry = next(e for e in build_library().homebrew(("linux",)) if e.packages)
    assert check_homebrew(entry) == []
    other = Homebrew.from_json(entry.to_json())
    assert other.packages
    other.packages[0].arch = None
    assert check_homebrew(other)
    one = next(e for e in build_library().homebrew(("switch",)))
    assert check_homebrew(one) == []
    one = Homebrew.from_json(one.to_json())
    one.package.arch = ["aarch64"]
    assert any("arch" in p for p in check_homebrew(one))
