"""The services a server requires and proposes (SPEC.md § 5.12) and saves closed to new ones (§ 9.1): the vectors,
the client before it asks for a code and before it sends a save, and the server."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import BASE, DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern, serve
from fakes import FakeTransport, hello
from fakes import doc as answer_doc
from lantern import LanternError, NotAgreed, schema
from lantern.asks import pairing_plan, read_asks, services_plan
from lantern.client import LanternClient
from lantern.client.transport import Request
from lantern.http import Headers
from lantern.models import Asks, UploadRequest
from lantern.server import LanternApp, MemoryAccounts, ServerRequest, ServerResponse
from test_conformance import suite
from test_server_auth import doc as read
from test_telemetry import named

VECTORS: Any = json.loads((SPEC / "vectors" / "asks.json").read_text(encoding="utf-8"))
ROOT = "http://127.0.0.1:8080"
TITLE = "0100000000010000"
ASKS: dict[str, Any] = {"services": {"required": ["app_backups"], "proposed": ["saves"]}}


@named(VECTORS["services"])
def test_what_a_client_does_of_the_services_before_it_asks_for_a_code(case: dict[str, Any]) -> None:
    """L-5.12-6 to L-5.12-8, L-5.12-13."""
    for asks in (case["asks"], Asks.from_json(case["asks"])):
        plan = services_plan(asks, case["offers"], case["answer"])
        assert (plan.screen.to_json() if plan.screen is not None else None) == case["screen"]
        assert plan.pair is case["pair"] and plan.why == case["why"]
        assert (list(plan.agreed_services) if plan.agreed_services is not None else None) == case["agreed_services"]


def test_services_are_not_a_member_of_a_later_version() -> None:
    """L-5.10-71 is for what a client does not know: `services` it reads, and telemetry's plan goes on."""
    assert read_asks(ASKS) == read_asks(None)
    assert pairing_plan(ASKS, ["system"]).pair
    assert services_plan({"services": "all of them"}, ["saves"]).pair
    assert services_plan({"services": {"required": "saves"}}, ["saves"]).pair


# The client.


def client_of(asks: Any = None, **limits: Any) -> tuple[LanternClient, FakeTransport]:
    said = hello(
        features={"library": 1, "pairing": 1, "saves": 1},
        **({"asks": asks} if asks is not None else {}),
    )
    said["limits"] = {**said.get("limits", {}), **limits}
    code = {
        "schema": 1,
        "code": "KQ4M-7TXD",
        "verify": ROOT + "/pair",
        "verify_complete": ROOT + "/pair?code=KQ4M-7TXD",
        "poll": "/api/lantern/v1/pairing/p_x",
        "interval": 5,
        "expires": 600,
    }

    def answer(r: Request) -> Any:
        if r.url.endswith("/.well-known/lantern"):
            return answer_doc(body=said)
        if r.url.endswith("/pairing"):
            return answer_doc(body=code)
        raise AssertionError(f"{r.method} {r.url} should not have left")

    t = FakeTransport(answer)
    return LanternClient(ROOT, transport=t, user_agent="LanternTest/1.0", platform="switch"), t


def body(t: FakeTransport) -> Any:
    return json.loads(t.requests[-1].body or b"null")


def test_agreed_services_go_to_a_server_that_requires_and_to_no_other() -> None:
    """L-5.12-8: only the required services whose scope is asked for."""
    c, t = client_of(ASKS)
    c.pair("Lea's Switch", ["library", "app_backups", "saves"], key=False, agreed_services=["saves", "app_backups"])
    assert body(t)["agreed_services"] == ["app_backups"]
    c.pair("Lea's Switch", ["library", "saves"], key=False, agreed_services=["saves"])  # the required one is not asked
    assert "agreed_services" not in body(t)
    for asks in (None, {"services": {"required": [], "proposed": ["saves"]}}):
        c, t = client_of(asks)
        c.pair("Lea's Switch", ["library", "saves"], key=False, agreed_services=["saves"])
        assert "agreed_services" not in body(t)


@pytest.mark.parametrize(
    ("asks", "agreed", "why"),
    [
        (ASKS, None, "refused"),
        (ASKS, ["saves"], "refused"),
        ({"services": {"required": ["wishes"], "proposed": []}}, ["wishes"], "older"),
    ],
    ids=["not-asked", "refused", "a-later-service"],
)
def test_no_code_is_asked_for_without_a_required_service(asks: Any, agreed: Any, why: str) -> None:
    """L-5.12-7, L-5.12-13."""
    c, t = client_of(asks)
    with pytest.raises(NotAgreed) as e:
        c.pair("Lea's Switch", ["library", "app_backups"], key=False, agreed_services=agreed)
    assert e.value.why == why
    assert [r.url.rsplit("/", 1)[1] for r in t.requests] == ["lantern"]


def test_no_save_is_sent_to_a_server_closed_to_new_ones() -> None:
    """L-9.1-5."""
    c, t = client_of(saves_new=False)
    assert c.saves_open() is False
    with pytest.raises(LanternError, match="no more saves"):
        c.save(TITLE, b"PK\x05\x06" + bytes(18), platform="switch")
    with pytest.raises(LanternError, match="no more saves"):
        c.core.upload_open(TITLE, UploadRequest(schema=1, size=1, sha256="0" * 64), "switch")
    assert [r.url.rsplit("/", 1)[1] for r in t.requests] == ["lantern"]
    assert client_of()[0].saves_open() is True


# The server.


def people() -> MemoryAccounts:
    accounts = demo_accounts()
    for name in ("lea", "noa"):
        accounts.create_user(name, ("library", "saves", "admin"))
    return accounts


def app(**options: Any) -> LanternApp:
    return make_lantern(build_library(), accounts=demo_accounts(), **options)


def call(
    server: LanternApp, method: str, path: str, document: Any = None, token: str | None = None, **headers: str
) -> ServerResponse:
    full = path if path.startswith("/.well") else BASE + "/v1" + path
    body = document if isinstance(document, bytes) else b"" if document is None else json.dumps(document).encode()
    head = {"Host": "lantern.example.org", **{k.replace("_", "-"): v for k, v in headers.items()}}
    if token is not None:
        head["Authorization"] = f"Bearer {token}"
    if body:
        head.setdefault("Content-Type", "application/json")
    return server.handle(
        ServerRequest(method, full, {}, Headers(head), body, scheme="https", target=full, remote="192.0.2.7")
    )


def said(server: LanternApp) -> Any:
    return read(call(server, "GET", "/.well-known/lantern"))


def test_asks_says_the_services_offered_and_open() -> None:
    """L-4.2-19, L-5.12-1: nothing until the owner sets it, and never a service that takes nothing new."""
    server = app()
    assert "asks" not in said(server) and server.services == {}
    server.services = {"app_backups": "required", "saves": "proposed"}
    assert said(server)["asks"] == {"services": {"required": ["app_backups"], "proposed": ["saves"]}}
    assert schema.validate("handshake", said(server)) == []
    server.app_backups_mode = "closed"
    server.saves_new = False
    assert "asks" not in said(server)
    server.services = {"saves": "optional"}
    assert server.services == {}


@pytest.mark.parametrize(
    "bad",
    [{"telemetry": "required"}, {"messages": "proposed"}, {"wishes": "optional"}, {"saves": "disabled"}],
    ids=["telemetry", "messages", "unknown", "no-such-level"],
)
def test_levels_that_do_not_stand(bad: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="services"):
        app(services=bad)


def test_a_service_without_its_store_is_neither_proposed_nor_required() -> None:
    with pytest.raises(ValueError, match="no store"):
        app(saves=None, services={"saves": "required"})


@named(VECTORS["service_requests"])
def test_what_a_pairing_request_lacks_of_the_services(case: dict[str, Any]) -> None:
    """L-5.12-9."""
    server = app(services=dict.fromkeys(case["required"], "required"))
    request: dict[str, Any] = {"schema": 1, "device": "Deck", "scopes": case["scopes"]}
    if case["agreed_services"] is not None:
        request["agreed_services"] = case["agreed_services"]
    r = call(server, "POST", "/pairing", request)
    assert r.status == case["status"], r.body
    assert server.desk is not None
    if case["lacks"]:
        problem = read(r)
        assert problem["code"] == "agreement_required" and problem["asks"] == said(server)["asks"]
        assert schema.validate("problem", problem) == [] and server.desk.waiting() == []
    else:
        (entry,) = server.desk.waiting()
        assert list(entry.agreed_services) == [s for s in case["required"] if s in (case["agreed_services"] or [])]


def test_an_invitation_is_not_spent_and_the_approver_reads_what_was_agreed() -> None:
    """L-5.12-9: refused before the invitation is spent; `/v1/admin/pairings` says `agreed_services`."""
    accounts = people()
    server = make_lantern(build_library(), accounts=accounts, services={"saves": "required"})
    invitation = accounts.create_invitation("lea", ("library", "saves"), "2099-01-01T00:00:00Z", 1)
    ask = {"schema": 1, "device": "Deck", "scopes": ["library", "saves"], "invitation": invitation.code}
    assert call(server, "POST", "/pairing", ask).status == 403
    assert [i.id for i in accounts.invitations()] == [invitation.id]
    assert call(server, "POST", "/pairing", {**ask, "agreed_services": ["saves"]}).status == 200
    assert accounts.invitations() == []
    plain = {"schema": 1, "device": "Deck 2", "scopes": ["library", "saves"], "agreed_services": ["saves"]}
    assert call(server, "POST", "/pairing", plain).status == 200
    token, _ = accounts.issue("noa", "Admin", ("library", "admin"))
    listed = read(call(server, "GET", "/admin/pairings", token=token))
    assert schema.validate("admin-pairings", listed) == []
    assert [p["agreed_services"] for p in listed["items"]] == [["saves"]]


def test_saves_closed_to_new_ones() -> None:
    """L-9.1-4: the family stays, a save sent either way gets 403, those kept are listed."""
    accounts = people()
    server = make_lantern(build_library(), accounts=accounts, saves_new=False)
    token, _ = accounts.issue("lea", "Deck", ("library", "saves"))
    hello_ = read(call(server, "GET", "/.well-known/lantern", token=token))
    assert hello_["features"]["saves"] == 1 and hello_["limits"]["saves_new"] is False
    for path, payload, kind in (
        (f"/saves/{TITLE}", b"PK\x05\x06" + bytes(18), "application/zip"),
        (
            f"/saves/{TITLE}/uploads",
            json.dumps({"schema": 1, "size": 1, "sha256": "0" * 64}).encode(),
            "application/json",
        ),
    ):
        r = server.handle(
            ServerRequest(
                "POST",
                BASE + "/v1" + path,
                {},
                Headers(
                    {
                        "Host": "lantern.example.org",
                        "Authorization": f"Bearer {token}",
                        "Content-Type": kind,
                        "Lantern-Platform": "switch",
                        "Content-Digest": "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWG3hSuFU=:",
                    }
                ),
                payload,
                scheme="https",
                target=BASE + "/v1" + path,
                remote="192.0.2.7",
            )
        )
        assert r.status == 403 and read(r)["code"] == "forbidden", r.body
    assert call(server, "GET", "/saves", token=token).status == 200
    server.saves_new = True
    assert "saves_new" not in read(call(server, "GET", "/.well-known/lantern", token=token))["limits"]


@pytest.mark.conformance
def test_the_suite_passes_a_server_that_requires_services(tmp_path: Path) -> None:
    """The suite says `agreed_services` in its own pairings where the server requires a service."""
    pytest.importorskip("flask")
    run = suite()
    out = io.StringIO()
    key = tmp_path / "demo.key"
    key.write_text(DEMO_KEY.seed_b64(), encoding="ascii")
    server = app(services={"app_backups": "required", "saves": "proposed"})
    with serve("flask", server) as url:
        code = run.main([url, "--token", DEMO_TOKEN, "--key", str(key), "--admin-writes"], out=out)
    report = out.getvalue()
    status = {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", report, re.M)}
    assert code == 0 and not [line for line in report.splitlines() if line.startswith("FAIL")], report
    for check in ("handshake.asks", "pairing.agreement"):
        assert status.get(check) == "PASS", f"{check}: {status.get(check)}\n{report}"


def test_a_client_reads_the_handshake_before_a_first_save() -> None:
    """L-9.1-5: a client made from a kept token has read none yet, and sends nothing to a closed server."""
    c, t = client_of(saves_new=False)
    with pytest.raises(LanternError, match="no more saves"):
        c.save(TITLE, b"PK\x05\x06" + bytes(18), platform="switch")
    assert [r.url.rsplit("/", 1)[1] for r in t.requests] == ["lantern"]
