"""The system version a package asks of the device (SPEC.md § 6.1 `min_system`, Annex A.1): the vectors of
vectors/min-system.json, an app whose `min_system` is not of its form, and a client that says so before it
downloads and refuses only an exact version."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from conftest import SPEC
from demo import DEMO_TOKEN, serve
from lantern import LanternClient, SystemTooOld
from lantern._generated.models import App
from lantern.client import AsyncLanternClient
from lantern.system import SystemCheck, check_min_system, system_version_from_packed

DOC = json.loads((SPEC / "vectors" / "min-system.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DOC["cases"], ids=lambda c: c["name"])
def test_l_6_1_8_every_vector(case: dict[str, Any]) -> None:
    """[L-6.1-8] [L-6.1-9] The decision and the words, from the app as a document gives it."""
    app = App.from_json({"sha256": "0" * 64, "file": "files/x", "name": "x", **case["app"]})
    got = check_min_system(app, case["device"])
    assert (got.decision, got.says) == (case["decision"], case["says"])


@pytest.mark.parametrize("row", DOC["packing"], ids=lambda r: str(r["value"]))
def test_a_required_system_version_reads_as_its_dotted_version(row: dict[str, Any]) -> None:
    assert system_version_from_packed(row["value"]) == row["version"]


@pytest.mark.parametrize("bad", [{"version": "18.1.0", "exact": "yes"}, {"version": 18}, "18.1.0", [], {}])
def test_a_min_system_not_of_its_form_is_ignored_not_refused(bad: Any) -> None:
    """The app is read as it would be without the field (SPEC.md § 6.1)."""
    case = next(c for c in DOC["cases"] if c["decision"] == "refusable")
    doc = {"sha256": "0" * 64, "file": "files/x", "name": "x", **case["app"], "min_system": bad}
    app = App.from_json(doc)
    assert app.min_system is None
    assert check_min_system(app, "1.0.0") == SystemCheck("ok", "")


def _apps(c: LanternClient) -> tuple[App, App]:
    base = next(a for a in c.iter_apps(page_size=5) if a.platform == "switch")
    floor = App.from_json({**base.to_json(), "min_system": {"version": "99.0.0", "exact": False}})
    exact = App.from_json({**base.to_json(), "min_system": {"version": "99.0.0", "exact": True}})
    return floor, exact


def test_l_6_1_8_a_client_says_so_before_it_downloads_and_refuses_only_an_exact_version(tmp_path: Path) -> None:
    pytest.importorskip("flask")
    with serve("flask") as url, LanternClient(url, user_agent="MinSystem/1.0", token=DEMO_TOKEN) as c:
        floor, exact = _apps(c)
        said: list[str] = []

        def tell(check: SystemCheck) -> None:
            said.append(check.says)

        c.download_app(floor, tmp_path / "floor.nsp", system="17.0.2", on_system=tell)  # said, and goes on
        assert said == ["system 99.0.0 or later; this device has 17.0.2"]
        with pytest.raises(SystemTooOld):
            c.download_app(exact, tmp_path / "exact.nsp", system="17.0.2")  # nothing says to go on
        assert not (tmp_path / "exact.nsp").exists() and not (tmp_path / "exact.nsp.part").exists()
        c.download_app(exact, tmp_path / "go.nsp", system="17.0.2", on_system=lambda _: True)  # the user goes on
        with pytest.raises(SystemTooOld):
            c.download_app(floor, tmp_path / "stop.nsp", system="17.0.2", on_system=lambda _: False)  # or stops
        c.download_app(exact, tmp_path / "none.nsp")  # no system version given: nothing is said
        # The other ways to download ask too, before they read a byte.
        with pytest.raises(SystemTooOld):
            c.download_from(exact, tmp_path / "from.nsp", system="17.0.2")
        with pytest.raises(SystemTooOld):
            c.download_delta(exact, tmp_path / "delta.nsp", seeds=[], system="17.0.2")
        c.download_from(floor, tmp_path / "from-floor.nsp", system="17.0.2")


def test_l_6_1_8_the_async_client_asks_too(tmp_path: Path) -> None:
    pytest.importorskip("flask")

    async def run(url: str) -> None:
        async with AsyncLanternClient(url, user_agent="MinSystem/1.0", token=DEMO_TOKEN) as c:
            base = None
            async for a in c.iter_apps(page_size=5):
                if a.platform == "switch":
                    base = a
                    break
            assert base is not None
            exact = App.from_json({**base.to_json(), "min_system": {"version": "99.0.0", "exact": True}})
            with pytest.raises(SystemTooOld):
                await c.download_app(exact, tmp_path / "a.nsp", system="17.0.2")

            async def go(_: SystemCheck) -> bool:
                return True  # a coroutine function may answer

            await c.download_app(exact, tmp_path / "b.nsp", system="17.0.2", on_system=go)
            with pytest.raises(SystemTooOld):
                await c.download_delta(exact, tmp_path / "c.nsp", seeds=[], system="17.0.2")
            with pytest.raises(SystemTooOld):
                await c.download_from(exact, tmp_path / "d.nsp", system="17.0.2")

    with serve("flask") as url:
        asyncio.run(run(url))
