"""A demo server built from the toolkit, over a small fictional library:
games, homebrew and cheat sets that do not exist, for the tests and the
conformance runs.

    python tests/demo.py --framework flask --port 8080      # or fastapi

It serves anonymously (the scopes library and cheats), and to a caller with
a token. Two ways:

- make_lantern(): an `authenticate` hook takes DEMO_TOKEN (a bearer token the
  server does not issue: no pairing, no signatures);
- make_lantern(accounts=demo_accounts()): the toolkit's own accounts, which
  pair devices (with a key or without), check signed requests, apply rating
  caps and answer the administration API. DEMO_TOKEN is then bound to the
  device key DEMO_KEY: every request it carries is signed.

`python tests/demo.py` serves the second, and `--key-file` writes DEMO_KEY's
seed (base64) where the conformance suite's `--key` reads it. Both curate
sections, take cheat sets written with cheats.write, stream events (a
heartbeat of 5 s), give grants (GRANT_SEED), and keep save backups
(encrypted ones among them), requests, sync data, the accounts' activity and
their messages in memory. `--static
OUT` writes the demo's library as a static library (lantern.static), for
the suite's `--static`, and exits.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import socket
import sys
import threading
import time
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lantern import ed25519
from lantern import homebrew as hb
from lantern.chunks import ALG
from lantern.models import (
    AcceptedVersion,
    Companion,
    Homebrew,
    Players,
    Port,
    PortEngine,
    PortOriginal,
    QueuePlace,
    Rating,
    RequiredDataGroup,
    RequiredFile,
    RequiredHomebrew,
    Requires,
    Signature,
    Title,
    TitleAlsoOn,
    TitleCredits,
    TitlePopularity,
    TitleScores,
)
from lantern.server import (
    DELTAS_MAX,
    DELTAS_MIN,
    Account,
    CompanionAsk,
    CompanionCode,
    LanternApp,
    LineCaller,
    LineFile,
    MemoryActivity,
    MemoryAppBackups,
    MemoryGroups,
    MemoryLibrary,
    MemoryMessages,
    MemoryOffline,
    MemoryPickups,
    MemoryTelemetry,
    MessageParts,
    OfflineSettings,
    ServerAbout,
    ServerRequest,
    make_package,
)
from lantern.server.accounts import SCOPES, MemoryAccounts, User
from lantern.server.saves import MemorySaveStore
from lantern.server.sync import MemorySync
from lantern.server.telemetry import TelemetrySettings
from lantern.server.title_requests import MemoryRequests
from lantern.signatures import DeviceKey
from lantern.telemetry import USES

UID = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"
DEMO_TOKEN = "et_demo-0123456789abcdef0123456789abcdef"
#: The demo device's key, made from a fixed phrase: for the demo only, never a real device's.
DEMO_KEY = DeviceKey(hashlib.sha256(b"Mira's fictional console key").digest())
#: Every scope the demo serves: its admin's.
EVERY_SCOPE = SCOPES
SEED = hashlib.sha256(b"Mira's fictional signing key").digest()  # for the demo only
#: The demo server's grant key (SPEC.md § 19.3), made from a fixed phrase: for the demo only.
GRANT_SEED = hashlib.sha256(b"Demo shelf's fictional grant key").digest()
BASE = "/api/lantern"


def zipped(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, (2026, 10, 30, 12, 0, 0))
            info.external_attr = 0o100644 << 16
            z.writestr(info, data)
    return out.getvalue()


def sign(entry: Homebrew) -> None:
    """Sign every package of `entry` with the demo key (SPEC.md § 8.4)."""
    public = base64.b64encode(ed25519.public_key(SEED)).decode()

    def sig(package: Any) -> Signature:
        value = ed25519.sign(SEED, hb.signed_message(entry, package))
        return Signature(alg="ed25519", public_key=public, value=base64.b64encode(value).decode())

    entry.signature = sig(entry.package)
    for p in hb.packages_of(entry)[1:]:
        p.signature = sig(p)


def blob(label: str, size: int) -> bytes:
    """`size` bytes, the same each run, that are no real game's."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


#: The origin of the page the conformance suite plays (SPEC.md § 2.5): the demo allows this one, none else.
DEMO_ORIGIN = "https://app.example.org"


def delta_pair() -> tuple[bytes, bytes]:
    """(older, newer): two versions of one update whose bytes are mostly the same (SPEC.md § 22): the newer is the
    older with 2,000 bytes inserted at 150,000 and 1,000 replaced at 260,000, so that most chunks are shared."""
    old = blob("glass-orchard-old", 400_000)
    new = old[:150_000] + blob("an insertion", 2_000) + old[150_000:260_000] + blob("a change", 1_000) + old[261_000:]
    return old, new


def build_library(delta: bool = False, chunker: str = ALG) -> MemoryLibrary:
    """The demo's library. `delta`: with the two versions of an update that share most of their bytes
    (delta_pair()), which the server cuts into chunks (SPEC.md § 22): the conformance suite and the tests of
    differential updates ask for them, the other tests count the apps without."""
    lib = MemoryLibrary(base=BASE, deltas=(DELTAS_MIN, DELTAS_MAX), chunker=chunker)
    # Switch games: a base, two updates and an add-on; a second game; an Android app.
    games = [
        ("Lumen Drift", "0100AB1200010000", "0100AB1200010000", "base", 0, "1.0.0", "nsp", 5000),
        ("Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 65536, "1.1.0", "nsz", 1200),
        ("Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 131072, "1.2.0", "nsz", 1500),
        ("Lumen Drift: Comet Pack", "0100AB1200010000", "0100AB1200011001", "dlc", 0, None, "nsp", 600),
        ("Copper Moth", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.0.0", "xci", 4000),
        ("Copper Moth", "0100CD3400020000", "0100CD3400020800", "update", 196608, "1.3.0", "nsp", 900),
        ("Quiet Tide", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsp", 0),
    ]
    for i, (name, title_id, app_id, kind, version, version_name, fmt, size) in enumerate(games):
        lib.add_app_file(
            data=blob(f"{app_id}v{version}", size),
            platform="switch",
            title_id=title_id,
            app_id=app_id,
            type=kind,
            version_code=version,
            version_name=version_name,
            name=name,
            format=fmt,
            added=f"2026-10-{10 + i:02d}T12:00:00Z",
        )
    # Variants of one game (SPEC.md § 6.1): the same app_id and version_code in another format, one needing
    # the firmware's compression layer; and a package that includes the update it was built from.
    lib.add_app_file(
        data=blob("0100EF5600030000v0z", 0),
        platform="switch",
        title_id="0100EF5600030000",
        app_id="0100EF5600030000",
        type="base",
        version_code=0,
        version_name="1.0.0",
        name="Quiet Tide",
        format="nsz",
        added="2026-10-16T12:00:00Z",
        requires=["fs-compression"],
    )
    lib.add_app_file(
        data=blob("0100CD3400020000v0xcz", 3000),
        platform="switch",
        title_id="0100CD3400020000",
        app_id="0100CD3400020000",
        type="base",
        version_code=0,
        version_name="1.3.0",
        name="Copper Moth",
        format="xcz",
        added="2026-10-17T12:00:00Z",
        requires=["fs-compression", "sigpatch"],
        includes=[("0100CD3400020800", 196608)],
    )
    if delta:
        for version, data, name in zip((65536, 196608), delta_pair(), ("1.1.0", "1.3.0"), strict=True):
            lib.add_app_file(
                data=data,
                platform="switch",
                title_id="0100AA7800040000",
                app_id="0100AA7800040800",
                type="update",
                version_code=version,
                version_name=name,
                name="Glass Orchard",
                format="nsz",
                added="2026-10-18T12:00:00Z",
            )
        lib.add_title(
            Title(
                platform="switch",
                title_id="0100AA7800040000",
                name="Glass Orchard",
                release="2025-09-12",
                genres=["simulation"],
            )
        )
    lib.add_app_file(
        data=blob("lumen-android", 2048),
        platform="android",
        title_id="org.example.lumendrift",
        app_id="org.example.lumendrift",
        type="base",
        version_code=12,
        version_name="1.2.0",
        name="Lumen Drift",
        format="apk",
        added="2026-10-20T12:00:00Z",
        mirrors=["https://mirror.example.org/lumen-drift-1.2.0.apk"],
    )
    lib.add_title(
        Title(
            platform="switch",
            title_id="0100AB1200010000",
            name="Lumen Drift",
            language="en",
            publisher="Northwind Toys",
            developer="Northwind Toys",
            release="2025-11-02",
            genres=["adventure", "puzzle"],
            tags=["co-op", "space"],
            players=Players(min=1, max=2, online=False),
            ratings=[Rating(system="PEGI", rating="7")],
            languages=["en", "fr"],
            summary="Guide a drifting lantern between quiet planets.",
            # The fuller sheet (§ 7.1). Of `similar`, only Copper Moth is served: not itself, nor a game unknown here.
            scores=[TitleScores(source="Example Press", by="critics", score=82, count=41)],
            popularity=TitlePopularity(score=64, trend=12),
            similar=["0100CD3400020000", "0100AB1200010000", "0100000000990000"],
            also_on=[TitleAlsoOn(store="steam", name="Steam", url="https://store.example.org/app/900010")],
            credits=[TitleCredits(about="summary", source="Example Encyclopedia", license="CC-BY-SA-4.0")],
        )
    )
    lib.add_title(
        Title(
            platform="switch",
            title_id="0100CD3400020000",
            name="Copper Moth",
            release="2026-02-14",
            genres=["platformer"],
            summary="A moth of copper looks for the moon.",
        )
    )
    lib.add_title(
        Title(
            platform="switch",
            title_id="0100EF5600030000",
            name="Quiet Tide",
            release="2024-06-30",
            genres=["simulation"],
        )
    )
    lib.add_title(
        Title(
            platform="android",
            title_id="org.example.lumendrift",
            name="Lumen Drift",
            release="2026-03-01",
            genres=["adventure"],
        )
    )
    add_homebrew(lib)
    apps = sorted(lib.apps(), key=lambda a: a.added or "", reverse=True)
    lib.add_section("new", "New this month", [a.id for a in apps[:4]])
    lib.add_section("co-op", "Play together", [a.id for a in apps if a.title_id == "0100AB1200010000"])
    lib.add_cheat(
        platform="switch",
        title_id="0100AB1200010000",
        build_id="AB12CD34EF560789",
        source="Community list",
        note="Endless lamp oil",
        text="[Endless lamp oil]\n04000000 0011A0B0 00000063\n",
    )
    lib.add_cheat(
        platform="switch",
        title_id="0100AB1200010000",
        build_id="AB12CD34EF560789",
        source="Mira",
        text="[Slow comets]\n04000000 0011A0C8 00000001\n",
    )
    lib.add_cheat(
        platform="switch",
        title_id="0100CD3400020000",
        build_id="0123456789ABCDEF",
        source="Community list",
        text="[Moon jump]\n04000000 00ABC010 0000FFFF\n",
    )
    return lib


def add_homebrew(lib: MemoryLibrary) -> None:
    # A signed archive, with a manifest under the Switch's free roots.
    star = "org.example.starjar"
    data = zipped(
        {f"switch/{star}/starjar.nro": blob("starjar.nro", 700), f"config/{star}/settings.ini": b"[jar]\nstars=12\n"}
    )
    package, file = make_package(data, "zip", platform="switch", homebrew_id=star)
    entry = Homebrew(
        id=star,
        platform="switch",
        kind="tool",
        name="Star Jar",
        author="Mira",
        version="1.2.0",
        build=10200,
        license="MIT",
        summary="Keep the stars you saw tonight.",
        genres=["education"],
        tags=["notes"],
        requires=Requires(text="Atmosphère 1.7 or later", min={"atmosphere": "1.7.0"}),
        updated="2026-10-29T08:00:00Z",
        package=package,
    )
    sign(entry)
    lib.add_homebrew(entry, {package.file: file})
    # The same id built for the 3DS: a single .3dsx.
    package, file = make_package(blob("starjar.3dsx", 300), "3dsx", platform="3ds", homebrew_id=star)
    lib.add_homebrew(
        Homebrew(
            id=star,
            platform="3ds",
            kind="tool",
            name="Star Jar",
            author="Mira",
            version="1.1.0",
            build=10100,
            package=package,
        ),
        {package.file: file},
    )
    # A single .nro, a game.
    clock = "org.example.mothclock"
    package, file = make_package(blob("mothclock.nro", 400), "nro", platform="switch", homebrew_id=clock)
    lib.add_homebrew(
        Homebrew(
            id=clock,
            platform="switch",
            kind="game",
            name="Moth Clock",
            author="Oren",
            version="0.4.0",
            build=400,
            genres=["puzzle"],
            package=package,
        ),
        {package.file: file},
    )
    # An overlay: a root that needs consent, and a loader it needs.
    glow = "org.example.glowmeter"
    package, file = make_package(
        blob("glow.ovl", 256), "ovl", platform="switch", homebrew_id=glow, file_name="glowmeter.ovl"
    )
    lib.add_homebrew(
        Homebrew(
            id=glow,
            platform="switch",
            kind="overlay",
            name="Glow Meter",
            author="Oren",
            version="1.0.0",
            build=100,
            requires=Requires(
                text="An overlay loader", homebrew=[RequiredHomebrew(id="org.example.overlay-loader", min_build=1)]
            ),
            package=package,
        ),
        {package.file: file},
    )
    # A port: the user brings the original game's data.
    port_id = "org.example.tidewalk-port"
    data = zipped(
        {
            f"switch/{port_id}/tidewalk.nro": blob("tidewalk.nro", 500),
            f"switch/{port_id}/readme.txt": b"Bring tide.pak from your own copy.\n",
        }
    )
    package, file = make_package(data, "zip", platform="switch", homebrew_id=port_id)
    pak = blob("tide.pak 1.0", 512)
    lib.add_homebrew(
        Homebrew(
            id=port_id,
            platform="switch",
            kind="port",
            name="Tidewalk Port",
            author="Oren",
            version="0.3.0",
            build=300,
            genres=["adventure"],
            license="GPL-2.0-or-later",
            package=package,
            port=Port(
                original=PortOriginal(name="Tidewalk", year=1999, developer="Northwind Toys"),
                engine=PortEngine(name="Shoreline", version="0.3.0"),
                data_root="/switch/tidewalk/",
                assets="user_owned",
                requires_data=[
                    RequiredFile(
                        path="data/tide.pak",
                        size=len(pak),
                        accept=[AcceptedVersion(label="1.0", sha256=hashlib.sha256(pak).hexdigest())],
                        hint="tide.pak, in the folder where Tidewalk is installed.",
                    ),
                    RequiredDataGroup(
                        one_of=[
                            [RequiredFile(path="music/full.pak", hint="From the soundtrack.")],
                            [RequiredFile(path="music/demo.pak", hint="From the free demo.")],
                        ],
                        optional=True,
                    ),
                ],
            ),
        ),
        {package.file: file},
    )
    # A Linux port, a package per architecture, signed.
    harbor = "org.example.harborglow"
    files = {}
    packages = []
    for arch in (["aarch64", "armhf"], ["x86_64"]):
        data = zipped(
            {
                "Harbor Glow.sh": b"#!/bin/sh\nexec ./org.example.harborglow/harbor\n",
                f"{harbor}/harbor.{arch[0]}": blob(f"harbor.{arch[0]}", 300),
            }
        )
        p, f = make_package(data, "zip", platform="linux", homebrew_id=harbor, arch=arch)
        packages.append(p)
        files[p.file] = f
    entry = Homebrew(
        id=harbor,
        platform="linux",
        kind="port",
        name="Harbor Glow",
        author="Mira",
        version="2.0.0",
        build=20000,
        genres=["simulation"],
        requires=Requires(text="glibc 2.30, OpenGL ES 2, 512 MiB", min={"glibc": "2.30", "ram_mb": 512}, gpu=["gles2"]),
        package=packages[0],
        packages=packages[1:],
        port=Port(
            original=PortOriginal(name="Harbor Glow"),
            engine=PortEngine(name="Beacon"),
            data_root=f"/{harbor}/data/",
            assets="user_owned",
            requires_data=[RequiredFile(path="HARBOR.PAK", hint="From your own copy.")],
        ),
    )
    sign(entry)
    lib.add_homebrew(entry, files)
    # An Android app, installed by the system.
    remote = "org.example.mothremote"
    package, file = make_package(
        blob("remote.apk", 300), "apk", platform="android", homebrew_id=remote, arch=["aarch64", "armhf"]
    )
    lib.add_homebrew(
        Homebrew(
            id=remote,
            platform="android",
            kind="tool",
            name="Moth Remote",
            author="Oren",
            version="3.0",
            build=30,
            system_id=remote,
            package=package,
        ),
        {package.file: file},
    )


def authenticate(request: ServerRequest) -> Account | None:
    header = request.header("Authorization") or ""
    if header == f"Bearer {DEMO_TOKEN}":
        return Account(scopes=frozenset({"library", "cheats"}), name="mira")
    return None


def demo_accounts() -> MemoryAccounts:
    """The demo's accounts: mira, who holds every scope, and DEMO_TOKEN, her console's, bound to DEMO_KEY."""
    accounts = MemoryAccounts([User("mira", EVERY_SCOPE), User("noor", ("library",))])
    accounts.add_token(DEMO_TOKEN, "mira", "Mira's console", EVERY_SCOPE, key=DEMO_KEY.public)
    return accounts


def demo_png(side: int = 96) -> bytes:
    """A square PNG of one colour, drawn here: the demo's icon."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")

    rows = (b"\0" + b"\xf2\xa9\x3b" * side) * side
    header = side.to_bytes(4, "big") * 2 + b"\x08\x02\0\0\0"
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def demo_about() -> ServerAbout:
    return ServerAbout(
        provider="Mira",
        text={
            "en": "A small shelf of games that do not exist.",
            "fr": "Une petite étagère de jeux qui n'existent pas.",
        },
        icon=demo_png(),
        website="https://shelf.example.org/",
        account_url="https://shelf.example.org/account",
    )


class DemoLine:
    """The specification's own line (spec/server/line.py) behind LanternApp's `queue`: what an application writes.
    `app` is set once the application is made."""

    def __init__(self, slots: int | None = 1000, **options: Any) -> None:
        path = Path(__file__).resolve().parents[2] / "spec" / "server" / "line.py"
        spec = importlib.util.spec_from_file_location("lantern_spec_line", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # its dataclasses look for it there
        spec.loader.exec_module(module)
        self.app: LanternApp | None = None
        self.line = module.Line(slots=slots, tell=self._tell, **options)
        #: What each device asked, for the tests: (its key, the file's record).
        self.asked: list[tuple[str, LineFile]] = []

    def _tell(self, key: str, hold: int) -> None:
        if self.app is not None:
            self.app.turn_came(key, hold)

    def place(self, caller: LineCaller, file: LineFile) -> QueuePlace | None:
        self.asked.append((caller.key, file))
        said = self.line.ask(caller.key, caller.user)
        if said is None:
            self.line.sent(caller.key)  # a real one waits for the answer's end
        return QueuePlace.from_json(said) if said is not None else None

    def look(self, caller: LineCaller) -> QueuePlace:
        return QueuePlace.from_json(self.line.look(caller.key, caller.user))

    def leave(self, caller: LineCaller) -> None:
        self.line.leave(caller.key)

    def use_pass(self, caller: LineCaller) -> QueuePlace | None:
        return self.look(caller) if self.line.use_pass(caller.key, caller.user) else None


#: The demo's companion (SPEC.md § 26), the vectors' own: nothing answers there.
COMPANION = Companion(
    uid="0b8e4c12-7a3d-4f65-9e21-5c7d8a9b0e3f",
    name="Holiday house",
    urls=["https://holidays.example.org", "https://192.168.8.20:8443"],
    spki="4a5fd3e0c1b28796a5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0918",
)


class DemoCompanions:
    """What an application writes behind LanternApp's `companions`: here the accounts of `there` have a place, and an
    invitation is a code that opens nothing."""

    def __init__(self, there: tuple[str, ...] = ("mira",), *, lifetime: float = 1800) -> None:
        self.there, self.lifetime, self.listed = there, lifetime, [COMPANION]
        self.asked: list[CompanionAsk] = []
        self.away: Exception | None = None

    def companions(self, user: str, device: str) -> list[Companion]:
        return list(self.listed) if user in self.there else []

    def invite(self, ask: CompanionAsk) -> CompanionCode:
        self.asked.append(ask)
        if self.away is not None:
            raise self.away
        until = datetime.now(UTC) + timedelta(seconds=self.lifetime)
        return CompanionCode("R7WK-3NXD-V9QH-5TMB", until.strftime("%Y-%m-%dT%H:%M:%SZ"))


def make_lantern(library: MemoryLibrary | None = None, **options: Any) -> LanternApp:
    """The demo: its library, events (a heartbeat of 5 s, the shortest, for quick runs), grants with
    GRANT_SEED, and save backups, requests and sync held in memory."""
    if "accounts" not in options:
        options["authenticate"] = authenticate
    options.setdefault("heartbeat", 5)
    options.setdefault("grant_seed", GRANT_SEED)
    options.setdefault("sync", MemorySync())
    options.setdefault("saves", MemorySaveStore())
    options.setdefault("requests", MemoryRequests())
    options.setdefault("about", demo_about())
    options.setdefault("queue", DemoLine())
    if options.get("accounts") is not None:
        options.setdefault("companions", DemoCompanions())
        options.setdefault("activity", MemoryActivity())
        options.setdefault("messages", MemoryMessages())
        options.setdefault("message_parts", MessageParts())
        options.setdefault("app_backups", MemoryAppBackups())
        options.setdefault("pickups", MemoryPickups())
        options.setdefault("groups", MemoryGroups())
        if options["grant_seed"] is not None:
            options.setdefault("offline", MemoryOffline())
            options.setdefault("offline_settings", OfflineSettings(peers=True))
        options.setdefault("app_backups_mode", "open")
        if "telemetry" not in options:
            options["telemetry"] = MemoryTelemetry()
            options.setdefault("telemetry_settings", TelemetrySettings(uses=USES))
    app = LanternApp(
        library or build_library(),
        uid=UID,
        name="Demo shelf",
        base=BASE,
        software=("lantern-protocol demo", "0.1"),
        **options,
    )
    if isinstance(app.queue, DemoLine):
        app.queue.app = app
    return app


def flask_app(lantern: LanternApp) -> Any:
    import flask

    from lantern.server.flask import init_app

    app = flask.Flask("lantern_demo")
    init_app(app, lantern)
    return app


def fastapi_app(lantern: LanternApp) -> Any:
    import fastapi

    from lantern.server.fastapi import include

    app = fastapi.FastAPI()
    include(app, lantern)
    return app


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@contextmanager
def serve(
    framework: str, lantern: LanternApp | None = None, port: int = 0, tls: tuple[Path, Path] | None = None
) -> Iterator[str]:
    """The demo served on loopback, by `framework` (flask or fastapi), in a thread; its URL.

    With `tls` (a certificate file and its key file, PEM) it is served over HTTPS.
    """
    lantern = lantern or make_lantern()
    port = port or free_port()
    scheme = "https" if tls else "http"
    if framework == "flask":
        from werkzeug.serving import make_server

        context = (str(tls[0]), str(tls[1])) if tls else None
        server = make_server("127.0.0.1", port, flask_app(lantern), threaded=True, ssl_context=context)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"{scheme}://127.0.0.1:{port}/"
        finally:
            lantern.shutdown()  # the event streams get shutdown, and end
            server.shutdown()
            thread.join(5)
    elif framework == "fastapi":
        import uvicorn

        config = uvicorn.Config(
            fastapi_app(lantern),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            lifespan="off",
            ssl_certfile=str(tls[0]) if tls else None,
            ssl_keyfile=str(tls[1]) if tls else None,
        )
        userver = uvicorn.Server(config)
        thread = threading.Thread(target=userver.run, daemon=True)
        thread.start()
        for _ in range(200):
            if userver.started:
                break
            time.sleep(0.025)
        try:
            yield f"{scheme}://127.0.0.1:{port}/"
        finally:
            lantern.shutdown()
            userver.should_exit = True
            thread.join(5)
    else:
        raise ValueError(framework)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--framework", choices=("flask", "fastapi"), default="flask")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--key-file", type=Path, help="write the demo token's device key here (its seed, base64)")
    parser.add_argument("--static", type=Path, help="write the demo's library as a static library there, and exit")
    args = parser.parse_args()
    if args.static:
        from lantern.static import export

        done = export(build_library(), args.static, uid=UID, name="Demo shelf", page_size=3)
        print(f"demo: a static library in {args.static}: {done}", flush=True)
        return 0
    if args.key_file:
        args.key_file.write_text(DEMO_KEY.seed_b64() + "\n", encoding="ascii")
    with serve(args.framework, make_lantern(accounts=demo_accounts()), port=args.port) as url:
        print(f"demo: {url} ({args.framework}); token {DEMO_TOKEN}, bound to its key", flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
