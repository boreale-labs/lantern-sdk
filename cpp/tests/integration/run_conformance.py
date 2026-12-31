#!/usr/bin/env python3
"""Runs the specification's conformance suite against the C++ demo server.

    python3 run_conformance.py --demo lantern_demo_server --suite spec/conformance/run.py [--peer lantern_demo_peer]
        [--origin ORIGIN]

The suite runs ten times, each against a demo server of its own (the
pairing and invitation checks leave their address rate limited for a while):

- anonymously, against the public demo;
- with the demo console's token and its device key (--token, --key), against
  the public demo: the signed requests, the scopes, the pairing flow, the
  requests, the account and its messages, and the administration API
  (--admin-writes: the suite makes an account of its own and deletes it);
- with the same token against the private demo (`--private`), which asks for
  a token on the library, and for telemetry to show it and to keep its history alone (`--telemetry view,history`);
- with the same token against a demo that keeps no encrypted save (`--no-encrypted-saves`), which must refuse one
  (L-9.4-5), nor any app's own backup (`--app-backups off`) or telemetry (`--telemetry off`), families it must then
  not offer (L-9.5-1, L-5.10-1), and whose chunk indexes are cut by lantern-fixed-1 (`--fixed-chunks`, § 22.4);
- with the same token against a demo closed to new backups of an app (`--app-backups closed`), which must refuse one
  and still list those it has (L-9.5-22), and that asks for telemetry for `statistics` and
  `rankings`, from one account, whose console sent what it plays before the suite starts;
- twice more with the same token against a demo that keeps its state in files (`--state DIR`, durable stores,
  persist.hpp): once on a folder that is empty, once on the folder the first left, as after a restart (the
  accounts, their messages, their telemetry, the requests and the sync data of the first are there, and the checks still pass);
- with the same token against a demo whose owner requires a section and a use of telemetry and proposes another
  (`--telemetry-required system,view --telemetry-proposed play`, § 5.10): the handshake's `asks`, and the pairing
  that lacks what is required;
- twice against a demo in maintenance, closed to its administrators too (`--maintenance`, § 4.4), anonymously and with the
  token: the suite then checks what the maintenance says and closes, and leaves the closed families out.

With `--peer`, the second run has a console that shares the demo's files (examples/demo_peer.cpp) answer on the
server's grants and permits, and starts it again from its file, its server within reach then away (--peer-restart):
it serves as before, refuses a device revoked since, and gives its card (L-27.4-7, L-27.5-10).

Each run starts the demo (examples/demo_server.cpp, on a free loopback port,
which the demo prints as its URL), runs `run.py URL --origin ORIGIN`, and stops
the demo. It fails when a check fails, when a check of the families the demo
serves (the library with its titles, changes and sections, homebrew, cheats, saves with the encrypted ones, the
apps' own backups, requests, the account, messages, telemetry, administration with its invitations and rating caps, events with their long poll,
grants for peers and the mirrors they name, sync, the line for the files, permits, pairing, signatures) is not a pass, when an unexpected
warning is raised, or, with the token, when Lantern Core, +titles, +homebrew, +saves, +cheats, +requests,
+account, +messages, +admin, +events, +peers, +sync and +offline (+app_backups, +telemetry and +groups where the demo takes them) are not among the levels reached (without one the suite cannot
check signed requests, nor the saves, which need the scope `saves`, and says so).
Warnings allowed: plain HTTP on loopback, and JSON that is not compressed with zstd or br unless the build links
libzstd or libbrotli (`--compressed`: compression.json must then pass). Standard library only; the suite's schema checks need jsonschema and referencing
(spec/tools/requirements.txt), and are left out without them.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.request import urlopen

ORIGIN = "https://app.example.org"
# The demo console's token and the phrase its device key is made from: the
# same as examples/demo_accounts.hpp, for the demo only.
TOKEN = "et_demo-0123456789abcdef0123456789abcdef"
KEY_PHRASE = "Mira's fictional console key"

# The checks that must pass, not be skipped, by what the demo serves.
LIBRARY = [
    "handshake.well-known", "handshake.v1", "handshake.anonymous", "handshake.platforms",
    "auth.unknown-token", "auth.unknown-handshake", "auth.basic-refused",
    "apps.first-page", "apps.pages.name", "apps.pages.added", "apps.pages.release", "apps.sha256",
    "apps.platforms", "apps.page-size", "apps.bad-cursor", "apps.filters", "apps.etag",
    "platforms.filter", "platforms.query", "platforms.unknown", "platforms.bad-name", "platforms.vary",
    "missing.no-platform", "missing.installed", "missing.up-to-date", "missing.base", "missing.malformed",
    "files.whole", "files.ranges", "files.unsatisfiable", "files.unknown",
    "schema.refused.library", "errors.unknown-route", "errors.problem", "errors.never-200",
    "errors.www-authenticate", "auth.no-basic", "documents.schema", "documents.type", "documents.limits",
    "documents.date", "language.problem", "features.library",
    "cors.preflight", "cors.max-age", "cors.responses", "cors.other-origin", "cors.credentials",
]
# What the server says of itself (§ 4.2), its icon included, the same for every caller.
ABOUT = ["handshake.about"]
# The families the library offers beside the apps: changes (§ 6.4), sections (§ 6.5; the suite only
# probes the route, as `features.sections`) and titles (§ 7), images and title changes included.
CATALOG = [
    "features.changes", "features.sections", "features.titles", "changes.token", "changes.bad-token",
    "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit", "titles.images", "titles.changes",
    "titles.bad-token",
]
# Homebrew (§ 8, read with the scope library) and cheat sets (§ 10, whose scope everyone holds on a
# public server).
HOMEBREW = [
    "features.homebrew", "homebrew.pages", "homebrew.entries", "homebrew.manifests", "homebrew.kinds",
    "homebrew.filters", "homebrew.requires", "homebrew.ports", "homebrew.packages", "homebrew.signatures",
    "homebrew.updates", "homebrew.updates-platform", "homebrew.unknown", "schema.refused.homebrew",
]
CHEATS = ["features.cheats", "cheats.sets", "cheats.text", "cheats.unknown"]
# Save backups (§ 9), for a token with the scope saves: the listing, the resumable upload, one request, the
# archive back, deletion; the encrypted ones (§ 9.4) are kept as sent.
SAVES = [
    "features.saves", "saves.limits", "saves.list", "saves.no-platform", "saves.upload", "saves.read",
    "saves.upload-digest", "saves.upload-too-large", "saves.single", "saves.lineage", "saves.heads", "saves.cleanup", "schema.refused.saves",
]
ENCRYPTED_SAVES = ["e2e.upload"]
# An app's own backups, encrypted on the device (§ 9.5), for a token with the scope app_backups: the limits, what is
# refused, one sent, listed, read back and opened, the oldest dropped, those of a homebrew erased.
APP_BACKUPS = [
    "features.app_backups", "app-backups.limits", "app-backups.list", "app-backups.refused", "app-backups.cycle",
    "app-backups.parts", "app-backups.kept", "app-backups.erase",
]
# A server that takes no new one says so, and still lists those it has (L-9.5-22).
CLOSED_APP_BACKUPS = ["features.app_backups", "app-backups.limits", "app-backups.list", "app-backups.closed"]
# Requests for games (§ 11), for a token with the scope requests.
REQUESTS = ["features.requests", "requests.list", "requests.create", "requests.delete"]
# One's own account (§ 5.8), for a token with the scope account: what it says, its devices, its activity, the
# calling device's name and app, a download noted once, signing out; and, with an account the suite makes, that each
# sees its own alone.
ACCOUNT = [
    "features.account", "account.offered", "account.view", "account.devices", "account.activity", "account.device",
    "account.download", "account.sign-out", "account.own",
]
# Messages with the administrators (§ 5.9), for a token with the scopes messages and admin: the limits, the listing,
# what is refused, a message kept once, the answers, the event, the messages a minute.
MESSAGES = [
    "features.messages", "messages.limits", "messages.list", "messages.refused", "messages.write", "messages.admin",
    "messages.event", "messages.rate-limit",
]
# What a message holds beyond its text, where the server offers it (the C API's demo does not): blocks, buttons and ways
# to be shown, the level quiet, an image, the account's answer, what was seen by who agrees.
MESSAGE_PARTS = ["messages.parts", "messages.quiet", "messages.image", "messages.answer", "messages.views"]
# Telemetry (§ 5.10), for a token with the scope account: the limits, the listing, what is refused, an entry sent and
# read back, a choice stopped, the uses in effect alone, its history, what ends it.
TELEMETRY = [
    "features.telemetry", "telemetry.limits", "telemetry.list", "telemetry.refused", "telemetry.cycle",
    "telemetry.stop", "telemetry.uses", "telemetry.history", "telemetry.end", "telemetry.transfers",
]
# With the use `rankings` too: from how many accounts, and what is kept for it alone.
RANKINGS = ["telemetry.rankings"]
# The administration API (§ 5.5-5.7), for a token with the scope admin: accounts (the suite makes one of its own
# and deletes it: --admin-writes), pairings approved with a rating cap that hides what is above it, refused, devices
# revoked, an invitation redeemed, the requests of every account decided.
ADMIN = [
    "admin.users", "admin.users-write", "admin.pairings", "admin.rating-cap", "admin.refuse", "admin.devices",
    "admin.invitations", "admin.requests", "admin.users-delete",
]
# Events (§ 18), for a token with the scope requests (it makes events of its own): the stream, resuming with
# Last-Event-ID, a bad id, the heartbeat, the streams a token may hold, a revoked device's stream ended, and
# the long poll of changes (§ 18.3).
EVENTS = [
    "features.events", "events.stream", "events.resume", "events.bad-token", "events.heartbeat", "events.limit",
    "events.revoked", "events.long-poll", "events.rating-cap",
]
# Grants for peers (§ 19.3), read with the scope library: the grant key in the handshake, grants that verify.
# The mirrors it announces (§ 19.2) are read too: the demo runs one, a second server of the same files with no
# token, which --fetch-mirrors reads. The peer (§ 19.4) is a console's program, not a server's: its checks need
# --peer and are left out.
PEERS = ["features.peers", "peers.handshake", "peers.grant", "peers.mirrors", "peers.mirrors-fetch", "values.hex-case"]
# The mirror that its grants name (§ 19.7), which this script runs (`{source}`): it serves the holder of a grant alone.
SOURCES = ["peers.sources", "peers.sources-fetch"]
# What it says of the pace of its files (§ 6.7): whose limit it is, to a token alone.
PACE = ["files.pace"]
LIMITED = ["--pace", "limited;on=account;for=60"]
# Sync (§ 20), for a token with the scopes sync.read and sync.write: the overview with the device's id, items
# merged by the rule, a date far ahead, If-Match, another generation, another device's item, malformed items.
SYNC = [
    "features.sync", "sync.overview", "sync.write", "sync.future", "sync.if-match", "sync.generation",
    "sync.installed", "sync.malformed",
]
# Differential updates (§ 22), read with the scope library: the demo's two updates of one game are large enough
# for a chunk index, so the indexes, their route and a newer version put together from an older one are checked.
DELTAS = ["features.deltas", "deltas.index", "deltas.cut", "deltas.route", "deltas.update", "cache.immutable"]
# The line for the files (§ 25), read with the scope library: where the device stands, a file asked by a client that can
# wait and by one that cannot, a place given back. The demo's line has room for everyone.
QUEUE = ["features.queue", "queue.look", "queue.file", "queue.leave", "queue.older", "queue.cleanup"]
# What the server signs for when it is away (§ 27), for a token bound to a key: the permit and the list of its files,
# what was withdrawn, a console's card. The holder (§ 27.4) is a console's program, not a server's: SHARING, with --peer.
GROUPS = ["groups.bound", "groups.cycle", "groups.refused", "groups.erase"]
OFFLINE = [
    "features.offline", "offline.handshake", "offline.permit", "offline.files", "offline.withdrawn", "offline.card",
]
# A console that shares, on a grant and on a permit, then started again without its server.
SHARING = [
    "peer.refused", "peer.serves", "peer.rate",
    "offline.holder", "offline.restart", "offline.restart-withdrawn", "offline.restart-card",
]
# Pairing (§ 5.2, § 5.4) is offered to every caller, anonymous included.
PAIRING = [
    "handshake.auth", "pairing.offered", "pairing.code", "pairing.verify-complete", "pairing.waiting",
    "pairing.state", "pairing.slow-down", "pairing.unknown", "pairing.key", "pairing.after-slow-down",
    "invitations.rate-limit", "pairing.rate-limit", "schema.refused.pairing", "features.pairing",
    "admin.refused", "features.admin",
]
# With the console's token, bound to its key: it holds cheats.write, so a set is written, replaced and
# deleted; anonymously, writing is refused.
WITH_TOKEN = [
    "cheats.write-cycle",
    "handshake.account", "features.anonymous", "caching.private", "auth.tokens",
    "signatures.unsigned", "signatures.invalid", "signatures.stale", "signatures.replayed",
    "signatures.digest", "signatures.accept-signature",
]
# A server whose owner requires something of every device (§ 5.10).
ASKS = ["handshake.asks", "pairing.agreement"]
# What only a private server shows.
PRIVATE = ["auth.missing"]
# A server that keeps no encrypted backup refuses one.
NO_ENCRYPTED = ["e2e.not-offered"]
# Anonymous callers: writing a cheat set is refused
ANONYMOUS = ["cheats.write"]
# A server in maintenance (§ 4.4): what the handshake says of it, and the 503 of the families it closes.
IN_MAINTENANCE = ["maintenance.said", "maintenance.closed"]
# Plain HTTP on loopback, and JSON that the server does not compress (§ 2.1).
WARNINGS = ["transport.https", "compression.json"]

BASE = LIBRARY + ABOUT + CATALOG + HOMEBREW + CHEATS + DELTAS + QUEUE + PAIRING
CORE_LEVELS = ("Lantern Core", "+titles", "+homebrew", "+saves", "+cheats", "+requests", "+account",
               "+messages", "+admin", "+events", "+peers", "+sync", "+deltas", "+offline")

# (name, the demo's flags, whether it has a token, the levels it must reach, the checks that must pass)
RUNS = [
    ("anonymous", ["--source", "{source}", *LIMITED], False, (), BASE + ANONYMOUS + SOURCES + PACE),
    ("token", ["--source", "{source}", *LIMITED], True, CORE_LEVELS + ("+encrypted_saves", "+groups", "+app_backups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + TELEMETRY + RANKINGS + ADMIN + EVENTS
     + PEERS + SOURCES + PACE + SYNC + OFFLINE),
    ("private, with a token", ["--private", "--telemetry", "view,history", "--app-backup-parts", "required"], True, CORE_LEVELS + ("+encrypted_saves", "+groups", "+app_backups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + TELEMETRY + ADMIN + EVENTS
     + PEERS + SYNC + OFFLINE
     + PRIVATE),
    ("without encrypted saves, app backups nor telemetry", ["--no-encrypted-saves", "--app-backups", "off", "--telemetry", "off", "--fixed-chunks"], True,
     CORE_LEVELS,
     BASE + WITH_TOKEN + SAVES + NO_ENCRYPTED + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + ADMIN + EVENTS
     + PEERS + SYNC + OFFLINE),
    ("closed to new app backups, telemetry for statistics and rankings",
     ["--app-backups", "closed", "--telemetry", "statistics,rankings", "--rankings-accounts", "1"], True,
     CORE_LEVELS + ("+encrypted_saves", "+groups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + CLOSED_APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS
     + [check for check in TELEMETRY if check != "telemetry.history"] + RANKINGS + ["sections.rankings"] + ADMIN + EVENTS + PEERS + SYNC + OFFLINE),
    ("durable state, first start", ["--state", "{state}"], True, CORE_LEVELS + ("+encrypted_saves", "+groups", "+app_backups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + TELEMETRY + RANKINGS + ADMIN + EVENTS
     + PEERS + SYNC + OFFLINE),
    ("durable state, restarted", ["--state", "{state}"], True, CORE_LEVELS + ("+encrypted_saves", "+groups", "+app_backups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + TELEMETRY + RANKINGS + ADMIN + EVENTS
     + PEERS + SYNC + OFFLINE),
    ("that requires a section and a use of telemetry, and proposes another",
     ["--telemetry-required", "system,view", "--telemetry-proposed", "play"], True,
     CORE_LEVELS + ("+encrypted_saves", "+groups", "+app_backups", "+telemetry"),
     BASE + WITH_TOKEN + SAVES + ENCRYPTED_SAVES + GROUPS + APP_BACKUPS + REQUESTS + ACCOUNT + MESSAGES + MESSAGE_PARTS + TELEMETRY + RANKINGS + ADMIN + EVENTS
     + PEERS + SYNC + OFFLINE + ASKS),
    ("in maintenance, anonymous", ["--maintenance"], False, (), IN_MAINTENANCE),
    ("in maintenance, with a token", ["--maintenance"], True, (), IN_MAINTENANCE),
]


class Mirror(ThreadingHTTPServer):
    """A mirror that the demo names in its grants (§ 19.7): it holds the files of the demo's apps, and gives one to the
    holder of a grant for it alone (L-19.7-13)."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), MirrorHandler)
        self.client, self.files, self.keys = importlib.import_module("lantern_client"), {}, {}
        self.url = f"http://127.0.0.1:{self.server_port}/blobs"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def copy(self, server):
        def read(path):
            with urlopen(server.rstrip("/") + path, timeout=10) as reply:
                return reply.read()
        hello = json.loads(read("/.well-known/lantern"))
        self.keys = {hello["uid"]: base64.b64decode(hello["peers"]["key"])}
        for app in json.loads(read("/api/lantern/v1/apps?page_size=500"))["items"]:
            data = read(app["file"])
            if hashlib.sha256(data).hexdigest() == app["sha256"]:
                self.files[app["sha256"]] = data


class MirrorHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sha256 = self.path.removeprefix("/blobs/")
        grant = self.server.client.read_grant(self.headers.get("Lantern-Grant"), self.server.keys, time.time())
        if grant is None or grant["sha256"] != sha256:
            self.send_error(403)
        elif sha256 not in self.server.files:
            self.send_error(404)
        else:
            digest = base64.b64encode(bytes.fromhex(sha256)).decode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.server.files[sha256])))
            self.send_header("Repr-Digest", f"sha-256=:{digest}:")
            self.end_headers()
            self.wfile.write(self.server.files[sha256])

    def log_message(self, *args):
        pass


class Console(ThreadingHTTPServer):
    """The console that shares, at `peer`, and what has it started again for --peer-restart: a POST to `url`/up, or to
    `url`/down, for which its server's address is one that nobody answers."""

    daemon_threads = True

    def __init__(self, program, server, state):
        super().__init__(("127.0.0.1", 0), ConsoleHandler)
        self.program, self.server, self.state, self.running = program, server, state, None
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.peer = self.start("/up")
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def start(self, path):
        port = str(urlsplit(self.peer).port) if self.running else "0"
        self.stop()
        self.running = subprocess.Popen([self.program, self.server if path == "/up" else "http://127.0.0.1:1", port, self.state],
                                        stdout=subprocess.PIPE, text=True)
        return self.running.stdout.readline().strip()

    def stop(self):
        if self.running:
            self.running.kill()  # as a console that is turned off: it has no time to write anything
            self.running.wait(timeout=10)
            self.running.stdout.close()


class ConsoleHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(204 if self.server.start(self.path) == self.server.peer else 500)
        self.end_headers()

    def log_message(self, *args):
        pass


def suite_module(args):
    folder = os.path.dirname(os.path.abspath(args.suite))
    if folder not in sys.path:
        sys.path.insert(0, folder)
    return importlib.import_module("run")


def play(args, url, seed):
    """Sends, as the demo's console, that it plays three games of the demo's library: what a ranking needs."""
    suite = suite_module(args)
    today = datetime.now(timezone.utc).date()
    weeks = ["{}-W{:02}".format(*(today - timedelta(weeks=n)).isocalendar()) for n in range(9, 0, -1)]
    titles = [{"title_id": title, "weeks": {weeks[-1]: 60}}
              for title in ("0100AB1200010000", "0100CD3400020000", "0100EF5600030000")]
    document = {"schema": 1, "consent": "Zk3vQ0s1T9bXhR7mWc2LpA", "uses": ["rankings"], "rankings_accounts": 1,
                "app": {"name": "ExampleShelf", "version": "2.7.0"},
                "play": {"first_week": weeks[0], "last_week": weeks[-1], "titles": titles}}
    reply = suite.Client(urlsplit(url), TOKEN, None, 10, seed).request(
        "PUT", urlsplit(url).path.rstrip("/") + "/api/lantern/v1/telemetry/k7Xc2Rj9TqLw4VbZs81NfA/org.example.exampleshelf",
        body=document, platform="switch")
    if reply.status != 201:
        print(f"the console's telemetry was not taken: {reply}", file=sys.stderr)
    return reply.status == 201


def run_once(args, key_file, name, flags, token, levels_needed, required):
    console = None
    suite_module(args)  # its folder is on the path from now on
    mirror = Mirror() if "--source" in flags else None
    flags = [flag.replace("{state}", args.state) for flag in flags]
    if mirror:
        flags = [flag.replace("{source}", mirror.url) for flag in flags]
    demo = subprocess.Popen([args.demo, "0"] + flags, stdout=subprocess.PIPE, text=True)
    try:
        url = demo.stdout.readline().strip()
        if not url.startswith("http://127.0.0.1:"):
            print(f"the demo server did not say where it listens: {url!r}", file=sys.stderr)
            return False
        if mirror:
            mirror.copy(url)
        if "--rankings-accounts" in flags and not play(args, url, hashlib.sha256(KEY_PHRASE.encode()).digest()):
            return False
        command = [sys.executable, args.suite, url, "--origin", args.origin, "--fetch-mirrors"]
        if token:
            command += ["--token", TOKEN, "--key", key_file, "--admin-writes"]
        if args.peer and name == "token":
            console = Console(args.peer, url.rstrip("/"), args.state + ".console")
            required = required + SHARING
            command += ["--peer", console.peer, "--peer-offline", "--peer-restart", console.url]
        if any(importlib.util.find_spec(m) is None for m in ("jsonschema", "referencing")):
            command.append("--no-schemas")
        run = subprocess.run(command, capture_output=True, text=True, check=False)
    finally:
        if console:
            console.shutdown()
            console.server_close()
            console.stop()
        demo.terminate()
        demo.wait(timeout=10)
        if mirror:
            mirror.shutdown()
            mirror.server_close()
    print(f"== {name}")
    print(run.stdout)
    print(run.stderr, file=sys.stderr)
    summary = re.search(r"(\d+) passed, (\d+) failed, (\d+) warning\(s\), (\d+) skipped", run.stdout)
    levels = re.search(r"Levels reached[^\n]*:\s*([^\n]*)", run.stdout)
    if summary is None or levels is None:
        print(f"{name}: the suite's report could not be read", file=sys.stderr)
        return False
    status = {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", run.stdout, re.M)}
    problems = []
    if int(summary.group(2)):
        problems.append(f"{summary.group(2)} check(s) failed")
    # Anonymously, the checks of signed requests are left out (a server that signs needs a token for them)
    if not all(level in levels.group(1) for level in levels_needed):
        problems.append(f"levels reached: {levels.group(1)}")
    if token and "+encrypted_saves" not in levels_needed and "+encrypted_saves" in levels.group(1):
        problems.append(f"levels reached: {levels.group(1)}, but this server keeps no encrypted backup")
    for flag, level in (("--app-backups", "+app_backups"), ("--telemetry", "+telemetry")):
        if flag in flags and flags[flags.index(flag) + 1] == "off" and level in levels.group(1):
            problems.append(f"levels reached: {levels.group(1)}, but this server runs with {flag} off")
    problems += [f"{check}: {status.get(check, 'absent')}, expected PASS" for check in required
                 if status.get(check) != "PASS"]
    # In a maintenance the suite looks at nothing else
    if args.compressed and "--maintenance" not in flags and status.get("compression.json") != "PASS":
        problems.append(f"compression.json: {status.get('compression.json', 'absent')}, expected PASS (zstd or br)")
    problems += [f"{check}: an unexpected warning" for check, s in status.items()
                 if s == "WARN" and check not in WARNINGS]
    for problem in problems:
        print(f"{name}: {problem}", file=sys.stderr)
    if not problems:
        print(f"conformance ({name}): {summary.group(0)}; levels reached: {levels.group(1)}")
    return not problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--demo", required=True, help="the demo server's executable")
    parser.add_argument("--suite", required=True, help="spec/conformance/run.py")
    parser.add_argument("--peer", help="the executable of a console that shares the demo's files")
    parser.add_argument("--compressed", action="store_true",
                        help="the demo was built with libzstd or libbrotli: it must offer zstd or br")
    parser.add_argument("--origin", default=ORIGIN, help="the origin the demo allows (CORS)")
    args = parser.parse_args()

    # The suite reads the device key from a file: its 32-byte seed, in base64
    seed = base64.b64encode(hashlib.sha256(KEY_PHRASE.encode()).digest()).decode()
    with tempfile.TemporaryDirectory() as folder:
        # What the runs with `--state` keep, from one start to the next
        args.state = os.path.join(folder, "state")
        key_file = os.path.join(folder, "demo.key")
        with open(key_file, "w", encoding="ascii") as handle:
            handle.write(seed)
        ok = True
        for name, flags, token, levels_needed, required in RUNS:
            ok = run_once(args, key_file, name, flags, token, levels_needed, required) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
