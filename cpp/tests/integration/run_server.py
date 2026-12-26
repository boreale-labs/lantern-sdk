#!/usr/bin/env python3
"""Runs the C++ integration tests against the specification's reference
server, on loopback.

    python3 run_server.py --spec SPEC [--tls] [--hostile-server SCRIPT] -- TEST_BINARY [doctest options]

It builds the specification's fictional library (spec/tests/library.py:
Frostline Tales, Moss and Ember, Lea, Noor and Ines…) in a temporary
folder, then starts reference servers on it (python3 -m server):

- a public one, which answers without a token, and LAN discovery on a UDP
  port of its own (SPEC.md § 4.1);
- a private one, paired as a console would (spec/tools/pair_for_ci.py),
  whose token holds every scope and is bound to a device key (§ 5.4);
- a copy of it, that knows the same token and key, whose rankings need one
  account (§ 5.10) and hold nothing yet;
- a reference peer (spec/server/peer.py, § 19.4) holding the library's
  files, with the public server's grants, answering discovery for peers on
  a UDP port of its own;
- the library exported as a static library (§ 21), served as plain files
  by `python3 -m http.server`;
- with --tls, a public one over HTTPS, with a self-signed certificate made
  for the run (openssl), for the TLS adapters' pinning (§ 5.3), and two
  reference peers over HTTPS that take the private server's permits while
  it is away (§ 27): a mirror, and a console of the same account;
- with --hostile-server SCRIPT (or LANTERN_HOSTILE_SERVER), the shared
  malicious test server (python/tools/hostile_server.py): its scenarios
  from `SCRIPT --list`, each served alone (`SCRIPT NAME --port 0`, which
  prints one JSON line: url, token, pin, what to expect), the test binary
  run again for each with `--test-case=hostile*`. Without --tls, the
  scenarios over plain HTTP; with it, those over TLS.

The test binary reads LANTERN_TEST_PUBLIC, LANTERN_TEST_PRIVATE,
LANTERN_TEST_RANKED (the copy of the private one), LANTERN_TEST_TOKEN, LANTERN_TEST_KEY (the device key's seed, base64),
LANTERN_TEST_DISCOVERY_PORT, LANTERN_TEST_PEER (the peer's origin),
LANTERN_TEST_PEER_DISCOVERY_PORT, LANTERN_TEST_STATIC (the static
library's root URL) and LANTERN_TEST_STATIC_DIR (its folder), and with
--tls LANTERN_TEST_TLS, LANTERN_TEST_TLS_SPKI (the SHA-256 of the
certificate's SPKI, hex) and LANTERN_TEST_TLS_ECHO (a server of that
certificate that answers a POST with its body's length and SHA-256),
LANTERN_TEST_MIRROR (its base URL) and, on a machine with an address on a private
network, LANTERN_TEST_CONSOLE_HOST, LANTERN_TEST_CONSOLE_PORT and
LANTERN_TEST_CONSOLE_UID.
With --swap, when Python's `cryptography` is there, LANTERN_TEST_SWAP is a folder of
backups of an app (§ 9.5) sealed by python/src/lantern; the test binary
leaves its own there, which that library then opens. The test binary runs in a folder made for the
run, where it finds tls-cert.pem (the certificate, PEM). A hostile run
reads LANTERN_TEST_HOSTILE (the scenario's JSON line) and, in the folder
made for that scenario, hostile.log (where the server logs each request it
read, one JSON line each). Every server is stopped at the end, whatever
happens. Standard library only, openssl for --tls, and the `cryptography`
package for the hostile TLS scenarios.
"""
import argparse
import hashlib
import http.server
import ipaddress
import json
import os
import random
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


def free_port(kind=socket.SOCK_STREAM):
    """A port that nothing holds, below the range the system hands to outgoing connections (Linux: 32768 and up):
    the tests run side by side, and a client of one could take, between this call and the server's bind, a port
    that the system picked for the other."""
    for _ in range(200):
        port = random.randrange(20000, 32000)
        with socket.socket(socket.AF_INET, kind) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    sys.exit("run_server: no free port")


def wait_for(origin, process, seconds=30, context=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            sys.exit(f"run_server: the server stopped (exit {process.returncode})")
        try:
            with urllib.request.urlopen(origin + "/.well-known/lantern", timeout=2, context=context) as answer:
                if answer.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.2)
    sys.exit("run_server: the server did not answer in time")


def lan_address():
    """An address of this machine on a private network, where alone a console is asked for a file (SPEC.md § 27.5), or
    None. LANTERN_LAN_ADDRESS names one that the routes do not show."""
    named = os.environ.get("LANTERN_LAN_ADDRESS")
    if named:
        return named
    for network in ("10.255.255.255", "172.31.255.255", "192.168.255.255"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((network, 9))  # a route, no packet
                address = s.getsockname()[0]
        except OSError:
            continue
        if any(ipaddress.ip_address(address) in ipaddress.ip_network(n)
               for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            return address
    return None


def wait_for_port(port, process, seconds=60, host="127.0.0.1"):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            sys.exit(f"run_server: a server stopped (exit {process.returncode})")
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    sys.exit("run_server: a server did not listen in time")


def hostile_runs(script, command, env, tls, tmp):
    """Each scenario of the malicious server, served alone, the test binary run against it: the worst exit."""
    python = sys.executable
    def names(*options):
        found = subprocess.run([python, script, "--list", *options], capture_output=True, text=True, check=True,
                               timeout=60)
        return json.loads(found.stdout)

    # Those every library tests, and those only some do yet that hostile_tests.cpp answers
    asked = {scenario["name"] for scenario in names()} | {
        "message-image", "sources-hostile", "later-for-ever", "maintenance-hostile", "pickups-hostile", "queue-hostile",
        "companions-hostile"}
    worst = 0
    for scenario in names("--all"):
        if scenario["name"] not in asked:
            continue
        if bool(scenario.get("tls")) != tls:
            continue
        name = scenario["name"]
        folder = tmp / f"hostile-{name}"
        folder.mkdir()
        log = folder / "hostile.log"
        server = subprocess.Popen([python, script, name, "--port", "0"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=log.open("ab"), text=True, start_new_session=True)
        try:
            line = server.stdout.readline()
            if not line:
                sys.stderr.write(f"run_server: the hostile scenario {name} did not start\n")
                worst = worst or 1
                continue
            run_env = dict(env, LANTERN_TEST_HOSTILE=line.strip())
            code = subprocess.run([*command, "--test-case=hostile*"], env=run_env, cwd=folder).returncode
            if code:
                sys.stderr.write(f"run_server: the hostile scenario {name} failed\n")
            worst = worst or code
        finally:
            stop(server.pid)
            server.wait(10)
    return worst


def self_signed(folder):
    """A certificate for 127.0.0.1, made for this run: (cert, key)."""
    cert, key = folder / "tls-cert.pem", folder / "tls-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=Lantern test",
                    "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


class Echo(http.server.BaseHTTPRequestHandler):
    """Answers a POST with its body's length and SHA-256: "<length> <hex>"."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        left = length = int(self.headers["Content-Length"])
        digest = hashlib.sha256()
        while left:
            got = self.rfile.read(min(left, 65536))
            if not got:  # the client stopped
                self.close_connection = True
                return
            digest.update(got)
            left -= len(got)
        body = f"{length} {digest.hexdigest()}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def echo_over_tls(cert, key):
    """Serves Echo with that certificate, until this script ends; its origin."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", free_port()), Echo)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.handle_error = lambda *_: None  # a client that goes away is part of the test
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"https://127.0.0.1:{server.server_address[1]}"


# What each language seals for the other (SPEC.md § 9.5): fictional, as everywhere.
SWAP_HOMEBREW = "org.example.frostline"
SWAP_KEY = bytes(range(32))


def swap_content(seed, size):
    return bytes((i * 31 + seed) % 253 for i in range(size))


def python_sdk():
    """lantern.e2e of this repository's Python library; None when it cannot seal here (no `cryptography`)."""
    source = Path(__file__).resolve().parents[3] / "python" / "src"
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return None
    if not source.is_dir():
        return None
    sys.path.insert(0, str(source))
    from lantern import e2e
    return e2e


def read_swapped(e2e, folder):
    """Opens with the Python library what the tests sealed with the C++ one: 0, or 1 when one does not open."""
    for name, size in (("small", 120), ("large", 200000)):
        path = folder / f"cpp-{name}.bin"
        try:
            opened = e2e.decrypt(e2e.SaveKey(SWAP_KEY), path.read_bytes(), homebrew=SWAP_HOMEBREW)
        except (OSError, e2e.RefusedBackup) as error:
            sys.stderr.write(f"run_server: the Python library does not open {path.name}: {error}\n")
            return 1
        if opened != swap_content(11, size):
            sys.stderr.write(f"run_server: {path.name} opens to something else\n")
            return 1
    print("run_server: the Python library opened the C++ library's backups")
    return 0


def stop(pid):
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--" not in argv:
        sys.exit("usage: run_server.py --spec SPEC -- TEST_BINARY [options]")
    split = argv.index("--")
    p = argparse.ArgumentParser(description="Integration tests against the reference server.")
    p.add_argument("--spec", required=True, help="the specification's folder (the submodule spec/)")
    p.add_argument("--tls", action="store_true", help="also a public server over HTTPS, self-signed")
    p.add_argument("--swap", action="store_true",
                   help="also exchange an app's backups with the Python library, both ways")
    p.add_argument("--hostile-server", default=os.environ.get("LANTERN_HOSTILE_SERVER"),
                   help="a malicious test server's script, started as python3 SCRIPT --port N")
    args = p.parse_args(argv[:split])
    command = argv[split + 1:]
    spec = Path(args.spec).resolve()
    python = sys.executable

    with tempfile.TemporaryDirectory(prefix="lantern-cpp-") as tmp:
        tmp = Path(tmp)
        library = tmp / "library"
        subprocess.run([python, str(spec / "tests" / "library.py"), str(library)], check=True, cwd=spec,
                       stdout=subprocess.DEVNULL)

        public_port, discovery_port = free_port(), free_port(socket.SOCK_DGRAM)
        dnssd_port = free_port(socket.SOCK_DGRAM)
        public = subprocess.Popen(
            [python, "-m", "server", "--library", str(library), "--port", str(public_port), "--quiet",
             "--state", str(tmp / "public-state.json"), "--saves", str(tmp / "public-saves"),
             "--discovery", "--discovery-port", str(discovery_port), "--dns-sd", "--dns-sd-port", str(dnssd_port)],
            cwd=spec, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=(tmp / "public.log").open("ab"), start_new_session=True)
        others = []     # (process, log) of the other servers this script starts
        private_dir = tmp / "private"
        private_pid = None
        env = dict(os.environ)
        try:
            wait_for(f"http://127.0.0.1:{public_port}", public)
            if args.tls:
                cert, key = self_signed(tmp)
                tls_port = free_port()
                log = tmp / "tls.log"
                tls = subprocess.Popen(
                    [python, "-m", "server", "--library", str(library), "--port", str(tls_port), "--quiet",
                     "--state", str(tmp / "tls-state.json"), "--saves", str(tmp / "tls-saves"),
                     "--tls-cert", str(cert), "--tls-key", str(key)],
                    cwd=spec, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log.open("ab"),
                    start_new_session=True)
                others.append((tls, log))
                unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                unverified.check_hostname, unverified.verify_mode = False, ssl.CERT_NONE
                wait_for(f"https://127.0.0.1:{tls_port}", tls, context=unverified)
                sys.path.insert(0, str(spec))
                from server import lantern_server
                env["LANTERN_TEST_TLS"] = f"https://127.0.0.1:{tls_port}"
                env["LANTERN_TEST_TLS_ECHO"] = echo_over_tls(cert, key)
                env["LANTERN_TEST_TLS_SPKI"] = lantern_server.spki_sha256(cert.read_text(encoding="ascii"))
            # A peer of the public server, holding the library's files (§ 19.4)
            peer_port, peer_discovery = free_port(), free_port(socket.SOCK_DGRAM)
            log = tmp / "peer.log"
            peer = subprocess.Popen(
                [python, "-m", "server.peer", "--folder", str(library), "--server", f"http://127.0.0.1:{public_port}",
                 "--port", str(peer_port), "--name", "Lea's Switch", "--discovery", "--discovery-port",
                 str(peer_discovery), "--quiet"],
                cwd=spec, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log.open("ab"),
                start_new_session=True)
            others.append((peer, log))
            wait_for_port(peer_port, peer)
            env["LANTERN_TEST_PEER"] = f"http://127.0.0.1:{peer_port}"
            env["LANTERN_TEST_PEER_DISCOVERY_PORT"] = str(peer_discovery)
            # The library as a static library (§ 21), as plain files
            exported = tmp / "static"
            subprocess.run([python, "-m", "server", "--library", str(library), "--export", str(exported),
                            "--page-size", "2", "--name", "Lea's static shelf"],
                           cwd=spec, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            static_port = free_port()
            log = tmp / "static.log"
            files = subprocess.Popen(
                [python, "-m", "http.server", str(static_port), "--bind", "127.0.0.1", "--directory", str(exported)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log.open("ab"), start_new_session=True)
            others.append((files, log))
            wait_for_port(static_port, files)
            env["LANTERN_TEST_STATIC"] = f"http://127.0.0.1:{static_port}/"
            env["LANTERN_TEST_STATIC_DIR"] = str(exported)
            private_port = free_port()
            paired = subprocess.run(
                [python, str(spec / "tools" / "pair_for_ci.py"), "--library", str(library), "--workdir",
                 str(private_dir), "--port", str(private_port)],
                cwd=spec, capture_output=True, text=True, timeout=120)
            if (private_dir / "server.pid").exists():
                private_pid = int((private_dir / "server.pid").read_text().strip())
            if paired.returncode != 0:
                sys.stderr.write(paired.stderr)
                return paired.returncode
            env["LANTERN_TEST_PUBLIC"] = f"http://127.0.0.1:{public_port}"
            env["LANTERN_TEST_PRIVATE"] = f"http://127.0.0.1:{private_port}"
            env["LANTERN_TEST_TOKEN"] = paired.stdout.strip()
            env["LANTERN_TEST_KEY"] = (private_dir / "device.key").read_text(encoding="ascii").strip()
            if args.tls:
                # Two holders of the private server's files, over HTTPS: a mirror and a console (§ 27)
                for kind, role in (("mirror", "mirror"), ("console", "own")):
                    host = "127.0.0.1" if kind == "mirror" else lan_address()
                    if host is None:
                        continue
                    port, state, log = free_port(), tmp / f"{kind}.json", tmp / f"{kind}.log"
                    holder = subprocess.Popen(
                        [python, "-m", "server.peer", "--folder", str(library), "--server",
                         env["LANTERN_TEST_PRIVATE"], "--token", env["LANTERN_TEST_TOKEN"], "--key",
                         str(private_dir / "device.key"), "--host", host, "--port", str(port), "--name",
                         f"Lea's {kind}", "--offline", role, "--state", str(state), "--tls-cert", str(cert), "--tls-key", str(key), "--quiet"],
                        cwd=spec, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log.open("ab"),
                        start_new_session=True)
                    others.append((holder, log))
                    wait_for_port(port, holder, host=host)
                    if kind == "mirror":
                        env["LANTERN_TEST_MIRROR"] = f"https://127.0.0.1:{port}/lantern"
                    else:
                        env["LANTERN_TEST_CONSOLE_HOST"] = host
                        env["LANTERN_TEST_CONSOLE_PORT"] = str(port)
                        env["LANTERN_TEST_CONSOLE_UID"] = json.loads(state.read_text(encoding="utf-8"))["peer"]
            # The same accounts and tokens, from the state as pairing left it
            ranked_dir, ranked_port = tmp / "ranked", free_port()
            ranked_dir.mkdir()
            for name in ("users.json", "state.json"):
                shutil.copy(private_dir / name, ranked_dir / name)
            log = tmp / "ranked.log"
            ranked = subprocess.Popen(
                [python, "-m", "server", "--library", str(library), "--port", str(ranked_port), "--quiet",
                 "--users", str(ranked_dir / "users.json"), "--state", str(ranked_dir / "state.json"),
                 "--saves", str(ranked_dir / "saves"), "--telemetry", "view,rankings", "--rankings-accounts", "1"],
                cwd=spec, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log.open("ab"),
                start_new_session=True)
            others.append((ranked, log))
            wait_for(f"http://127.0.0.1:{ranked_port}", ranked)
            env["LANTERN_TEST_RANKED"] = f"http://127.0.0.1:{ranked_port}"
            env["LANTERN_TEST_DISCOVERY_PORT"] = str(discovery_port)
            env["LANTERN_TEST_DNSSD_PORT"] = str(dnssd_port)
            # Backups of an app sealed by the Python library for the C++ one, then the other way round
            e2e = python_sdk() if args.swap else None
            if e2e is not None:
                swap = tmp / "swap"
                swap.mkdir()
                for name, size in (("small", 120), ("large", 200000)):
                    (swap / f"python-{name}.bin").write_bytes(
                        e2e.encrypt(e2e.SaveKey(SWAP_KEY), swap_content(7, size), homebrew=SWAP_HOMEBREW))
                env["LANTERN_TEST_SWAP"] = str(swap)
            elif args.swap:
                sys.stderr.write("run_server: no Python library to swap backups with (`cryptography` is missing)\n")
            code = subprocess.run(command, env=env, cwd=tmp).returncode
            if e2e is not None and not code and not any(o.startswith(("-tc", "--test-case")) for o in command[1:]):
                code = read_swapped(e2e, swap)
            if args.hostile_server:
                code = code or hostile_runs(args.hostile_server, command, env, args.tls, tmp)
            return code
        finally:
            stop(public.pid)
            if private_pid is not None:
                stop(private_pid)
            for process, _ in others:
                stop(process.pid)
            for log in (tmp / "public.log", private_dir / "server.log", *(log for _, log in others)):
                if log.exists() and log.stat().st_size:
                    sys.stderr.write(f"--- {log.name}\n{log.read_text(errors='replace')[-4000:]}\n")


if __name__ == "__main__":
    sys.exit(main())
