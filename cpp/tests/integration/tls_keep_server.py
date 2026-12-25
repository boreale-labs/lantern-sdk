"""An HTTPS server that says which connection a request came on (for tls_keep_tests.cpp).

Prints its port on one line, then the SHA-256 of its key (hex) on another, and serves until /quit, two minutes
at most. Each answer's body is "<connection> <request on it> <method>", counted from 1. The path says how it
answers:

    /          a Content-Length
    /chunked   chunks, then a trailer
    /close     Connection: close, and closes
    /leave     as /, then closes without having said it
    /old       HTTP/1.0, Connection: keep-alive
    /extra     more bytes than its Content-Length
    /both      chunks, with a Content-Length too
    /drop      nothing: closes, whatever the connection
    /drop-kept nothing on a connection already used: closes; as / on a new one
    /half-kept the same, after half the answer's status line
    /quit      nothing: the server stops
    /drip      50 bytes, one each 100 ms
    /drip-head headers that come the same way, 20 s of them
    /drip-line the same of the line before a chunk
    /mute-kept nothing on a connection already used, which stays open; as / on a new one
"""
import hashlib
import itertools
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path

connections = itertools.count(1)
stopped = threading.Event()


def answer(path, body, head_only):
    length = f"Content-Length: {len(body)}\r\n"
    chunks = f"{len(body):x}\r\n{body}\r\n0\r\nX-After: made up\r\n\r\n"
    payload = "" if head_only else body
    if path == "/chunked":
        return f"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}"
    if path == "/both":
        return f"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{length}\r\n{chunks}"
    if path == "/close":
        return f"HTTP/1.1 200 OK\r\nConnection: close\r\n{length}\r\n{payload}"
    if path == "/old":
        return f"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n{length}\r\n{payload}"
    if path == "/extra":
        return f"HTTP/1.1 200 OK\r\n{length}\r\n{payload}HTTP/1.1 200 OK\r\n"
    return f"HTTP/1.1 200 OK\r\n{length}\r\n{payload}"


def serve(raw, context):
    number = next(connections)
    try:
        with context.wrap_socket(raw, server_side=True) as tls:
            for count in itertools.count(1):
                head = b""
                while b"\r\n\r\n" not in head:
                    got = tls.recv(4096)
                    if not got:
                        return
                    head += got
                head, _, body = head.partition(b"\r\n\r\n")
                lines = head.decode().split("\r\n")
                fields = {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}
                while len(body) < int(fields.get("content-length", 0)):
                    body += tls.recv(4096)
                method, path, _ = lines[0].split(" ")
                if path == "/quit":
                    stopped.set()
                if path in ("/drop", "/quit") or (path == "/drop-kept" and count > 1):
                    return
                if path == "/half-kept" and count > 1:
                    tls.sendall(b"HTTP/1.1")
                    return
                if path == "/mute-kept" and count > 1:
                    tls.recv(1)  # until the client gives up
                    return
                if path == "/drip":
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n")
                    for _ in range(50):
                        tls.sendall(b"x")
                        time.sleep(0.1)
                    return
                if path in ("/drip-head", "/drip-line"):
                    begins = b"HTTP/1.1 200 OK\r\n"
                    tls.sendall(begins + (b"X: " if path == "/drip-head" else b"Transfer-Encoding: chunked\r\n\r\n1;x="))
                    for _ in range(200):
                        tls.sendall(b"x")
                        time.sleep(0.1)
                    return
                tls.sendall(answer(path, f"{number} {count} {method}", method == "HEAD").encode())
                if path in ("/close", "/leave") or fields.get("connection") == "close":
                    tls.unwrap()
                    return
    except (OSError, ssl.SSLError):
        pass


def accept(listener, context):
    while True:
        raw, _ = listener.accept()
        threading.Thread(target=serve, args=(raw, context), daemon=True).start()


with tempfile.TemporaryDirectory() as tmp:
    key, cert = Path(tmp, "k.pem"), Path(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    spki = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                          check=True, capture_output=True).stdout
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(16)
threading.Thread(target=accept, args=(listener, context), daemon=True).start()
print(listener.getsockname()[1])
print(hashlib.sha256(spki).hexdigest(), flush=True)
stopped.wait(120)
