#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT
#
# A TLS server that takes only the hybrid post-quantum exchange X25519MLKEM768,
# to check, in a real environment, that a client's TLS stack offers it (SPEC.md
# § 2, L-2-12): a client that does not offer the group fails the handshake.
#
#   tools/pq-tls-server.sh
#
# Needs OpenSSL 3.5 or later (the CLI); on an older one it stops with an error,
# so a CI job notices that its runner lost the group. Starts the server in the
# background on a free port with a throwaway self-signed certificate, answers
# any GET with a 200 (s_server -www), and prints LANTERN_PQ_TLS_URL=https://...
# (also appended to $GITHUB_ENV when that is set). The server lives as long as
# the job; a local run stops it with: kill $(cat "$DIR/pid").
set -euo pipefail

version="$(openssl version | awk '{print $2}')"
major="${version%%.*}"
rest="${version#*.}"
minor="${rest%%.*}"
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
  echo "pq-tls-server: OpenSSL $version has no ML-KEM (3.5 or later is needed)" >&2
  exit 1
fi

dir="$(mktemp -d)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
nohup openssl s_server -accept "127.0.0.1:$port" -cert "$dir/cert.pem" -key "$dir/key.pem" \
  -tls1_3 -groups X25519MLKEM768 -www >"$dir/log" 2>&1 &
echo $! >"$dir/pid"

for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    url="https://127.0.0.1:$port/"
    echo "LANTERN_PQ_TLS_URL=$url"
    [ -z "${GITHUB_ENV:-}" ] || echo "LANTERN_PQ_TLS_URL=$url" >>"$GITHUB_ENV"
    exit 0
  fi
  sleep 0.1
done
echo "pq-tls-server: the server did not start" >&2
cat "$dir/log" >&2
exit 1
