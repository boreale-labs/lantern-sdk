#!/usr/bin/env bash
# SHA-256 by the SHA-2 instructions of an ARMv8 processor (src/sha256.cpp), which no other build of the
# CI runs: known digests, built for one and run by QEMU (tests/arm_sha2.cpp).
# Needs g++-aarch64-linux-gnu and qemu-user-static.
set -euo pipefail

cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
aarch64-linux-gnu-g++ -std=c++23 -O2 -Wall -Wextra -Werror -march=armv8-a+crypto -static \
    -Iinclude tests/arm_sha2.cpp src/sha256.cpp -o "$out/arm_sha2"
aarch64-linux-gnu-objdump -d "$out/arm_sha2" | grep -c 'sha256h2' > /dev/null || {
    echo "built without the SHA-2 instructions" >&2
    exit 1
}
qemu-aarch64-static "$out/arm_sha2"
