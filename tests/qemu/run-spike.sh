#!/usr/bin/env bash
# Run the QEMU spike: build tests/qemu/spike, start a nats-server, boot the
# image in QEMU and look for SPIKE PASS on its serial console.
#
# Runs inside the espressif/idf container, in CI or locally:
#   docker run --rm -v "$PWD":/project -w /project espressif/idf:v5.5.6 tests/qemu/run-spike.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
nats_version=${NATS_SERVER_VERSION:-2.15.2}

# QEMU: Espressif's build, plus the shared libraries it links against.
if ! command -v qemu-system-xtensa >/dev/null; then
    apt-get update -qq
    apt-get install -y -qq libsdl2-2.0-0 libslirp0 libpixman-1-0 libglib2.0-0 >/dev/null
    python "$IDF_PATH/tools/idf_tools.py" install qemu-xtensa
    # shellcheck disable=SC1091
    . "$IDF_PATH/export.sh" >/dev/null
fi

# nats-server, listening where QEMU's user network sends 10.0.2.2.
if ! command -v nats-server >/dev/null; then
    curl -fsSL "https://github.com/nats-io/nats-server/releases/download/v${nats_version}/nats-server-v${nats_version}-linux-amd64.tar.gz" \
        | tar -xz -C /tmp
    export PATH="/tmp/nats-server-v${nats_version}-linux-amd64:$PATH"
fi
nats-server -a 0.0.0.0 -p 4222 -DV >"$here/nats-server.log" 2>&1 &
server_pid=$!
trap 'kill $server_pid 2>/dev/null || true' EXIT

cd "$here/spike"
idf.py build

# The firmware restarts when it is done, and -no-reboot turns that into exit.
timeout 180 idf.py qemu --qemu-extra-args="-no-reboot" 2>&1 | tee "$here/qemu.log" || true

if grep -q "SPIKE PASS" "$here/qemu.log"; then
    echo "QEMU spike passed"
else
    echo "QEMU spike failed. Server log:"
    cat "$here/nats-server.log"
    exit 1
fi
