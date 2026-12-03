#!/usr/bin/env bash
# Run the QEMU tests: build the puppet firmware, then `go test`, which boots it
# in QEMU once per test against an embedded nats-server.
#
# Runs inside the espressif/idf container, in CI or locally:
#   docker run --rm -v "$PWD":/project -w /project espressif/idf:v5.5.6 tests/qemu/run.sh
# Extra arguments go to `go test`, e.g. tests/qemu/run.sh -run TestTLS
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
go_version=${GO_VERSION:-1.27.4}

# shellcheck disable=SC1091
. "$IDF_PATH/export.sh" >/dev/null

# QEMU: Espressif's build, plus the shared libraries it links against.
if ! command -v qemu-system-xtensa >/dev/null; then
    apt-get update -qq
    apt-get install -y -qq libsdl2-2.0-0 libslirp0 libpixman-1-0 libglib2.0-0 >/dev/null
    python "$IDF_PATH/tools/idf_tools.py" install qemu-xtensa
    . "$IDF_PATH/export.sh" >/dev/null
fi

# Go, when the container does not have it (CI installs it with setup-go).
if ! command -v go >/dev/null; then
    curl -fsSL "https://go.dev/dl/go${go_version}.linux-amd64.tar.gz" | tar -xz -C /usr/local
    export PATH="/usr/local/go/bin:$PATH"
fi

cd "$here"
go test -v -count=1 -timeout 30m "$@" .
