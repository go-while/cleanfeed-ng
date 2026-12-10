#!/bin/sh
# Run the cleanfeed-ng real-innd Go e2e suite on a test host.
# Must be executed on an INN test host (e.g. inntest-123..126), never on the workstation.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd -- "$SCRIPT_DIR"

exec go test -timeout 10m "$@" ./...
