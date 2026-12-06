#!/usr/bin/env bash
# Build and start the test stack, run the suite, tear the stack down.
#
#   ./run-tests.sh                    # all tests
#   ./run-tests.sh -k firewall        # tests whose id/name contains "firewall"
#   KEEP=1 ./run-tests.sh             # leave containers running for debugging
#   ENGINE=docker ./run-tests.sh      # force docker (default: podman if installed)
set -euo pipefail
cd "$(dirname "$0")"

ENGINE="${ENGINE:-}"
if [[ -z "$ENGINE" ]]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman; else ENGINE=docker; fi
fi

case "$ENGINE" in
    podman)
        if command -v podman-compose >/dev/null 2>&1; then COMPOSE=(podman-compose)
        else COMPOSE=(podman compose); fi ;;
    docker) COMPOSE=(docker compose) ;;
    *) echo "ENGINE must be podman or docker" >&2; exit 2 ;;
esac
COMPOSE+=(-p owrt-test -f compose.test.yaml)

cleanup() {
    if [[ "${KEEP:-0}" != 1 ]]; then
        "${COMPOSE[@]}" down >/dev/null 2>&1 || true
    else
        echo "KEEP=1: stack left running; remove with: ${COMPOSE[*]} down"
    fi
}
trap cleanup EXIT

# Remove leftovers from an aborted run (avoids IPAM "already allocated" errors).
"${COMPOSE[@]}" down >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --build

mkdir -p reports
python3 tests/runner.py --engine "$ENGINE" --junit reports/junit.xml "$@"
