#!/usr/bin/env bash
# One-command Curlix demo: seeded Postgres + seeded API + asserted
# DB alias/transform/SELECT * masking + HTTP mask/block/hold (demo
# harness; see README.md for exactly what is product code and what is not).
#
# Usage:
#   examples/curlix-demo/run.sh           # build, run assertions, tear down
#   examples/curlix-demo/run.sh --keep    # leave the stack running afterwards
#
# Works with Podman Compose or Docker Compose, whichever is installed.
# Exit code is the assertion runner's: non-zero on any failed assertion.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

keep=0
case "${1:-}" in
  "") ;;
  --keep) keep=1 ;;
  *) echo "usage: $0 [--keep]" >&2; exit 2 ;;
esac

compose=()
if command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  compose=(podman compose)
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
elif command -v podman-compose >/dev/null 2>&1; then
  compose=(podman-compose)
elif command -v docker-compose >/dev/null 2>&1; then
  compose=(docker-compose)
else
  echo "curlix-demo: no compose CLI found (need podman compose, docker compose, podman-compose, or docker-compose)" >&2
  exit 1
fi
echo "curlix-demo: using ${compose[*]}"

cleanup() {
  if [ "$keep" -eq 0 ]; then
    "${compose[@]}" -f compose.yml down -v >/dev/null 2>&1 || true
  else
    echo "curlix-demo: stack left running (--keep); tear down with: ${compose[*]} -f examples/curlix-demo/compose.yml down -v"
  fi
}
trap cleanup EXIT

# --exit-code-from makes compose exit with the assertion runner's code.
# podman-compose advertises it but hangs with agent/demo left in Created,
# and `compose run` hangs too (both verified on macOS); detached `up`
# works, so podman starts everything detached, waits for the demo
# container, prints its logs, and exits with its exit code.
if [ "${compose[0]}" = "podman" ] || [ "${compose[0]}" = "podman-compose" ]; then
  "${compose[@]}" -f compose.yml up --build -d
  demo_id="$(podman ps -aq --filter 'name=curlix-curlix-demo.*demo' | head -1)"
  if [ -z "$demo_id" ]; then
    echo "curlix-demo: demo container not found after compose up" >&2
    exit 1
  fi
  podman wait "$demo_id" >/dev/null
  podman logs "$demo_id"
  exit "$(podman inspect --format '{{.State.ExitCode}}' "$demo_id")"
elif "${compose[@]}" -f compose.yml up --help 2>/dev/null | grep -q -- '--exit-code-from'; then
  "${compose[@]}" -f compose.yml up --build --abort-on-container-exit --exit-code-from demo
else
  "${compose[@]}" -f compose.yml up --build -d db api agent
  "${compose[@]}" -f compose.yml run --rm demo
fi
