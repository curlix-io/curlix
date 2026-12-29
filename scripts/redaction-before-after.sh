#!/usr/bin/env bash
# Compare tests at the merge-base and current working tree. No GitHub Actions needed.
set -uo pipefail

BASE_REF="${1:-${BASE_REF:-origin/main}}"
REPORT_DIR="${REPORT_DIR:-test-results/redaction-before-after}"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "Run inside a Git repository" >&2; exit 2; }
cd "$ROOT"

if ! git rev-parse --verify "$BASE_REF^{commit}" >/dev/null 2>&1; then
  echo "Base ref '$BASE_REF' is unavailable. Fetch it first (e.g. git fetch origin main)." >&2
  exit 2
fi

BASE_SHA="$(git merge-base HEAD "$BASE_REF")" || exit 2
HEAD_SHA="$(git rev-parse HEAD)"
mkdir -p "$REPORT_DIR"
REPORT_DIR="$(cd "$REPORT_DIR" && pwd)"
BEFORE_LOG="$REPORT_DIR/before.log"
AFTER_LOG="$REPORT_DIR/after.log"
SUMMARY="$REPORT_DIR/summary.txt"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/curlix-before-after.XXXXXX")"

cleanup() {
  git worktree remove --force "$TMP/before" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "Preparing baseline $BASE_SHA ($BASE_REF)"
git worktree add --quiet --detach "$TMP/before" "$BASE_SHA" || exit 2

# These explicitly marked tests must compile against the baseline API and exercise behavior
# through an existing boundary. The exact same test source is copied into the detached worktree.
OVERLAY_TESTS="$TMP/overlay-tests.txt"
if [[ -n "${BEFORE_AFTER_TESTS:-}" ]]; then
  printf '%s\n' "$BEFORE_AFTER_TESTS" | sed '/^[[:space:]]*$/d' >"$OVERLAY_TESTS"
else
  git ls-files | grep -E '(^|/)[^/]+_before_after_test[.]go$' >"$OVERLAY_TESTS" || true
fi

while IFS= read -r test_file; do
  [[ -n "$test_file" ]] || continue
  if [[ ! -f "$ROOT/$test_file" ]]; then
    echo "Baseline comparison test '$test_file' is not present in the working tree." >&2
    exit 2
  fi
  mkdir -p "$TMP/before/$(dirname "$test_file")"
  cp "$ROOT/$test_file" "$TMP/before/$test_file"
done <"$OVERLAY_TESTS"

echo "Running baseline tests (including identical regression test files)..."
(cd "$TMP/before" && go test -race -v ./...) >"$BEFORE_LOG" 2>&1
BEFORE_STATUS=$?

echo "Running current working-tree tests ($HEAD_SHA)..."
go test -race -v ./... >"$AFTER_LOG" 2>&1
AFTER_STATUS=$?

{
  echo "Curlix Gateway before/after test report"
  echo "Base ref: $BASE_REF"
  echo "Base merge-base: $BASE_SHA"
  echo "Current HEAD: $HEAD_SHA"
  echo "Working tree: $(if [[ -n "$(git status --porcelain)" ]]; then echo 'includes uncommitted changes'; else echo 'clean'; fi)"
  echo "Identical regression tests overlaid onto baseline:"
  if [[ -s "$OVERLAY_TESTS" ]]; then
    sed 's/^/  - /' "$OVERLAY_TESTS"
  else
    echo "  (none; add *_before_after_test.go files for same-test comparison)"
  fi
  echo "Before test exit: $BEFORE_STATUS"
  echo "After test exit: $AFTER_STATUS"
  echo
  echo "=== Behavior matrix emitted by baseline tests ==="
  grep -E 'REDACTED |PRESERVED |PASSTHROUGH |STRICT_ACCEPTED |STRICT_REJECTED |CONTENT_RETAINED |CONTENT_WITHHELD |REGEX_FLAGS_' "$BEFORE_LOG" || echo "(No behavior-report lines found.)"
  echo
  echo "=== Behavior matrix emitted by current tests ==="
  grep -E 'REDACTED |PRESERVED |PASSTHROUGH |STRICT_ACCEPTED |STRICT_REJECTED |CONTENT_RETAINED |CONTENT_WITHHELD |REGEX_FLAGS_' "$AFTER_LOG" || echo "(No behavior-report lines found.)"
} | tee "$SUMMARY"

echo
echo "Full logs:"
echo "  baseline: $BEFORE_LOG"
echo "  current:  $AFTER_LOG"
echo "  summary:  $SUMMARY"

if [[ "$AFTER_STATUS" -ne 0 ]]; then
  exit "$AFTER_STATUS"
fi
