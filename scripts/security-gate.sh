#!/usr/bin/env bash
# Local security gate: SAST, dependency vulns, secret scan, optional DAST header check.
# Fail closed: a missing required scanner fails unless SECURITY_GATE_ALLOW_SKIP=1 (waive in PR).
set -u
fail=0; skipped=""
run() { echo "== $1"; shift; "$@" || fail=1; }
need() { local name="$1"; shift
  if command -v "$1" >/dev/null 2>&1; then run "$name" "$@";
  else echo "SKIP $name ($1 not installed)"; skipped="$skipped $name"; fi }
run "go vet" go vet ./...
need "govulncheck (deps)" govulncheck ./...
need "gosec (SAST)" gosec -quiet ./...
need "staticcheck (SAST)" staticcheck ./...
need "gitleaks (secrets)" gitleaks detect --no-banner --redact
need "semgrep (SAST)" semgrep scan --config auto --error --quiet
if grep -RInE '(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})' \
    --exclude-dir=.git --exclude-dir=vendor --exclude=security-gate.sh . ; then
  echo "FAIL secret-pattern sweep"; fail=1
else echo "== secret-pattern sweep clean"; fi
if [ -n "${DAST_URL:-}" ]; then
  echo "== DAST headers $DAST_URL"
  headers="$(curl -sI --max-time 10 "$DAST_URL")" || fail=1
  for h in "x-content-type-options" "content-security-policy" "referrer-policy"; do
    echo "$headers" | grep -qi "^$h:" || { echo "FAIL missing header $h"; fail=1; }
  done
elif [ "${DAST_REQUIRED:-0}" = "1" ]; then echo "FAIL DAST_URL required"; fail=1
else echo "SKIP DAST (set DAST_URL to a local instance)"; skipped="$skipped dast"; fi
if [ -n "$skipped" ] && [ "${SECURITY_GATE_ALLOW_SKIP:-0}" != "1" ]; then
  echo "FAIL skipped scanners:$skipped (install or waive with SECURITY_GATE_ALLOW_SKIP=1)"; fail=1
fi
[ "$fail" = "0" ] && echo "SECURITY GATE PASS" || echo "SECURITY GATE FAIL"
exit "$fail"
