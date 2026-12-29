#!/usr/bin/env bash
# Local proof harnesses: one command per harness, PASS/FAIL output,
# non-zero exit on any failed assertion.
#
#   bash e2e/proof/run.sh slack     # mock Slack API + signed callbacks
#   bash e2e/proof/run.sh teams     # mock Teams connector + callback JWTs
#   bash e2e/proof/run.sh mcp       # fixture MCP upstream, mask/hold/block
#   bash e2e/proof/run.sh idp       # local OIDC provider + SAML signer + SCIM
#   bash e2e/proof/run.sh grpc      # generic gRPC upstream, mask/hold/block
#   bash e2e/proof/run.sh native [postgres|mysql|mongodb|mssql|all]
#   bash e2e/proof/run.sh governance # recording + grants on MCP and gRPC
#   bash e2e/proof/run.sh ssh        # real OpenSSH client+server (needs sshd)
#   bash e2e/proof/run.sh rdp        # RDP connection-request policy fixture
#   bash e2e/proof/run.sh all-local # slack + teams + mcp + idp + grpc + governance (no Docker)
#
# Fixture proof is not live vendor proof. See e2e/proof/README.md.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

harness="${1:-all-local}"
shift || true

if [ -z "${CURLIX_BIN:-}" ]; then
  make build >/dev/null
  CURLIX_BIN="$PWD/bin/curlix"
  export CURLIX_BIN
fi

case "$harness" in
  slack|teams|mcp|idp|grpc|governance|ssh|rdp)
    go run e2e/proof/harness.go "$harness"
    ;;
  native)
    python3 e2e/proof/native/native.py "${@:-all}"
    ;;
  all-local)
    for h in slack teams mcp idp grpc governance; do
      go run e2e/proof/harness.go "$h"
    done
    ;;
  *)
    echo "usage: bash e2e/proof/run.sh slack|teams|mcp|idp|grpc|governance|ssh|rdp|native|all-local" >&2
    exit 2
    ;;
esac
