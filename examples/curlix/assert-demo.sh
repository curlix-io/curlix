#!/usr/bin/env bash
# Asserted demo: the canonical examples validate, print redacted with
# sources, and pass validation checks.
# Usage: bash examples/curlix/assert-demo.sh [path-to-curlix]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
BIN="${1:-bin/curlix}"
fail() { echo "assert-demo FAIL: $*" >&2; exit 1; }

export CURLIX_AGENT_KEY="curlix://org-example:dummy-token@enroll.curlix.io:8010?agent_id=agent-example-1"
export CURLIX_GATEWAY_CONTROL_PLANE_TOKEN="dummy-token"

"$BIN" --help | grep -q "Agent" || fail "help missing Agent"
"$BIN" agent --help | grep -q "CURLIX_AGENT_KEY" || fail "agent help missing agent env"
"$BIN" gateway --help | grep -q "Cloud Control Plane" || fail "gateway help missing Control Plane"
"$BIN" agent --help >/dev/null 2>&1 || fail "agent role rejected"
"$BIN" gateway --help >/dev/null 2>&1 || fail "gateway role rejected"

"$BIN" agent --config examples/curlix/agent.yaml --validate | grep -q "config is valid" \
  || fail "agent.yaml does not validate"
# Standalone example validates via the agent role's --config/--validate flags.
env -u CURLIX_AGENT_KEY -u CURLIX_GATEWAY_CONTROL_PLANE_TOKEN \
  "$BIN" agent --config examples/standalone/curlix.yaml --validate \
  | grep -q "valid agent config" || fail "standalone curlix.yaml does not validate"

out="$("$BIN" config print --redacted --config examples/curlix/agent.yaml)"
echo "$out" | grep -q "CURLIX_AGENT_ORG_ID=org-example  # source: yaml identity.orgId" \
  || fail "print missing yaml source"
echo "$out" | grep -q "<redacted>" || fail "print does not redact"
echo "$out" | grep -q "dummy-token" && fail "print leaked a secret"

"$BIN" agent --config examples/curlix/agent.yaml --validate | grep -q "identity key" \
  || fail "validate missing identity check"

# Env overrides YAML and the source is reported.
env_out="$(CURLIX_AGENT_ORG_ID=org-env "$BIN" config print --redacted --config examples/curlix/agent.yaml)"
echo "$env_out" | grep -q "CURLIX_AGENT_ORG_ID=org-env  # source: env CURLIX_AGENT_ORG_ID" \
  || fail "env override source not reported"

echo "assert-demo OK"
