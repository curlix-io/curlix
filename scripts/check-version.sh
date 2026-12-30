#!/usr/bin/env bash
# Version-consistency gate for the fleet artifacts. Fails if the Helm chart
# version, chart appVersion, values image.tag and the CloudFormation
# AgentImage default disagree — or, when a version/tag is passed
# (e.g. `scripts/check-version.sh v0.2.0`), if they disagree with it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

chart=deploy/helm/curlix-agent/Chart.yaml
values=deploy/helm/curlix-agent/values.yaml
cfn=deploy/cloudformation/curlix-agent.yaml

chart_version="$(sed -n 's/^version:[[:space:]]*//p' "$chart" | head -1 | tr -d '"')"
app_version="$(sed -n 's/^appVersion:[[:space:]]*//p' "$chart" | head -1 | tr -d '"')"
image_tag="$(sed -n 's/^[[:space:]]*tag:[[:space:]]*"\([^"]*\)".*/\1/p' "$values" | head -1)"
cfn_image="$(sed -n 's/.*Default:[[:space:]]*ghcr.io\/curlix-io\/curlix:\([A-Za-z0-9._-]*\).*/\1/p' "$cfn" | head -1)"

fail=0
check() { # name value
  if [ "$2" != "$chart_version" ]; then
    echo "version mismatch: $1 is '$2', chart version is '$chart_version'" >&2; fail=1
  fi
}
check "Chart.yaml appVersion" "$app_version"
check "values.yaml image.tag" "$image_tag"
check "CloudFormation AgentImage tag" "$cfn_image"

if [ -n "${1:-}" ]; then
  want="${1#v}"
  if [ "$want" != "$chart_version" ]; then
    echo "version mismatch: requested/tag version is '$want', chart version is '$chart_version'" >&2; fail=1
  fi
fi

# Install artifacts must never float on :latest for the curlix image.
if grep -rEn 'ghcr.io/curlix-io/curlix:latest' deploy/ proto/ >/dev/null 2>&1; then
  echo "version mismatch: curlix image pinned to :latest in deploy/ or proto/" >&2; fail=1
fi

# Workflow files must not hardcode a curlix image tag that can drift from
# the chart version (helm CI broke exactly this way at the 0.3.4 bump).
for wf in .github/workflows/*.yml; do
  hardcoded="$(grep -Eo 'ghcr.io/curlix-io/curlix:[0-9]+\.[0-9]+\.[0-9]+' "$wf" | head -1 || true)"
  if [ -n "$hardcoded" ] && [ "${hardcoded##*:}" != "$chart_version" ]; then
    echo "version mismatch: $wf hardcodes '$hardcoded', chart version is '$chart_version'" >&2; fail=1
  fi
done

[ "$fail" -eq 0 ] && echo "version OK: $chart_version (chart, appVersion, values tag, CloudFormation AgentImage)"
exit "$fail"
