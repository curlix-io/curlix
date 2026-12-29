#!/usr/bin/env bash
# Generate an SBOM. Uses syft when present; otherwise a lockfile-derived inventory.
set -eu
out="${1:-sbom.json}"
if command -v syft >/dev/null 2>&1; then syft dir:. -o spdx-json="$out"
else echo "syft not found; writing go module inventory to $out" >&2; go list -m -json all > "$out"; fi
echo "SBOM written: $out"
