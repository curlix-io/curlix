#!/usr/bin/env bash
# Release signing prep. Dry-run by default; signing/publishing is an explicit operator action.
set -eu
artifact="${1:?usage: sign-release.sh <artifact> [--sign]}"
if [ "${2:-}" != "--sign" ]; then
  echo "DRY RUN: would checksum + sign $artifact and record provenance (commit, builder, inputs)."
  sha256sum "$artifact" 2>/dev/null || shasum -a 256 "$artifact"; exit 0
fi
command -v cosign >/dev/null 2>&1 || { echo "cosign required to sign" >&2; exit 1; }
cosign sign-blob --yes --output-signature "$artifact.sig" "$artifact"
echo "Signed: $artifact.sig - verify with cosign verify-blob before publishing."
