# Supply chain — Curlix (OSS)

## Local gates (before merge)
Run `make security`: vet, dependency vulnerability scan, SAST, secret scan, and — when `DAST_URL`
points at a local instance — a DAST header/cookie check. A missing scanner fails the gate unless
explicitly waived in the PR with a reason and a follow-up date. Skipped is never reported as passed.

## Dependencies
- Pin versions and lockfiles; review new dependencies for maintainer health, license, transitive
  tree, and install-time scripts. Prefer the standard library / existing dependencies.
- Remove unused dependencies. A smaller tree is a smaller attack surface.

## SBOM, signing, provenance (release prep)
- Generate an SBOM per release artifact: `make sbom` (uses `syft` when present, otherwise a
  lockfile-derived inventory). Attach it to the release; do not hand-edit it.
- Sign release artifacts and checksums with the release signing identity
  (`scripts/sign-release.sh` is dry-run by default; publishing requires an explicit operator
  action). Record builder identity, source commit, and build inputs as provenance.
- Consumers verify: checksum matches, signature verifies, SBOM matches the artifact, version is
  the intended one. Never publish an unsigned artifact as verified.
