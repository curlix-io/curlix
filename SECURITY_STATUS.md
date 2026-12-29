# Security status

This page records the project's public security controls and release posture.
It is intentionally limited to information that is safe to disclose; do not
report vulnerabilities here. Use [SECURITY.md](SECURITY.md) for private
reporting.

## Current controls

- High-severity container vulnerabilities fail the tagged image workflow.
- Tagged releases publish a CycloneDX SBOM and a Sigstore signature bundle.
- Tagged releases publish GitHub artifact-attestation provenance.
- Security-sensitive paths are protected by `CODEOWNERS` review.
- Production deployments require a dedicated CA bundle and expected TLS server
  name for native mTLS.

## Release posture

The latest release and its checks are visible in the repository's
[Releases](https://github.com/curlix-io/curlix/releases) and
[Actions](https://github.com/curlix-io/curlix/actions) pages. Before
deploying, verify the release artifacts using
[RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md), pin the image by digest,
and review the release notes for migration or rollback requirements.

## Disclosure

The status page is not a vulnerability tracker and does not claim that the
software is free of vulnerabilities. New findings, accepted risks, and fixes
are handled through the private process in [SECURITY.md](SECURITY.md).
