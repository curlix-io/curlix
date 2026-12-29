# Release verification

Every tagged release publishes a CycloneDX SBOM, a Sigstore bundle for that
SBOM, and a GitHub artifact-attestation provenance statement. Verification does
not require a repository secret or a locally managed signing key.

## Verify the SBOM signature

Download `curlix.sbom.cdx.json` and
`curlix.sbom.bundle.json` from the release, then run:

```sh
cosign verify-blob \
  --bundle curlix.sbom.bundle.json \
  --certificate-identity-regexp 'https://github.com/curlix-io/curlix/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  curlix.sbom.cdx.json
```

The identity and issuer checks ensure the bundle was produced by this
repository's tagged release workflow.

## Verify build provenance

Install the GitHub CLI and authenticate, then inspect the attestation for a
release asset:

```sh
gh attestation verify ./curlix_<version>_linux_amd64.tar.gz \
  --repo curlix-io/curlix
```

The command must report a valid attestation whose workflow is
`.github/workflows/release.yml` and whose source ref is the expected `vX.Y.Z`
tag. If your platform asset has a different filename, substitute that path.

## Verify the container image

```sh
gh attestation verify oci://ghcr.io/curlix-io/curlix:X.Y.Z \
  --repo curlix-io/curlix
```

Always pin deployments to an immutable digest after resolving the release tag.
The [production quickstart](deploy/PRODUCTION_QUICKSTART.md) covers the
required TLS and upgrade checks.
