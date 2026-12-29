# Releasing Curlix

Process document only — it does not cut a release. A release happens
when a maintainer deliberately tags and publishes; nothing here
authorizes publishing, flipping repository visibility, or opening an
image registry.

## Versioning

- Semantic versioning: `MAJOR.MINOR.PATCH` (for example `v1.2.3`).
- MAJOR: breaking config, wire, or CLI change. The release notes name
  the break, the migration step, and the rollback step.
- MINOR: backward-compatible features and new governed-path coverage.
- PATCH: backward-compatible fixes, including security fixes.
- Pre-releases use a suffix (`v1.2.3-rc.1`) and are not the default
  upgrade target.
- Agent and Gateway ship from one binary (`curlix agent`,
  `curlix gateway`); a version refers to that binary and its image
  together. Curlix Cloud is versioned and deployed separately.

## Release checklist (maintainer)

1. Confirm `main` is green on the local test suite and the changelog
   section for this version is complete (see
   [release notes template](release-notes-template.md)).
2. Review the diff since the previous tag for: config changes, env var
   changes, migration steps, and any claim that needs proof before it
   is stated publicly. Scope claims to governed paths and configured
   masking; no absolutes without evidence on the governed path.
3. Before the first release only: confirm the `curlix-io/homebrew-tap`
   repository exists and this repository has a `HOMEBREW_TAP_GITHUB_TOKEN`
   secret (contents:write on the tap repository). The default workflow
   token cannot push the Homebrew cask to a different repository; without
   the secret the release job fails at the cask publish step.
4. Tag `vX.Y.Z` on the reviewed commit. Build artifacts from that tag
   only; record commit SHA, artifact checksums, and signing/provenance
   output with the release.
5. Verify artifacts before announcing: checksum match, binary reports
   the expected version, a smoke test of `curlix agent --config curlix.yaml --validate` and
   one masked read plus one held write in a test environment.
6. Publish release notes from the template; link the changelog section.
7. Watch issues for upgrade regressions; a bad release is superseded by
   a new PATCH, not by moving a tag.

## Upgrade policy

- Supported: the latest MINOR of the current MAJOR, and the previous
  MAJOR for security fixes for a window stated in its final release
  notes. Older versions: upgrade first, then report.
- Upgrade path: read the notes for each version between yours and the
  target, back up `curlix.yaml` and any state the notes name, validate
  config with the new binary before restarting the Agent/Gateway, and
  keep the previous binary/image available for rollback.
- Config: unknown or removed fields fail validation with a named error
  rather than being silently ignored. Deprecated fields are announced
  in MINOR notes at least one MINOR before removal in a MAJOR.
- Rollback: reinstall the previous version and restore the backed-up
  config. Held statements from before the restart do not execute.
- Security fixes land in a PATCH (or MINOR if a feature is required to
  close the hole) with the affected versions named in the notes.
  Report vulnerabilities privately per [SECURITY.md](../SECURITY.md).

## Changelog

[CHANGELOG.md](../CHANGELOG.md) carries one section per released
version, newest first, written for operators: Added / Changed / Fixed /
Security / Upgrade notes. Unreleased work stays under an `Unreleased`
heading and is not described as shipped.
