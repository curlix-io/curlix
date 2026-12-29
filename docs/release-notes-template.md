# Release notes template

Copy this file's structure for each release. Delete sections that do
not apply; do not leave placeholder text in published notes. Scope
capability claims to governed paths and configured masking, and name
the evidence (test, demo, or doc) behind a new claim.

```markdown
# Curlix vX.Y.Z

Date: YYYY-MM-DD
Commit: <full-sha>
Artifacts: <binary/image names> - checksums in <location>

## Highlights
- <One line per user-visible change, plain language.>

## Added
- <Feature, and the governed path it covers.>

## Changed
- <Behavior change and who is affected.>

## Fixed
- <Bug and the symptom it caused.>

## Security
- <Fix, affected versions, severity if assigned, credit if agreed.
  No exploit detail beyond what defenders need.>

## Upgrade notes
- Config changes: <new/removed/renamed fields, or "none">
- Migration steps: <ordered steps, or "none">
- Rollback: <how to return to vX.Y.(Z-1)>
- Known issues: <or "none known at release time">

## Verification
- <Checks run on the tagged artifacts: checksum, version output,
  config validation, masked-read and held-write smoke test.>
```
