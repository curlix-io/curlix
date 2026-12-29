# Backup and restore — Curlix (OSS)

A backup is only real after a restore drill into an isolated environment.

## What to back up
- Operator config (`curlix.yaml`), identity/enrollment material, approval/grant/recording state,
  and signing keys (separately, with stricter access). Customer databases remain the customer's
  backup responsibility; Curlix state must never become the only copy of customer data.

## Rules
- Encrypt backups at rest with a dedicated key; restrict restore permission to named operators;
  audit every backup read/restore.
- Test restores on a schedule and after schema/key changes. Record: date, snapshot, duration,
  data-loss window observed, verification checks, operator.
- Restores re-apply tenant isolation and secret rotation: restored credentials from before an
  incident are treated as compromised.
- Never restore production data into a lower environment with weaker access control.
